// Package auth validates Envoy-supplied Proxy-Authorization bearer tokens
// against the Kubernetes TokenReview API and caches verified identities in a
// bounded, TTL-bounded cache. Raw tokens are never logged or stored.
package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/wrossmorrow/github-agent-runner/addons/egress-gate/internal/metrics"
)

// Sentinel errors returned by Client.Authorize.
var (
	// ErrNoCredentials means Proxy-Authorization was missing or malformed.
	ErrNoCredentials = errors.New("missing or malformed Proxy-Authorization header")
	// ErrInvalidToken means TokenReview rejected the bearer token.
	ErrInvalidToken = errors.New("token rejected by TokenReview")
	// ErrNamespace means the verified identity's namespace is not allowlisted.
	ErrNamespace = errors.New("identity namespace not allowed")
	// ErrBackend means the TokenReview API could not be reached or errored.
	ErrBackend = errors.New("TokenReview backend error")
)

// ProxyAuthenticate is the challenge sent with 407 responses.
const ProxyAuthenticate = `Bearer realm="agentrunner-egress-gate"`

const (
	defaultServiceAccountToken = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	defaultServiceAccountCA    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	defaultCacheTTL            = 60 * time.Second
	defaultMaxCacheEntries     = 4096
	podNameExtraKey            = "authentication.kubernetes.io/pod-name"
)

// Identity is a verified downstream caller.
type Identity struct {
	Username       string
	UID            string
	Namespace      string
	ServiceAccount string
	PodName        string
	Expiry         time.Time // zero when TokenReview reported none
	TokenKey       string    // sha256(token) hex; safe to log
}

// ExtractBearer pulls the bearer token out of Proxy-Authorization.
func ExtractBearer(r *http.Request) (string, error) {
	h := strings.TrimSpace(r.Header.Get("Proxy-Authorization"))
	if h == "" {
		return "", ErrNoCredentials
	}
	scheme, token, ok := strings.Cut(h, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", ErrNoCredentials
	}
	token = strings.TrimSpace(token)
	if token == "" || strings.ContainsAny(token, " \t") {
		return "", ErrNoCredentials
	}
	return token, nil
}

// Options configures a Client. Zero fields fall back to in-cluster defaults;
// APIURL and HTTPClient are overridable for tests.
type Options struct {
	APIURL               string // full TokenReview URL; default from KUBERNETES_SERVICE_HOST/PORT
	Audience             string
	HTTPClient           *http.Client
	CacheTTL             time.Duration
	MaxCacheEntries      int
	AllowedNamespaces    map[string]bool // nil or empty = any namespace
	ServiceTokenFile     string
	ServiceAccountCAFile string
	Metrics              *metrics.Metrics
	Now                  func() time.Time // injectable clock for tests
}

// Client authenticates and caches Proxy-Authorization bearer tokens.
type Client struct {
	apiURL     string
	audience   string
	http       *http.Client
	saToken    string
	cache      *Cache
	allowedNS  map[string]bool
	metrics    *metrics.Metrics
	now        func() time.Time
	serviceTok string
}

// NewClient builds a Client, loading the in-cluster service account token and
// CA bundle unless an HTTPClient override is supplied.
func NewClient(opts Options) (*Client, error) {
	if opts.Audience == "" {
		opts.Audience = "agentrunner-egress-gate"
	}
	if opts.APIURL == "" {
		host := os.Getenv("KUBERNETES_SERVICE_HOST")
		port := os.Getenv("KUBERNETES_SERVICE_PORT")
		if host == "" || port == "" {
			return nil, fmt.Errorf("auth: KUBERNETES_SERVICE_HOST/PORT not set and no APIURL override")
		}
		opts.APIURL = fmt.Sprintf("https://%s:%s/apis/authentication.k8s.io/v1/tokenreviews", host, port)
	}
	if opts.CacheTTL <= 0 {
		opts.CacheTTL = defaultCacheTTL
	}
	if opts.MaxCacheEntries <= 0 {
		opts.MaxCacheEntries = defaultMaxCacheEntries
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Metrics == nil {
		opts.Metrics = metrics.New()
	}
	c := &Client{
		apiURL:     opts.APIURL,
		audience:   opts.Audience,
		http:       opts.HTTPClient,
		cache:      NewCache(opts.CacheTTL, opts.MaxCacheEntries, opts.Now),
		allowedNS:  opts.AllowedNamespaces,
		metrics:    opts.Metrics,
		now:        opts.Now,
		serviceTok: opts.ServiceTokenFile,
	}
	if c.http == nil {
		hc, err := inClusterHTTPClient(opts.ServiceAccountCAFile, &c.saToken)
		if err != nil {
			return nil, err
		}
		c.http = hc
	}
	if c.saToken == "" && opts.ServiceTokenFile != "" {
		data, err := os.ReadFile(opts.ServiceTokenFile)
		if err != nil {
			return nil, fmt.Errorf("auth: read service token: %w", err)
		}
		c.saToken = strings.TrimSpace(string(data))
	}
	return c, nil
}

func inClusterHTTPClient(caFile string, saToken *string) (*http.Client, error) {
	if caFile == "" {
		caFile = defaultServiceAccountCA
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("auth: read cluster CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("auth: no certificates in %s", caFile)
	}
	tokenPath := defaultServiceAccountToken
	if data, err := os.ReadFile(tokenPath); err == nil {
		*saToken = strings.TrimSpace(string(data))
	}
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}},
	}, nil
}

// Authorize extracts, verifies (via bounded cache), and namespace-checks the
// caller's bearer token.
func (c *Client) Authorize(ctx context.Context, r *http.Request) (Identity, error) {
	token, err := ExtractBearer(r)
	if err != nil {
		return Identity{}, err
	}
	key := TokenKey(token)
	if id, ok := c.cache.Get(key); ok {
		c.metrics.CacheHit()
		return c.checkNamespace(id)
	}
	c.metrics.CacheMiss()
	id, err := c.tokenReview(ctx, token, key)
	if err != nil {
		c.metrics.CacheError()
		return Identity{}, err
	}
	checked, err := c.checkNamespace(id)
	if err != nil {
		// Denied identities are never cached as usable.
		return Identity{}, err
	}
	c.cache.Put(key, id)
	return checked, nil
}

func (c *Client) checkNamespace(id Identity) (Identity, error) {
	if len(c.allowedNS) > 0 && !c.allowedNS[id.Namespace] {
		return Identity{}, fmt.Errorf("%w: %q", ErrNamespace, id.Namespace)
	}
	return id, nil
}

// TokenKey returns the hex sha256 of a token; it is the cache key and the
// only token-derived value that may ever be logged.
func TokenKey(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

type tokenReviewRequest struct {
	APIVersion string          `json:"apiVersion"`
	Kind       string          `json:"kind"`
	Spec       tokenReviewSpec `json:"spec"`
}

type tokenReviewSpec struct {
	Audiences []string `json:"audiences"`
	Token     string   `json:"token"`
}

type tokenReviewUser struct {
	Username string              `json:"username"`
	UID      string              `json:"uid"`
	Extra    map[string][]string `json:"extra"`
}

type tokenReviewStatus struct {
	Authenticated       bool            `json:"authenticated"`
	User                tokenReviewUser `json:"user"`
	ExpirationTimestamp *time.Time      `json:"expirationTimestamp"`
}

type tokenReviewResponse struct {
	Status tokenReviewStatus `json:"status"`
}

func (c *Client) tokenReview(ctx context.Context, token, key string) (Identity, error) {
	body, err := json.Marshal(tokenReviewRequest{
		APIVersion: "authentication.k8s.io/v1",
		Kind:       "TokenReview",
		Spec:       tokenReviewSpec{Audiences: []string{c.audience}, Token: token},
	})
	if err != nil {
		return Identity{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.apiURL, bytes.NewReader(body))
	if err != nil {
		return Identity{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.saToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.saToken)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return Identity{}, fmt.Errorf("%w: %v", ErrBackend, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		// The gate's own service-account credentials were rejected (or lack
		// RBAC permission); this is a backend problem, not an invalid caller
		// token.
		return Identity{}, fmt.Errorf("%w: TokenReview returned %d", ErrBackend, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return Identity{}, fmt.Errorf("%w: TokenReview returned %d", ErrBackend, resp.StatusCode)
	}
	var tr tokenReviewResponse
	if err := json.NewDecoder(resp.Body).Decode(&tr); err != nil {
		return Identity{}, fmt.Errorf("%w: decode: %v", ErrBackend, err)
	}
	if !tr.Status.Authenticated {
		return Identity{}, ErrInvalidToken
	}
	id := Identity{
		Username: tr.Status.User.Username,
		UID:      tr.Status.User.UID,
		TokenKey: key,
	}
	if pods := tr.Status.User.Extra[podNameExtraKey]; len(pods) > 0 {
		id.PodName = pods[0]
	}
	if ns, sa, ok := strings.Cut(strings.TrimPrefix(tr.Status.User.Username, "system:serviceaccount:"), ":"); ok &&
		strings.HasPrefix(tr.Status.User.Username, "system:serviceaccount:") {
		id.Namespace, id.ServiceAccount = ns, sa
	}
	if tr.Status.ExpirationTimestamp != nil {
		id.Expiry = *tr.Status.ExpirationTimestamp
	}
	return id, nil
}
