// Package oidc verifies GitHub Actions OIDC tokens (docs/notes/test-proofs.md
// §3): the notary accepts the job's id-token JWT, validates it against GitHub's
// JWKS (iss, aud, expiry, RS256 signature), and enforces an operator-configured
// allowlist of repository, job_workflow_ref, ref, and event_name claims. Only
// allowlisted, agent-free workflows may mint or attest claims; rejections are
// logged with the token identity and the failing rule.
package oidc

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Defaults for the GitHub Actions OIDC environment.
const (
	// DefaultIssuer is the only accepted `iss` value.
	DefaultIssuer = "https://token.actions.githubusercontent.com"
	// DefaultAudience is the `aud` GitHub issues id-tokens for unless the
	// workflow requests a custom audience.
	DefaultAudience = "sts.amazonaws.com"
	// DefaultJWKSURL is GitHub's published signing-key set.
	DefaultJWKSURL = "https://token.actions.githubusercontent.com/.well-known/jwks"

	// signingAlg is the only accepted JWT signing method (GitHub Actions
	// OIDC tokens are RS256).
	signingAlg = "RS256"

	// maxJWKSBytes bounds the JWKS document read from the network.
	maxJWKSBytes = 1 << 20
	// jwksTTL is how long a fetched key set is reused before a refresh;
	// an unknown kid forces a refresh.
	jwksTTL = time.Hour
	// jwksRefreshInterval is the minimum interval between JWKS fetch
	// attempts (successful or not). Tokens are unauthenticated at this
	// point, so an unknown or random kid must not be able to drive an
	// unbounded stream of outbound fetches while the mutex is held across
	// the network round trip.
	jwksRefreshInterval = 30 * time.Second
)

// Errors reported by Verify. The HTTP layer maps ErrUnauthorized to 401 and
// ErrForbidden to 403; every other failure also maps to ErrUnauthorized.
var (
	// ErrUnauthorized marks tokens that failed parsing, signature, issuer,
	// audience, or expiry validation.
	ErrUnauthorized = errors.New("oidc: token unauthorized")
	// ErrForbidden marks well-formed tokens rejected by the operator
	// allowlist (non-allowlisted repository, workflow, ref, or event).
	ErrForbidden = errors.New("oidc: token not allowlisted")
)

// Identity is the workflow identity carried by a verified GitHub OIDC token.
type Identity struct {
	Repository     string `json:"repository"`
	JobWorkflowRef string `json:"job_workflow_ref"`
	Ref            string `json:"ref"`
	EventName      string `json:"event_name"`
	RunID          string `json:"run_id"`
	SHA            string `json:"sha"`
}

// Allowlist pins the workflow claims a token must match. A nil/empty slice
// leaves that claim unconstrained; otherwise the token claim must appear in
// the list exactly. Operators are expected to pin at least `Repositories`
// and/or `JobWorkflowRefs` for the notary to be meaningful.
type Allowlist struct {
	Repositories    []string
	JobWorkflowRefs []string
	Refs            []string
	EventNames      []string
}

// Claims is the GitHub Actions OIDC claim set (registered + workflow claims).
// run_id is decoded tolerantly: GitHub's exact wire spelling for numeric
// claims has varied, so both "run_id": "123" and "run_id": 123 parse.
type Claims struct {
	jwt.RegisteredClaims
	Repository     string         `json:"repository"`
	JobWorkflowRef string         `json:"job_workflow_ref"`
	Ref            string         `json:"ref"`
	EventName      string         `json:"event_name"`
	RunID          flexibleString `json:"run_id"`
	SHA            string         `json:"sha"`
}

// flexibleString decodes a JSON claim that may arrive as either a string or
// a bare number (GitHub Actions OIDC tokens have emitted some *_id claims
// both ways), normalizing numbers to their plain decimal string form.
type flexibleString string

func (f *flexibleString) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return fmt.Errorf("claim is not a JSON string: %w", err)
		}
		*f = flexibleString(s)
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(trimmed, &n); err != nil {
		return fmt.Errorf("claim is neither a JSON string nor a number: %w", err)
	}
	*f = flexibleString(n.String())
	return nil
}

// Options configures a Verifier.
type Options struct {
	// Issuer defaults to DefaultIssuer; Audience to DefaultAudience;
	// JWKSURL to DefaultJWKSURL.
	Issuer   string
	Audience string
	JWKSURL  string
	// HTTPClient fetches the JWKS document (nil → a 10s-timeout client).
	HTTPClient *http.Client
	// Logger receives rejection logs (nil → slog.Default()).
	Logger *slog.Logger
	// Allowlist is enforced after the token validates cryptographically.
	Allowlist Allowlist
}

// Verifier validates GitHub Actions OIDC tokens against GitHub's JWKS and
// the operator allowlist.
type Verifier struct {
	issuer   string
	audience string
	allow    Allowlist
	keys     *jwksCache
	log      *slog.Logger
}

// NewVerifier builds a Verifier, applying option defaults.
func NewVerifier(opts Options) (*Verifier, error) {
	v := &Verifier{
		issuer:   opts.Issuer,
		audience: opts.Audience,
		allow:    opts.Allowlist,
		log:      opts.Logger,
	}
	if v.issuer == "" {
		v.issuer = DefaultIssuer
	}
	if v.audience == "" {
		v.audience = DefaultAudience
	}
	jwksURL := opts.JWKSURL
	if jwksURL == "" {
		jwksURL = DefaultJWKSURL
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	if v.log == nil {
		v.log = slog.Default()
	}
	v.keys = newJWKSCache(jwksURL, client, v.log)
	return v, nil
}

// Verify validates a GitHub Actions OIDC JWT: it must be an RS256 token
// signed by a key from the (cached) JWKS, carry the configured issuer and
// audience, include a future expiry, and match the operator allowlist.
// Parse/signature/issuer/audience/expiry failures wrap ErrUnauthorized;
// allowlist rejections wrap ErrForbidden and are logged with the token
// identity and the failing rule.
func (v *Verifier) Verify(ctx context.Context, token string) (*Identity, error) {
	claims := &Claims{}
	keyFunc := func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, fmt.Errorf("oidc: token header has no kid")
		}
		return v.keys.get(ctx, kid)
	}
	if _, err := jwt.ParseWithClaims(token, claims, keyFunc,
		jwt.WithValidMethods([]string{signingAlg}),
		jwt.WithIssuer(v.issuer),
		jwt.WithAudience(v.audience),
		jwt.WithExpirationRequired(),
	); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnauthorized, err)
	}
	id := &Identity{
		Repository:     claims.Repository,
		JobWorkflowRef: claims.JobWorkflowRef,
		Ref:            claims.Ref,
		EventName:      claims.EventName,
		RunID:          string(claims.RunID),
		SHA:            claims.SHA,
	}
	if err := v.enforceAllowlist(id); err != nil {
		return nil, err
	}
	return id, nil
}

// enforceAllowlist checks the workflow claims against the operator allowlist.
// Each configured (non-empty) rule requires an exact match; the first
// rejection is logged with the identity and rule, and returned wrapped in
// ErrForbidden.
func (v *Verifier) enforceAllowlist(id *Identity) error {
	rules := []struct {
		rule    string
		value   string
		allowed []string
	}{
		{"repository", id.Repository, v.allow.Repositories},
		{"job_workflow_ref", id.JobWorkflowRef, v.allow.JobWorkflowRefs},
		{"ref", id.Ref, v.allow.Refs},
		{"event_name", id.EventName, v.allow.EventNames},
	}
	for _, r := range rules {
		if len(r.allowed) == 0 || slices.Contains(r.allowed, r.value) {
			continue
		}
		v.log.Warn("oidc: rejecting token against allowlist rule",
			slog.String("rule", r.rule),
			slog.String("value", r.value),
			slog.String("repository", id.Repository),
			slog.String("job_workflow_ref", id.JobWorkflowRef),
			slog.String("ref", id.Ref),
			slog.String("event_name", id.EventName))
		return fmt.Errorf("%w: %s claim %q is not in the allowlist", ErrForbidden, r.rule, r.value)
	}
	return nil
}

// jwksCache is a fetch/cache of a JWKS document keyed by kid. Fresh entries
// (younger than jwksTTL) are served without a network round trip; an unknown
// kid forces a refresh so key rotations do not wedge the verifier, but fetch
// attempts (including failed ones) are rate-limited to one per
// jwksRefreshInterval so unauthenticated callers cannot drive a stream of
// outbound fetches with random kids. When a refresh is skipped or fails, an
// already-cached key is served stale rather than failing verification closed
// (a transient JWKS outage does not invalidate tokens already in flight);
// unknown kids error fast.
type jwksCache struct {
	url    string
	client *http.Client
	log    *slog.Logger

	mu          sync.Mutex
	keys        map[string]*rsa.PublicKey
	fetchedAt   time.Time // last successful fetch
	lastAttempt time.Time // last fetch attempt, successful or failed
}

func newJWKSCache(url string, client *http.Client, log *slog.Logger) *jwksCache {
	return &jwksCache{url: url, client: client, log: log, keys: map[string]*rsa.PublicKey{}}
}

// get returns the RSA public key for kid, fetching/refreshing the JWKS when
// the cache is stale or the kid is unknown (subject to the refresh rate
// limit).
func (c *jwksCache) get(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if pub, ok := c.keys[kid]; ok && time.Since(c.fetchedAt) < jwksTTL {
		return pub, nil
	}
	if !c.lastAttempt.IsZero() && time.Since(c.lastAttempt) < jwksRefreshInterval {
		// Rate limited: serve an already-cached key stale rather than hammer
		// the JWKS endpoint (or serialize all verifiers behind a fetch); an
		// unknown kid fails fast.
		if pub, ok := c.keys[kid]; ok {
			c.log.Warn("oidc: JWKS refresh rate-limited; serving stale cached key",
				slog.String("kid", kid),
				slog.String("url", c.url),
				slog.Duration("since_last_attempt", time.Since(c.lastAttempt).Round(time.Second)))
			return pub, nil
		}
		return nil, fmt.Errorf("%w: JWKS refresh for kid %q rate-limited (last attempt %s ago)",
			ErrUnauthorized, kid, time.Since(c.lastAttempt).Round(time.Second))
	}
	if err := c.refreshLocked(ctx); err != nil {
		c.lastAttempt = time.Now()
		// Fail open on stale keys: a transient JWKS outage must not fail every
		// verification closed while keys are already cached.
		if pub, ok := c.keys[kid]; ok {
			c.log.Warn("oidc: JWKS refresh failed; serving stale cached key",
				slog.String("kid", kid), slog.String("url", c.url), slog.Any("error", err))
			return pub, nil
		}
		return nil, err
	}
	c.lastAttempt = time.Now()
	pub, ok := c.keys[kid]
	if !ok {
		return nil, fmt.Errorf("%w: JWKS at %s has no RSA key with kid %q", ErrUnauthorized, c.url, kid)
	}
	return pub, nil
}

func (c *jwksCache) refreshLocked(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return fmt.Errorf("oidc: build JWKS request: %w", err)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("oidc: fetch JWKS from %s: %w", c.url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("oidc: JWKS endpoint %s returned %d", c.url, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes))
	if err != nil {
		return fmt.Errorf("oidc: read JWKS from %s: %w", c.url, err)
	}
	keys, err := parseJWKS(body)
	if err != nil {
		return fmt.Errorf("oidc: parse JWKS from %s: %w", c.url, err)
	}
	c.keys = keys
	c.fetchedAt = time.Now()
	return nil
}

// jwk is one JSON Web Key from a JWKS document; only RSA signing keys are
// supported (GitHub Actions OIDC tokens are RS256).
type jwk struct {
	KID string `json:"kid"`
	KTY string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
}

type jwksDoc struct {
	Keys []jwk `json:"keys"`
}

// parseJWKS decodes a JWKS document into kid → RSA public key. Non-RSA,
// non-signing, or malformed entries are skipped with a warning.
func parseJWKS(body []byte) (map[string]*rsa.PublicKey, error) {
	var doc jwksDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("not valid JSON: %w", err)
	}
	keys := make(map[string]*rsa.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.KTY != "RSA" {
			slog.Warn("skipping non-RSA JWKS key", slog.String("kid", k.KID), slog.String("kty", k.KTY))
			continue
		}
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if k.KID == "" {
			slog.Warn("skipping JWKS key without kid", slog.String("kty", k.KTY))
			continue
		}
		pub, err := parseRSAJWK(k)
		if err != nil {
			slog.Warn("skipping malformed RSA JWKS key", slog.String("kid", k.KID), slog.Any("error", err))
			continue
		}
		keys[k.KID] = pub
	}
	if len(keys) == 0 {
		return nil, errors.New("JWKS contains no usable RSA signing keys")
	}
	return keys, nil
}

func parseRSAJWK(k jwk) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil {
		return nil, fmt.Errorf("modulus n is not base64url: %w", err)
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil {
		return nil, fmt.Errorf("exponent e is not base64url: %w", err)
	}
	if len(eBytes) == 0 || len(eBytes) > 4 {
		return nil, fmt.Errorf("exponent e is %d bytes (want 1–4)", len(eBytes))
	}
	e := 0
	for _, b := range eBytes {
		e = e<<8 | int(b)
	}
	if e < 3 || e > 1<<24 || e%2 == 0 {
		return nil, fmt.Errorf("exponent e = %d is not a plausible RSA public exponent", e)
	}
	n := new(big.Int).SetBytes(nBytes)
	if n.Sign() <= 0 || n.BitLen() < 2048 {
		return nil, fmt.Errorf("modulus is too small (%d bits, want >= 2048)", n.BitLen())
	}
	return &rsa.PublicKey{N: n, E: e}, nil
}
