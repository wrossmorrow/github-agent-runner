package auth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wrossmorrow/github-agent-runner/addons/egress-gate/internal/metrics"
)

const testToken = "eyJfaGVhZGVyIjogInRlc3QifQ.payload.signature"

func newRequestWithProxyAuth(header string) *http.Request {
	r := httptest.NewRequest(http.MethodConnect, "example.com:443", nil)
	if header != "" {
		r.Header.Set("Proxy-Authorization", header)
	}
	return r
}

// mockTokenReview spins up a fake TokenReview API.
type mockTokenReview struct {
	server        *httptest.Server
	hits          atomic.Int32
	authenticated bool
	namespace     string
	statusCode    int
	expiry        *time.Time
	lastBody      tokenReviewRequest
	lastAuthz     string
}

func newMockTokenReview(t *testing.T) *mockTokenReview {
	m := &mockTokenReview{authenticated: true, namespace: "runner-ns"}
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.hits.Add(1)
		m.lastAuthz = r.Header.Get("Authorization")
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &m.lastBody)
		resp := tokenReviewResponse{}
		if m.authenticated {
			resp.Status.Authenticated = true
			resp.Status.User.Username = "system:serviceaccount:" + m.namespace + ":runner-sa"
			resp.Status.User.UID = "uid-123"
			resp.Status.User.Extra = map[string][]string{
				podNameExtraKey: {"runner-pod-0"},
			}
		}
		if m.expiry != nil {
			resp.Status.ExpirationTimestamp = m.expiry
		}
		w.Header().Set("Content-Type", "application/json")
		if m.statusCode != 0 {
			w.WriteHeader(m.statusCode)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"apiVersion": "authentication.k8s.io/v1",
			"kind":       "TokenReview",
			"status":     resp.Status,
		})
	}))
	t.Cleanup(m.server.Close)
	return m
}

func newTestClient(t *testing.T, apiURL string, mutate func(*Options)) *Client {
	t.Helper()
	opts := Options{
		APIURL:     apiURL,
		Audience:   "agentrunner-egress-gate",
		HTTPClient: &http.Client{},
		CacheTTL:   time.Minute,
		Metrics:    metrics.New(),
	}
	if mutate != nil {
		mutate(&opts)
	}
	c, err := NewClient(opts)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAuthorizeHappyPath(t *testing.T) {
	mock := newMockTokenReview(t)
	c := newTestClient(t, mock.server.URL, nil)
	id, err := c.Authorize(context.Background(), newRequestWithProxyAuth("Bearer "+testToken))
	if err != nil {
		t.Fatal(err)
	}
	if id.Username != "system:serviceaccount:runner-ns:runner-sa" {
		t.Errorf("username = %q", id.Username)
	}
	if id.Namespace != "runner-ns" || id.ServiceAccount != "runner-sa" {
		t.Errorf("namespace/sa = %q/%q", id.Namespace, id.ServiceAccount)
	}
	if id.PodName != "runner-pod-0" {
		t.Errorf("pod = %q", id.PodName)
	}
	if id.TokenKey != TokenKey(testToken) {
		t.Errorf("token key mismatch")
	}
	if len(mock.lastBody.Spec.Audiences) != 1 || mock.lastBody.Spec.Audiences[0] != "agentrunner-egress-gate" {
		t.Errorf("audiences = %v", mock.lastBody.Spec.Audiences)
	}
	if mock.lastBody.Spec.Token != testToken {
		t.Error("token not forwarded to TokenReview")
	}
}

func TestAuthorizeCachesPositiveResults(t *testing.T) {
	mock := newMockTokenReview(t)
	c := newTestClient(t, mock.server.URL, nil)
	for i := 0; i < 3; i++ {
		if _, err := c.Authorize(context.Background(), newRequestWithProxyAuth("Bearer "+testToken)); err != nil {
			t.Fatal(err)
		}
	}
	if got := mock.hits.Load(); got != 1 {
		t.Fatalf("TokenReview hits = %d, want 1 (cached)", got)
	}
}

func TestAuthorizeRejectsUnauthenticated(t *testing.T) {
	mock := newMockTokenReview(t)
	mock.authenticated = false
	c := newTestClient(t, mock.server.URL, nil)
	_, err := c.Authorize(context.Background(), newRequestWithProxyAuth("Bearer bad"))
	if err != ErrInvalidToken {
		t.Fatalf("err = %v, want ErrInvalidToken", err)
	}
}

func TestAuthorizeBackendAuthFailureIsBackendError(t *testing.T) {
	// 401/403 from TokenReview means the gate's own credentials were
	// rejected or lack RBAC permission: surface as a backend error, not an
	// invalid caller token.
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		mock := newMockTokenReview(t)
		mock.statusCode = code
		c := newTestClient(t, mock.server.URL, nil)
		_, err := c.Authorize(context.Background(), newRequestWithProxyAuth("Bearer "+testToken))
		if !errors.Is(err, ErrBackend) {
			t.Fatalf("status %d: err = %v, want ErrBackend", code, err)
		}
		if errors.Is(err, ErrInvalidToken) {
			t.Fatalf("status %d: backend rejection must not surface as ErrInvalidToken", code)
		}
	}
}

func TestAuthorizeMissingCredentials(t *testing.T) {
	mock := newMockTokenReview(t)
	c := newTestClient(t, mock.server.URL, nil)
	_, err := c.Authorize(context.Background(), newRequestWithProxyAuth(""))
	if err != ErrNoCredentials {
		t.Fatalf("err = %v, want ErrNoCredentials", err)
	}
	if got := mock.hits.Load(); got != 0 {
		t.Fatalf("TokenReview should not be called without credentials, got %d hits", got)
	}
}

func TestAuthorizeNamespacePolicy(t *testing.T) {
	mock := newMockTokenReview(t) // namespace runner-ns
	c := newTestClient(t, mock.server.URL, func(o *Options) {
		o.AllowedNamespaces = map[string]bool{"agent-ns": true}
	})
	_, err := c.Authorize(context.Background(), newRequestWithProxyAuth("Bearer "+testToken))
	if err == nil {
		t.Fatal("expected namespace rejection")
	}
	// Second call must still enforce policy even on a cache miss path; the
	// rejected identity is not cached as usable by other namespaces.
	if _, ok := c.cache.Get(TokenKey(testToken)); ok {
		t.Error("denied identity should not have been cached")
	}
}

func TestAuthorizeNamespaceAllowsListed(t *testing.T) {
	mock := newMockTokenReview(t)
	c := newTestClient(t, mock.server.URL, func(o *Options) {
		o.AllowedNamespaces = map[string]bool{"runner-ns": true, "other": true}
	})
	if _, err := c.Authorize(context.Background(), newRequestWithProxyAuth("Bearer "+testToken)); err != nil {
		t.Fatal(err)
	}
}

func TestAuthorizeSendsServiceAccountToken(t *testing.T) {
	mock := newMockTokenReview(t)
	tokFile := filepath.Join(t.TempDir(), "sa-token")
	if err := os.WriteFile(tokFile, []byte("sa-jwt-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := newTestClient(t, mock.server.URL, func(o *Options) {
		o.ServiceTokenFile = tokFile
	})
	if _, err := c.Authorize(context.Background(), newRequestWithProxyAuth("Bearer "+testToken)); err != nil {
		t.Fatal(err)
	}
	if mock.lastAuthz != "Bearer sa-jwt-value" {
		t.Errorf("Authorization header = %q, want service account bearer", mock.lastAuthz)
	}
}

func TestTokenKeyIsStableSha256(t *testing.T) {
	if TokenKey("abc") != TokenKey("abc") {
		t.Fatal("TokenKey not deterministic")
	}
	if TokenKey("abc") == TokenKey("abd") {
		t.Fatal("TokenKey collision")
	}
	if len(TokenKey("abc")) != 64 {
		t.Fatalf("TokenKey length = %d, want 64 hex chars", len(TokenKey("abc")))
	}
}

func TestNewClientRequiresClusterEnv(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT", "")
	if _, err := NewClient(Options{}); err == nil {
		t.Fatal("expected error without APIURL or cluster env")
	}
}
