package oidc_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/oidc"
)

const testKid = "test-key-1"

// fakeJWKS serves a JWKS document holding the public half of key, counting
// fetches so caching can be asserted.
type fakeJWKS struct {
	srv   *httptest.Server
	fetch atomic.Int64
}

func newFakeJWKS(t *testing.T, key *rsa.PrivateKey) *fakeJWKS {
	t.Helper()
	n := base64.RawURLEncoding.EncodeToString(key.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString([]byte{1, 0, 1})
	doc := fmt.Sprintf(`{"keys":[{"kid":%q,"kty":"RSA","use":"sig","alg":"RS256","n":%q,"e":%q}]}`,
		testKid, n, e)
	f := &fakeJWKS{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		f.fetch.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(doc))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func newTestKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	return key
}

// signToken mints an RS256 token with the given overrides applied on top of
// the valid defaults.
func signToken(t *testing.T, key *rsa.PrivateKey, mut func(*oidc.Claims)) string {
	t.Helper()
	now := time.Now()
	claims := oidc.Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    oidc.DefaultIssuer,
			Audience:  jwt.ClaimStrings{oidc.DefaultAudience},
			ExpiresAt: jwt.NewNumericDate(now.Add(10 * time.Minute)),
			IssuedAt:  jwt.NewNumericDate(now.Add(-time.Minute)),
			NotBefore: jwt.NewNumericDate(now.Add(-time.Minute)),
		},
		Repository:     "wrossmorrow/github-agent-runner",
		JobWorkflowRef: "wrossmorrow/github-agent-runner/.github/workflows/attest.yml@refs/heads/main",
		Ref:            "refs/heads/main",
		EventName:      "workflow_dispatch",
		RunID:          "50522735003",
		SHA:            "44ef213",
	}
	if mut != nil {
		mut(&claims)
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = testKid
	signed, err := tok.SignedString(key)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return signed
}

func newVerifier(t *testing.T, jwksURL string, allow oidc.Allowlist) *oidc.Verifier {
	t.Helper()
	v, err := oidc.NewVerifier(oidc.Options{
		JWKSURL:    jwksURL,
		Allowlist:  allow,
		Logger:     slog.New(slog.NewTextHandler(discard{}, nil)),
		HTTPClient: jwksURLHTTPClient(),
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	return v
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

func jwksURLHTTPClient() *http.Client { return http.DefaultClient }

func defaultAllowlist() oidc.Allowlist {
	return oidc.Allowlist{
		Repositories:    []string{"wrossmorrow/github-agent-runner"},
		JobWorkflowRefs: []string{"wrossmorrow/github-agent-runner/.github/workflows/attest.yml@refs/heads/main"},
		Refs:            []string{"refs/heads/main"},
		EventNames:      []string{"workflow_dispatch"},
	}
}

func TestVerifyAcceptsAllowlistedToken(t *testing.T) {
	key := newTestKey(t)
	jwks := newFakeJWKS(t, key)
	v := newVerifier(t, jwks.srv.URL, defaultAllowlist())

	id, err := v.Verify(context.Background(), signToken(t, key, nil))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if id.Repository != "wrossmorrow/github-agent-runner" {
		t.Errorf("repository = %q", id.Repository)
	}
	if id.RunID != "50522735003" {
		t.Errorf("run_id = %q", id.RunID)
	}
}

// TestVerifyRunIDAcceptsNumberOrString checks that a token carrying run_id
// as a bare JSON number (not only a string) still verifies: both spellings
// must decode, or notary mode would reject every such token with a 401.
func TestVerifyRunIDAcceptsNumberOrString(t *testing.T) {
	key := newTestKey(t)
	jwks := newFakeJWKS(t, key)
	v := newVerifier(t, jwks.srv.URL, defaultAllowlist())
	now := time.Now()
	// run_id as a bare JSON number.
	numClaims := jwt.MapClaims{
		"iss":              oidc.DefaultIssuer,
		"aud":              oidc.DefaultAudience,
		"exp":              now.Add(10 * time.Minute).Unix(),
		"iat":              now.Add(-time.Minute).Unix(),
		"nbf":              now.Add(-time.Minute).Unix(),
		"repository":       "wrossmorrow/github-agent-runner",
		"job_workflow_ref": "wrossmorrow/github-agent-runner/.github/workflows/attest.yml@refs/heads/main",
		"ref":              "refs/heads/main",
		"event_name":       "workflow_dispatch",
		"run_id":           50522735003,
		"sha":              "44ef213",
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, numClaims)
	tok.Header["kid"] = testKid
	signed, err := tok.SignedString(key)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	id, err := v.Verify(context.Background(), signed)
	if err != nil {
		t.Fatalf("Verify with numeric run_id: %v", err)
	}
	if id.RunID != "50522735003" {
		t.Errorf("run_id = %q, want %q", id.RunID, "50522735003")
	}
}

func TestVerifyCachesJWKS(t *testing.T) {
	key := newTestKey(t)
	jwks := newFakeJWKS(t, key)
	v := newVerifier(t, jwks.srv.URL, defaultAllowlist())
	for range 3 {
		if _, err := v.Verify(context.Background(), signToken(t, key, nil)); err != nil {
			t.Fatalf("Verify: %v", err)
		}
	}
	if got := jwks.fetch.Load(); got != 1 {
		t.Fatalf("JWKS fetched %d times, want 1 (cached)", got)
	}
}

func TestVerifyRejections(t *testing.T) {
	key := newTestKey(t)
	jwks := newFakeJWKS(t, key)
	v := newVerifier(t, jwks.srv.URL, defaultAllowlist())

	tests := []struct {
		name     string
		mutate   func(*oidc.Claims)
		wantWrap error
	}{
		{"non-allowlisted workflow", func(c *oidc.Claims) {
			c.JobWorkflowRef = "evil/repo/.github/workflows/attest.yml@refs/heads/main"
		}, oidc.ErrForbidden},
		{"wrong repository", func(c *oidc.Claims) {
			c.Repository = "evil/repo"
		}, oidc.ErrForbidden},
		{"wrong ref", func(c *oidc.Claims) {
			c.Ref = "refs/heads/evil"
		}, oidc.ErrForbidden},
		{"wrong event", func(c *oidc.Claims) {
			c.EventName = "pull_request"
		}, oidc.ErrForbidden},
		{"expired token", func(c *oidc.Claims) {
			c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Hour))
		}, oidc.ErrUnauthorized},
		{"missing expiry", func(c *oidc.Claims) {
			c.ExpiresAt = nil
		}, oidc.ErrUnauthorized},
		{"wrong issuer", func(c *oidc.Claims) {
			c.Issuer = "https://evil.example.com"
		}, oidc.ErrUnauthorized},
		{"wrong audience", func(c *oidc.Claims) {
			c.Audience = jwt.ClaimStrings{"evil-audience"}
		}, oidc.ErrUnauthorized},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := v.Verify(context.Background(), signToken(t, key, tc.mutate))
			if !errors.Is(err, tc.wantWrap) {
				t.Fatalf("Verify error = %v, want wrapping %v", err, tc.wantWrap)
			}
		})
	}
}

func TestVerifyRejectsBadSignature(t *testing.T) {
	good := newTestKey(t)
	evil := newTestKey(t)
	jwks := newFakeJWKS(t, good)
	v := newVerifier(t, jwks.srv.URL, defaultAllowlist())
	if _, err := v.Verify(context.Background(), signToken(t, evil, nil)); !errors.Is(err, oidc.ErrUnauthorized) {
		t.Fatalf("Verify with foreign signing key = %v, want ErrUnauthorized", err)
	}
}

func TestVerifyRejectsNonRS256Algorithm(t *testing.T) {
	key := newTestKey(t)
	jwks := newFakeJWKS(t, key)
	v := newVerifier(t, jwks.srv.URL, defaultAllowlist())
	now := time.Now()
	claims := oidc.Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    oidc.DefaultIssuer,
			Audience:  jwt.ClaimStrings{oidc.DefaultAudience},
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tok.Header["kid"] = testKid
	signed, err := tok.SignedString([]byte("not-the-rsa-key-but-a-shared-secret-1234567890"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(context.Background(), signed); !errors.Is(err, oidc.ErrUnauthorized) {
		t.Fatalf("HS256 token = %v, want ErrUnauthorized", err)
	}
}

func TestVerifyUnknownKIDForcesRefresh(t *testing.T) {
	key := newTestKey(t)
	jwks := newFakeJWKS(t, key)
	v := newVerifier(t, jwks.srv.URL, defaultAllowlist())
	// Token with an unknown kid: the verifier refreshes the JWKS once and
	// still rejects because the document has no such key.
	unknownKID := signTokenWithKID(t, key, "kid-that-does-not-exist")
	if _, err := v.Verify(context.Background(), unknownKID); !errors.Is(err, oidc.ErrUnauthorized) {
		t.Fatalf("unknown kid = %v, want ErrUnauthorized", err)
	}
	if got := jwks.fetch.Load(); got != 1 {
		t.Fatalf("JWKS fetched %d times for unknown kid, want 1 refresh", got)
	}
}

// TestVerifyJWKSRefreshRateLimited checks that random unknown kids cannot
// drive an unbounded stream of outbound JWKS fetches: at most one refresh
// attempt is made per minimum-refresh interval.
func TestVerifyJWKSRefreshRateLimited(t *testing.T) {
	key := newTestKey(t)
	jwks := newFakeJWKS(t, key)
	v := newVerifier(t, jwks.srv.URL, defaultAllowlist())
	if _, err := v.Verify(context.Background(), signToken(t, key, nil)); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got := jwks.fetch.Load(); got != 1 {
		t.Fatalf("JWKS fetched %d times, want 1", got)
	}
	// A stream of random unknown kids: only the first forces a refresh; the
	// rest are rate-limited and rejected without touching the network.
	for i := range 25 {
		tok := signTokenWithKID(t, key, fmt.Sprintf("random-kid-%d", i))
		if _, err := v.Verify(context.Background(), tok); !errors.Is(err, oidc.ErrUnauthorized) {
			t.Fatalf("random kid %d = %v, want ErrUnauthorized", i, err)
		}
	}
	if got := jwks.fetch.Load(); got > 2 {
		t.Fatalf("JWKS fetched %d times for 25 random kids, want <= 2 (rate limited)", got)
	}
}

func signTokenWithKID(t *testing.T, key *rsa.PrivateKey, kid string) string {
	t.Helper()
	now := time.Now()
	claims := oidc.Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    oidc.DefaultIssuer,
			Audience:  jwt.ClaimStrings{oidc.DefaultAudience},
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = kid
	signed, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestVerifyJWKSErrors(t *testing.T) {
	t.Run("unreachable JWKS", func(t *testing.T) {
		v := newVerifier(t, "http://127.0.0.1:1/jwks", defaultAllowlist())
		key := newTestKey(t)
		if _, err := v.Verify(context.Background(), signToken(t, key, nil)); !errors.Is(err, oidc.ErrUnauthorized) {
			t.Fatalf("Verify against dead JWKS = %v, want ErrUnauthorized", err)
		}
	})
	t.Run("non-JSON JWKS", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("not json"))
		}))
		defer srv.Close()
		v := newVerifier(t, srv.URL, defaultAllowlist())
		key := newTestKey(t)
		if _, err := v.Verify(context.Background(), signToken(t, key, nil)); !errors.Is(err, oidc.ErrUnauthorized) {
			t.Fatalf("Verify against junk JWKS = %v, want ErrUnauthorized", err)
		}
	})
	t.Run("JWKS without usable keys", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{
				map[string]string{"kid": "k1", "kty": "EC", "crv": "P-256"},
			}})
		}))
		defer srv.Close()
		v := newVerifier(t, srv.URL, defaultAllowlist())
		key := newTestKey(t)
		if _, err := v.Verify(context.Background(), signToken(t, key, nil)); !errors.Is(err, oidc.ErrUnauthorized) {
			t.Fatalf("Verify against EC-only JWKS = %v, want ErrUnauthorized", err)
		}
	})
}

func TestVerifyEmptyAllowlistIsUnconstrained(t *testing.T) {
	key := newTestKey(t)
	jwks := newFakeJWKS(t, key)
	v := newVerifier(t, jwks.srv.URL, oidc.Allowlist{})
	if _, err := v.Verify(context.Background(), signToken(t, key, func(c *oidc.Claims) {
		c.Repository = "any/repo"
		c.JobWorkflowRef = "any/where"
		c.Ref = "refs/heads/whatever"
		c.EventName = "anything"
	})); err != nil {
		t.Fatalf("Verify with empty allowlist = %v, want nil", err)
	}
}
