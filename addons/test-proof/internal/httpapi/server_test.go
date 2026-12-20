package httpapi_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/claims"
	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/httpapi"
	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/oidc"
	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/store"
)

const (
	testRepo        = "wrossmorrow/github-agent-runner"
	testTree        = "9f3c2a1b4e5d6c7a8b9c0d1e2f3a4b5c6d7e8f9a"
	testWorkflowRef = "wrossmorrow/github-agent-runner/.github/workflows/attest.yml@refs/heads/main"
	testKid         = "test-jwks-key"
)

type harness struct {
	t     *testing.T
	srv   *httptest.Server
	keys  map[string]ed25519.PublicKey
	priv  ed25519.PrivateKey
	pub   ed25519.PublicKey
	keyID string
	st    *store.Store

	// Notary-mode fixtures (nil unless the harness configured a notary).
	notaryPriv    ed25519.PrivateKey
	notaryKeyID   string
	notarySeedB64 string
	jwksURL       string
	oidcKey       *rsa.PrivateKey
}

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// newHarness builds a server with pre-signed trust keys only (no notary).
func newHarness(t *testing.T) *harness {
	t.Helper()
	return newHarnessWith(t, false)
}

// newNotaryHarness builds a server with a notary configured: an Ed25519
// signing key (whose seed is tracked so tests can assert it never leaks) and
// a fake GitHub JWKS server for OIDC verification.
func newNotaryHarness(t *testing.T) *harness {
	t.Helper()
	return newHarnessWith(t, true)
}

func newHarnessWith(t *testing.T, withNotary bool) *harness {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	keyID, err := claims.KeyID(pub)
	if err != nil {
		t.Fatalf("keyid: %v", err)
	}
	st, err := store.Open("", store.DefaultTTL)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	keys := map[string]ed25519.PublicKey{keyID: pub}
	h := &harness{t: t, keys: keys, priv: priv, pub: pub, keyID: keyID, st: st}

	opts := httpapi.Options{Store: st, TrustedKeys: keys, Logger: quietLogger()}
	if withNotary {
		notaryPub, notaryPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate notary key: %v", err)
		}
		h.notaryPriv = notaryPriv
		h.notarySeedB64 = base64.StdEncoding.EncodeToString(notaryPriv.Seed())
		h.notaryKeyID, err = claims.KeyID(notaryPub)
		if err != nil {
			t.Fatalf("notary keyid: %v", err)
		}
		h.oidcKey = newTestRSAKey(t)
		h.jwksURL = newFakeJWKS(t, h.oidcKey).URL
		verifier, err := oidc.NewVerifier(oidc.Options{
			JWKSURL:   h.jwksURL,
			Logger:    quietLogger(),
			Allowlist: defaultAllowlist(),
		})
		if err != nil {
			t.Fatalf("new verifier: %v", err)
		}
		notary, err := httpapi.NewNotary(notaryPriv, verifier)
		if err != nil {
			t.Fatalf("new notary: %v", err)
		}
		opts.Notary = notary
	}
	h.srv = httptest.NewServer(httpapi.NewServer(opts).Handler())
	t.Cleanup(func() {
		h.srv.Close()
		_ = st.Close()
	})
	return h
}

// --- fake GitHub OIDC infrastructure ---

func newTestRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	return key
}

// newFakeJWKS serves a JWKS document holding the public half of key.
func newFakeJWKS(t *testing.T, key *rsa.PrivateKey) *httptest.Server {
	t.Helper()
	n := base64.RawURLEncoding.EncodeToString(key.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString([]byte{1, 0, 1})
	doc := fmt.Sprintf(`{"keys":[{"kid":%q,"kty":"RSA","use":"sig","alg":"RS256","n":%q,"e":%q}]}`,
		testKid, n, e)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(doc))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func defaultAllowlist() oidc.Allowlist {
	return oidc.Allowlist{
		Repositories:    []string{testRepo},
		JobWorkflowRefs: []string{testWorkflowRef},
		Refs:            []string{"refs/heads/main"},
		EventNames:      []string{"workflow_dispatch"},
	}
}

// oidcToken mints an RS256 GitHub OIDC token (signed with the harness JWKS
// key) with the given overrides.
func (h *harness) oidcToken(mut func(*oidc.Claims)) string {
	h.t.Helper()
	key := h.oidcKey
	now := time.Now()
	c := oidc.Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    oidc.DefaultIssuer,
			Audience:  jwt.ClaimStrings{oidc.DefaultAudience},
			ExpiresAt: jwt.NewNumericDate(now.Add(10 * time.Minute)),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
		},
		Repository:     testRepo,
		JobWorkflowRef: testWorkflowRef,
		Ref:            "refs/heads/main",
		EventName:      "workflow_dispatch",
		RunID:          "50522735003",
		SHA:            "44ef213",
	}
	if mut != nil {
		mut(&c)
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
	tok.Header["kid"] = testKid
	signed, err := tok.SignedString(key)
	if err != nil {
		h.t.Fatalf("sign token: %v", err)
	}
	return signed
}

// --- shared request helpers ---

func (h *harness) payload() claims.ClaimPayload {
	return claims.ClaimPayload{
		Subject: claims.Subject{
			Repo:    testRepo,
			GitTree: testTree,
			Commit:  "44ef213",
		},
		Claim: claims.Claim{
			Kind:        "test-pass",
			Command:     "just check",
			CommandHash: "sha256:abcdef",
			Toolchain:   "go1.26.0/linux-amd64",
			Egress:      "blocked",
			ExitCode:    0,
			Summary:     claims.Summary{Passed: 534, Skipped: 1, DurationMS: 14200},
		},
		Issuer:    claims.Issuer{RunID: "50522735003"},
		IssuedAt:  time.Date(2026, 12, 20, 15, 10, 0, 0, time.UTC),
		ExpiresAt: time.Date(2027, 12, 21, 15, 10, 0, 0, time.UTC),
	}
}

func (h *harness) seal(t *testing.T) claims.Envelope {
	t.Helper()
	env, err := claims.Seal(h.payload(), h.priv)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	return env
}

func (h *harness) do(req *http.Request) (*http.Response, string) {
	h.t.Helper()
	resp, err := h.srv.Client().Do(req)
	if err != nil {
		h.t.Fatalf("%s %s: %v", req.Method, req.URL.Path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		h.t.Fatalf("read body: %v", err)
	}
	return resp, string(body)
}

func (h *harness) postJSON(path string, v any, bearer string) (*http.Response, string) {
	h.t.Helper()
	body, err := json.Marshal(v)
	if err != nil {
		h.t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, h.srv.URL+path, bytes.NewReader(body))
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	return h.do(req)
}

func (h *harness) get(path string) (*http.Response, string) {
	h.t.Helper()
	req, err := http.NewRequest(http.MethodGet, h.srv.URL+path, nil)
	if err != nil {
		h.t.Fatal(err)
	}
	return h.do(req)
}

type listBody struct {
	Claims  []claims.Envelope `json:"claims"`
	Pending []pendingEntry    `json:"pending"`
}

type pendingEntry struct {
	ID             int64     `json:"id"`
	Repo           string    `json:"repo"`
	GitTree        string    `json:"git_tree"`
	Kind           string    `json:"kind"`
	CommandHash    string    `json:"command_hash"`
	Toolchain      string    `json:"toolchain"`
	Status         string    `json:"status"`
	RunURL         string    `json:"run_url"`
	LeaseExpiresAt time.Time `json:"lease_expires_at"`
}

func (h *harness) listClaims() listBody {
	h.t.Helper()
	q := "/v1/claims?repo=" + testRepo + "&git_tree=" + testTree
	resp, body := h.get(q)
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("GET %s = %d: %s", q, resp.StatusCode, body)
	}
	var out listBody
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		h.t.Fatalf("decode list: %v", err)
	}
	return out
}

type postBody struct {
	ID          int64            `json:"id"`
	Envelope    *claims.Envelope `json:"envelope"`
	LeaseStatus string           `json:"lease_status"`
}

func (h *harness) publishedKeys() map[string]ed25519.PublicKey {
	h.t.Helper()
	resp, body := h.get("/.well-known/test-proof-keys.json")
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("GET well-known = %d: %s", resp.StatusCode, body)
	}
	var doc struct {
		Keys map[string]string `json:"keys"`
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		h.t.Fatalf("decode well-known: %v", err)
	}
	out := make(map[string]ed25519.PublicKey, len(doc.Keys))
	for keyID, b64 := range doc.Keys {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			h.t.Fatalf("published key %q not base64: %v", keyID, err)
		}
		if len(raw) != ed25519.PublicKeySize {
			h.t.Fatalf("published key %q is %d bytes", keyID, len(raw))
		}
		out[keyID] = ed25519.PublicKey(raw)
	}
	return out
}

func pendingReq() map[string]any {
	return map[string]any{
		"repo":         testRepo,
		"git_tree":     testTree,
		"kind":         "test-pass",
		"command_hash": "sha256:abcdef",
		"toolchain":    "go1.26.0/linux-amd64",
		"run_url":      "https://github.com/wrossmorrow/github-agent-runner/actions/runs/50522735003",
	}
}

// --- existing (pre-signed / read) tests ---

func TestHealthz(t *testing.T) {
	h := newHarness(t)
	resp, body := h.get("/healthz")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200", resp.StatusCode)
	}
	if body != "ok\n" {
		t.Fatalf("/healthz body = %q, want %q", body, "ok\n")
	}
}

func TestPresignedPostStoresAndAppearsInGet(t *testing.T) {
	h := newHarness(t)
	env := h.seal(t)
	resp, body := h.postJSON("/v1/claims", env, "")
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST status = %d, want 201: %s", resp.StatusCode, body)
	}
	var posted postBody
	if err := json.Unmarshal([]byte(body), &posted); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if posted.ID <= 0 {
		t.Fatalf("response id = %d, want positive", posted.ID)
	}
	if posted.Envelope == nil || posted.Envelope.Payload != env.Payload {
		t.Fatal("response envelope payload mismatch")
	}

	// The stored claim is returned by GET with matching filters.
	list := h.listClaims()
	if list.Pending == nil {
		t.Fatal("pending field missing from response (must be wired, possibly empty)")
	}
	if len(list.Claims) != 1 {
		t.Fatalf("claims = %d, want 1", len(list.Claims))
	}
	if list.Claims[0].Payload != env.Payload {
		t.Fatal("listed envelope payload mismatch")
	}
}

func TestGetFilters(t *testing.T) {
	h := newHarness(t)
	resp, _ := h.postJSON("/v1/claims", h.seal(t), "")
	_ = resp.Body.Close()

	base := h.srv.URL + "/v1/claims?repo=" + testRepo + "&git_tree=" + testTree
	tests := []struct {
		name string
		url  string
		want int
	}{
		{"all matching filters", base + "&kind=test-pass&command_hash=sha256%3Aabcdef&toolchain=go1.26.0%2Flinux-amd64", 1},
		{"non-matching kind", base + "&kind=lint-pass", 0},
		{"non-matching command_hash", base + "&command_hash=sha256%3Adeadbeef", 0},
		{"non-matching toolchain", base + "&toolchain=go1.25.0/linux-amd64", 0},
		{"different tree", h.srv.URL + "/v1/claims?repo=" + testRepo + "&git_tree=0000000000000000000000000000000000000000", 0},
		{"different repo", h.srv.URL + "/v1/claims?repo=other/repo&git_tree=" + testTree, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := http.Get(tc.url)
			if err != nil {
				t.Fatalf("GET: %v", err)
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}
			var list struct {
				Claims []claims.Envelope `json:"claims"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if len(list.Claims) != tc.want {
				t.Fatalf("claims = %d, want %d", len(list.Claims), tc.want)
			}
		})
	}

	t.Run("missing required params", func(t *testing.T) {
		resp, err := http.Get(h.srv.URL + "/v1/claims?kind=test-pass")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", resp.StatusCode)
		}
	})
}

func TestPresignedPostRejectsBadSignatures(t *testing.T) {
	h := newHarness(t)
	valid := h.seal(t)
	tests := []struct {
		name   string
		mutate func(env *claims.Envelope)
	}{
		{
			"tampered payload",
			func(env *claims.Envelope) {
				env.Payload = base64.StdEncoding.EncodeToString([]byte(`{"subject":{"repo":"evil/repo"}}`))
			},
		},
		{
			"tampered signature",
			func(env *claims.Envelope) {
				env.Signatures[0].Sig = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
			},
		},
		{
			"untrusted keyid",
			func(env *claims.Envelope) {
				env.Signatures[0].KeyID = "ed25519:11111111111111111111111111111111"
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := valid
			tc.mutate(&env)
			resp, _ := h.postJSON("/v1/claims", env, "")
			if resp.StatusCode < 400 || resp.StatusCode >= 500 {
				t.Fatalf("status = %d, want 4xx", resp.StatusCode)
			}
		})
	}
	// Nothing invalid was stored: a lookup by the valid key returns zero claims.
	if list := h.listClaims(); len(list.Claims) != 0 {
		t.Fatalf("claims = %d after rejecting bad envelopes, want 0", len(list.Claims))
	}
}

func TestPresignedPostRejectsMalformedBody(t *testing.T) {
	h := newHarness(t)
	for _, body := range []string{`not json`, `{}`} {
		req, err := http.NewRequest(http.MethodPost, h.srv.URL+"/v1/claims", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, _ := h.do(req)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("body %q: status = %d, want 400", body, resp.StatusCode)
		}
	}
}

func TestWellKnownKeys(t *testing.T) {
	h := newHarness(t)
	keys := h.publishedKeys()
	pub, ok := keys[h.keyID]
	if !ok {
		t.Fatalf("keys map missing keyid %q: %+v", h.keyID, keys)
	}
	if !bytes.Equal(pub, h.pub) {
		t.Fatal("published pubkey does not match the configured key")
	}
}

func TestParseTrustedKeys(t *testing.T) {
	h := newHarness(t)
	spec := h.keyID + "=" + base64.StdEncoding.EncodeToString(h.pub)
	keys, err := httpapi.ParseTrustedKeys(spec + ", ,")
	if err != nil {
		t.Fatalf("ParseTrustedKeys: %v", err)
	}
	pub, ok := keys[h.keyID]
	if !ok || !bytes.Equal(pub, h.pub) {
		t.Fatalf("parsed keys = %v", keys)
	}
	for _, bad := range []string{
		"garbage",
		"not-a-keyid=" + base64.StdEncoding.EncodeToString(h.pub),
		h.keyID + "=tooshort",
		h.keyID + "=" + base64.StdEncoding.EncodeToString(make([]byte, 8)),
		// Well-formed keyid that does not match the pubkey.
		"ed25519:00000000000000000000000000000000=" + base64.StdEncoding.EncodeToString(h.pub),
	} {
		if _, err := httpapi.ParseTrustedKeys(bad); err == nil {
			t.Fatalf("ParseTrustedKeys accepted %q", bad)
		}
	}
}

// TestPresignedPostRejectsInvalidPayloadSchema checks that a correctly signed
// envelope whose payload fails ClaimPayload.Validate is rejected with 4xx and
// never stored (README contract).
func TestPresignedPostRejectsInvalidPayloadSchema(t *testing.T) {
	h := newHarness(t)
	bad := h.payload()
	bad.Subject.Repo = "" // invalid: subject.repo is required
	env, err := claims.Seal(bad, h.priv)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	resp, _ := h.postJSON("/v1/claims", env, "")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 for signed-but-invalid payload", resp.StatusCode)
	}
	if list := h.listClaims(); len(list.Claims) != 0 {
		t.Fatalf("claims = %d after rejecting invalid payload, want 0", len(list.Claims))
	}
}

// --- notary-mode tests ---

func TestNotaryPostStoresVerifiableClaim(t *testing.T) {
	h := newNotaryHarness(t)
	payload := h.payload()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, h.srv.URL+"/v1/claims", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+h.oidcToken(nil))
	resp, respBody := h.do(req)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("notary POST status = %d, want 201: %s", resp.StatusCode, respBody)
	}
	var posted postBody
	if err := json.Unmarshal([]byte(respBody), &posted); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if posted.ID <= 0 || posted.Envelope == nil {
		t.Fatalf("response = %+v, want id and envelope", posted)
	}
	// The envelope must verify against the notary's published public key
	// (/.well-known/test-proof-keys.json), and the payload must round-trip.
	published := h.publishedKeys()
	if _, ok := published[h.notaryKeyID]; !ok {
		t.Fatalf("well-known keys missing notary keyid %q: %+v", h.notaryKeyID, published)
	}
	verified, err := claims.Verify(*posted.Envelope, func(keyID string) (ed25519.PublicKey, bool) {
		pub, ok := published[keyID]
		return pub, ok
	})
	if err != nil {
		t.Fatalf("envelope does not verify against published keys: %v", err)
	}
	if verified.Subject.GitTree != testTree || verified.Claim.Kind != "test-pass" {
		t.Fatalf("verified payload mismatch: %+v", verified)
	}
	// The private key must never appear in any response body.
	if strings.Contains(respBody, h.notarySeedB64) ||
		strings.Contains(respBody, base64.StdEncoding.EncodeToString(h.notaryPriv.Seed())) {
		t.Fatal("response leaked the notary private key seed")
	}
	// And the stored claim shows up in GET.
	list := h.listClaims()
	if len(list.Claims) != 1 {
		t.Fatalf("claims = %d, want 1", len(list.Claims))
	}
}

// TestNotaryPostBindsPayloadToIdentity checks §3.3 identity binding: the
// notary only seals claims asserting the caller's verified repo/workflow/run.
// Missing identity fields are filled from the token; mismatches are rejected
// with 403 and never stored or signed.
func TestNotaryPostBindsPayloadToIdentity(t *testing.T) {
	h := newNotaryHarness(t)
	token := h.oidcToken(nil)

	mismatches := []struct {
		name   string
		mutate func(*claims.ClaimPayload)
	}{
		{"subject.repo", func(p *claims.ClaimPayload) { p.Subject.Repo = "evil/repo" }},
		{"issuer.run_id", func(p *claims.ClaimPayload) { p.Issuer.RunID = "999999999" }},
		{"issuer.workflow_ref", func(p *claims.ClaimPayload) {
			p.Issuer.WorkflowRef = "evil/repo/.github/workflows/evil.yml@refs/heads/evil"
		}},
	}
	for _, tc := range mismatches {
		t.Run("rejects mismatched "+tc.name, func(t *testing.T) {
			p := h.payload()
			tc.mutate(&p)
			resp, body := h.postJSON("/v1/claims", p, token)
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status = %d, want 403: %s", resp.StatusCode, body)
			}
		})
	}
	if list := h.listClaims(); len(list.Claims) != 0 {
		t.Fatalf("claims = %d after identity mismatches, want 0", len(list.Claims))
	}

	// Missing identity fields are filled from the verified token before
	// sealing, so the stored envelope proves the notary's own run identity.
	sparse := h.payload()
	sparse.Subject.Repo = ""
	sparse.Issuer = claims.Issuer{}
	resp, body := h.postJSON("/v1/claims", sparse, token)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status = %d, want 201: %s", resp.StatusCode, body)
	}
	var posted postBody
	if err := json.Unmarshal([]byte(body), &posted); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if posted.Envelope == nil {
		t.Fatal("response envelope missing")
	}
	published := h.publishedKeys()
	verified, err := claims.Verify(*posted.Envelope, func(keyID string) (ed25519.PublicKey, bool) {
		pub, ok := published[keyID]
		return pub, ok
	})
	if err != nil {
		t.Fatalf("envelope does not verify: %v", err)
	}
	if verified.Subject.Repo != testRepo {
		t.Errorf("subject.repo = %q, want %q", verified.Subject.Repo, testRepo)
	}
	if verified.Issuer.RunID != "50522735003" {
		t.Errorf("issuer.run_id = %q, want 50522735003", verified.Issuer.RunID)
	}
	if verified.Issuer.WorkflowRef != testWorkflowRef {
		t.Errorf("issuer.workflow_ref = %q, want %q", verified.Issuer.WorkflowRef, testWorkflowRef)
	}
	if !strings.Contains(verified.Issuer.RunURL, "50522735003") {
		t.Errorf("issuer.run_url = %q, want a derived run URL", verified.Issuer.RunURL)
	}
}

// TestNotaryFailedResponseOmitsID checks that an exit_code != 0 submission
// (stored as a failed lease transition, not a claim) serializes without an
// "id" field, so clients can key on id > 0 for stored claims.
func TestNotaryFailedResponseOmitsID(t *testing.T) {
	h := newNotaryHarness(t)
	failed := h.payload()
	failed.Claim.ExitCode = 1
	resp, body := h.postJSON("/v1/claims", failed, h.oidcToken(nil))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", resp.StatusCode, body)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if _, ok := doc["id"]; ok {
		t.Fatalf("failed submission response contains an id field: %s", body)
	}
	if doc["lease_status"] != store.LeaseFailed {
		t.Fatalf("lease_status = %v, want %q", doc["lease_status"], store.LeaseFailed)
	}
}

func TestNotaryPostRejectsBadTokens(t *testing.T) {
	h := newNotaryHarness(t)
	payload := h.payload()
	tests := []struct {
		name   string
		mutate func(*oidc.Claims)
		want   int
	}{
		{"non-allowlisted workflow", func(c *oidc.Claims) {
			c.JobWorkflowRef = "evil/repo/.github/workflows/attest.yml@refs/heads/main"
		}, http.StatusForbidden},
		{"wrong repository", func(c *oidc.Claims) { c.Repository = "evil/repo" }, http.StatusForbidden},
		{"wrong ref", func(c *oidc.Claims) { c.Ref = "refs/heads/evil" }, http.StatusForbidden},
		{"expired token", func(c *oidc.Claims) {
			c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Hour))
		}, http.StatusUnauthorized},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp, _ := h.postJSON("/v1/claims", payload, h.oidcToken(tc.mutate))
			if resp.StatusCode != tc.want {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.want)
			}
		})
	}
	// A token signed by a foreign key fails signature validation.
	foreign := newTestRSAKey(t)
	now := time.Now()
	claimsSet := oidc.Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    oidc.DefaultIssuer,
			Audience:  jwt.ClaimStrings{oidc.DefaultAudience},
			ExpiresAt: jwt.NewNumericDate(now.Add(10 * time.Minute)),
		},
		Repository: testRepo,
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claimsSet)
	tok.Header["kid"] = testKid
	signed, err := tok.SignedString(foreign)
	if err != nil {
		t.Fatal(err)
	}
	resp, _ := h.postJSON("/v1/claims", payload, signed)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad signature status = %d, want 401", resp.StatusCode)
	}
	if list := h.listClaims(); len(list.Claims) != 0 {
		t.Fatalf("claims = %d after rejecting tokens, want 0", len(list.Claims))
	}
}

func TestNotaryPostRequiresBearerToken(t *testing.T) {
	h := newNotaryHarness(t)
	// Without Authorization the server treats POST /v1/claims as pre-signed
	// mode: a bare ClaimPayload is not a DSSE envelope and is rejected.
	resp, _ := h.postJSON("/v1/claims", h.payload(), "")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bare ClaimPayload without Authorization = %d, want 400 (pre-signed path)", resp.StatusCode)
	}
	// POST /v1/claims/pending always requires a valid OIDC identity.
	if resp, _ := h.postJSON("/v1/claims/pending", pendingReq(), ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("pending without Authorization = %d, want 401", resp.StatusCode)
	}
	if resp, _ := h.postJSON("/v1/claims/pending", pendingReq(), "malformed-token"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("pending with malformed token = %d, want 401", resp.StatusCode)
	}
}

func TestNotaryPendingLeaseLifecycle(t *testing.T) {
	h := newNotaryHarness(t)
	token := h.oidcToken(nil)

	// Acquire a pending lease.
	resp, body := h.postJSON("/v1/claims/pending", pendingReq(), token)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("pending status = %d, want 201: %s", resp.StatusCode, body)
	}
	var lease pendingEntry
	if err := json.Unmarshal([]byte(body), &lease); err != nil {
		t.Fatalf("decode lease: %v", err)
	}
	if lease.Status != store.LeasePending || lease.ID <= 0 {
		t.Fatalf("lease = %+v, want pending with positive id", lease)
	}
	if lease.LeaseExpiresAt.IsZero() {
		t.Fatal("lease_expires_at missing")
	}

	// The lease shows up in GET /v1/claims as an active pending entry.
	list := h.listClaims()
	if len(list.Pending) != 1 {
		t.Fatalf("pending = %d, want 1", len(list.Pending))
	}
	if list.Pending[0].ID != lease.ID || list.Pending[0].Status != store.LeasePending {
		t.Fatalf("listed pending = %+v", list.Pending[0])
	}
	if !strings.Contains(list.Pending[0].RunURL, "actions/runs/") {
		t.Fatalf("pending lease run_url = %q", list.Pending[0].RunURL)
	}

	// A second pending acquire from the same run is an idempotent refresh:
	// same lease id, still exactly one pending entry.
	resp, body = h.postJSON("/v1/claims/pending", pendingReq(), token)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("second pending status = %d, want 201: %s", resp.StatusCode, body)
	}
	var refreshed pendingEntry
	if err := json.Unmarshal([]byte(body), &refreshed); err != nil {
		t.Fatalf("decode refreshed lease: %v", err)
	}
	if refreshed.ID != lease.ID {
		t.Fatalf("refreshed lease id = %d, want same id %d", refreshed.ID, lease.ID)
	}
	if list := h.listClaims(); len(list.Pending) != 1 {
		t.Fatalf("pending = %d after idempotent refresh, want 1", len(list.Pending))
	}

	// A successful notary submission transitions the lease to verified.
	resp, body = h.postJSON("/v1/claims", h.payload(), token)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("notary POST status = %d, want 201: %s", resp.StatusCode, body)
	}
	var posted postBody
	if err := json.Unmarshal([]byte(body), &posted); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if posted.LeaseStatus != store.LeaseVerified {
		t.Fatalf("lease_status = %q, want %q", posted.LeaseStatus, store.LeaseVerified)
	}
	list = h.listClaims()
	if len(list.Pending) != 0 {
		t.Fatalf("pending = %d after verified transition, want 0", len(list.Pending))
	}
	if len(list.Claims) != 1 {
		t.Fatalf("claims = %d, want 1", len(list.Claims))
	}
}

func TestNotaryPendingNonZeroExitFailsLease(t *testing.T) {
	h := newNotaryHarness(t)
	token := h.oidcToken(nil)
	if resp, body := h.postJSON("/v1/claims/pending", pendingReq(), token); resp.StatusCode != http.StatusCreated {
		t.Fatalf("pending status = %d: %s", resp.StatusCode, body)
	}

	failed := h.payload()
	failed.Claim.ExitCode = 1
	resp, body := h.postJSON("/v1/claims", failed, token)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("failed claim status = %d, want 200: %s", resp.StatusCode, body)
	}
	var posted postBody
	if err := json.Unmarshal([]byte(body), &posted); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if posted.LeaseStatus != store.LeaseFailed {
		t.Fatalf("lease_status = %q, want %q", posted.LeaseStatus, store.LeaseFailed)
	}
	if posted.ID != 0 || posted.Envelope != nil {
		t.Fatalf("failed claim response = %+v, want no id and no envelope", posted)
	}
	// The failed run is not a verified claim and no longer an active lease.
	list := h.listClaims()
	if len(list.Claims) != 0 {
		t.Fatalf("claims = %d after failed run, want 0", len(list.Claims))
	}
	if len(list.Pending) != 0 {
		t.Fatalf("pending = %d after failed transition, want 0", len(list.Pending))
	}
}

func TestNotaryExpiredLeaseReadsAsMiss(t *testing.T) {
	h := newNotaryHarness(t)
	token := h.oidcToken(nil)
	// Pin a deterministic store clock so lease expiry is testable.
	base := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	clock := base
	h.st.SetNow(func() time.Time { return clock })
	if resp, body := h.postJSON("/v1/claims/pending", pendingReq(), token); resp.StatusCode != http.StatusCreated {
		t.Fatalf("pending status = %d: %s", resp.StatusCode, body)
	}
	// Advance the store clock past the lease TTL: the lease must read as a
	// miss (§4) and a fresh acquire must create a new lease row.
	clock = base.Add(11 * time.Minute)
	if list := h.listClaims(); len(list.Pending) != 0 {
		t.Fatalf("pending = %d after lease expiry, want 0", len(list.Pending))
	}
	resp, body := h.postJSON("/v1/claims/pending", pendingReq(), token)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("re-acquire status = %d: %s", resp.StatusCode, body)
	}
	var lease pendingEntry
	if err := json.Unmarshal([]byte(body), &lease); err != nil {
		t.Fatalf("decode lease: %v", err)
	}
	if list := h.listClaims(); len(list.Pending) != 1 || list.Pending[0].ID != lease.ID {
		t.Fatalf("pending after re-acquire = %+v, want one entry id=%d", list.Pending, lease.ID)
	}
}

func TestNotaryPendingRejectsNonAllowlistedCallers(t *testing.T) {
	h := newNotaryHarness(t)
	tests := []struct {
		name   string
		mutate func(*oidc.Claims)
		want   int
	}{
		{"non-allowlisted workflow", func(c *oidc.Claims) {
			c.JobWorkflowRef = "evil/repo/.github/workflows/attest.yml@refs/heads/main"
		}, http.StatusForbidden},
		{"wrong repository", func(c *oidc.Claims) { c.Repository = "evil/repo" }, http.StatusForbidden},
		{"wrong event", func(c *oidc.Claims) { c.EventName = "pull_request" }, http.StatusForbidden},
		{"expired token", func(c *oidc.Claims) {
			c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Hour))
		}, http.StatusUnauthorized},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp, _ := h.postJSON("/v1/claims/pending", pendingReq(), h.oidcToken(tc.mutate))
			if resp.StatusCode != tc.want {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.want)
			}
		})
	}
	// Untrusted callers could not park any lease.
	if list := h.listClaims(); len(list.Pending) != 0 {
		t.Fatalf("pending = %d after rejected acquires, want 0", len(list.Pending))
	}
}

func TestNotaryPendingRejectsForeignRepo(t *testing.T) {
	h := newNotaryHarness(t)
	req := pendingReq()
	req["repo"] = "evil/repo" // the token's repository is testRepo
	resp, body := h.postJSON("/v1/claims/pending", req, h.oidcToken(nil))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403: %s", resp.StatusCode, body)
	}
	if list := h.listClaims(); len(list.Pending) != 0 {
		t.Fatalf("pending = %d after foreign-repo acquire, want 0", len(list.Pending))
	}
}

func TestNotaryPendingValidatesRequest(t *testing.T) {
	h := newNotaryHarness(t)
	token := h.oidcToken(nil)
	for _, bad := range []map[string]any{
		{"git_tree": testTree, "kind": "test-pass", "command_hash": "sha256:abcdef"}, // no repo
		{"repo": testRepo, "kind": "test-pass", "command_hash": "sha256:abcdef"},     // no git_tree
		{"repo": testRepo, "git_tree": testTree, "command_hash": "sha256:abcdef"},    // no kind
		{"repo": testRepo, "git_tree": testTree, "kind": "test-pass"},                // no command_hash
	} {
		resp, body := h.postJSON("/v1/claims/pending", bad, token)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("body %v: status = %d, want 400: %s", bad, resp.StatusCode, body)
		}
	}
}

func TestNotaryDisabledRejectsWithNotImplemented(t *testing.T) {
	h := newHarness(t) // no notary configured; the token itself is never verified
	token := "dummy-token-not-verified"
	if resp, _ := h.postJSON("/v1/claims", h.payload(), token); resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("notary POST = %d, want 501 when notary is not configured", resp.StatusCode)
	}
	if resp, _ := h.postJSON("/v1/claims/pending", pendingReq(), token); resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("pending POST = %d, want 501 when notary is not configured", resp.StatusCode)
	}
}

func TestParseSigningKey(t *testing.T) {
	_, want, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Inline base64 raw seed.
	got, err := httpapi.ParseSigningKey(base64.StdEncoding.EncodeToString(want.Seed()))
	if err != nil {
		t.Fatalf("parse inline seed: %v", err)
	}
	if !got.Public().(ed25519.PublicKey).Equal(want.Public().(ed25519.PublicKey)) {
		t.Fatal("inline seed round-trip mismatch")
	}
	// Key file (raw seed bytes).
	file := t.TempDir() + "/notary.key"
	if err := writeFile(file, want.Seed()); err != nil {
		t.Fatal(err)
	}
	got, err = httpapi.ParseSigningKey(file)
	if err != nil {
		t.Fatalf("parse key file: %v", err)
	}
	if !got.Public().(ed25519.PublicKey).Equal(want.Public().(ed25519.PublicKey)) {
		t.Fatal("key file round-trip mismatch")
	}
	for _, bad := range []string{"", "not base64!!", base64.StdEncoding.EncodeToString([]byte("short"))} {
		if _, err := httpapi.ParseSigningKey(bad); err == nil {
			t.Fatalf("ParseSigningKey accepted %q", bad)
		}
	}
}

func writeFile(path string, data []byte) error {
	return os.WriteFile(path, data, 0o600)
}
