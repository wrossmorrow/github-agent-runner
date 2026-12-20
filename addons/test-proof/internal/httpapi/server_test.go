package httpapi_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/claims"
	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/httpapi"
	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/store"
)

type harness struct {
	t     *testing.T
	srv   *httptest.Server
	keys  map[string]ed25519.PublicKey
	priv  ed25519.PrivateKey
	pub   ed25519.PublicKey
	keyID string
	st    *store.Store
}

func newHarness(t *testing.T) *harness {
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
	srv := httptest.NewServer(httpapi.NewServer(st, keys, nil).Handler())
	t.Cleanup(func() {
		srv.Close()
		_ = st.Close()
	})
	return &harness{t: t, srv: srv, keys: keys, priv: priv, pub: pub, keyID: keyID, st: st}
}

func (h *harness) payload() claims.ClaimPayload {
	return claims.ClaimPayload{
		Subject: claims.Subject{
			Repo:    "wrossmorrow/github-agent-runner",
			GitTree: "9f3c2a1b4e5d6c7a8b9c0d1e2f3a4b5c6d7e8f9a",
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

func TestHealthz(t *testing.T) {
	h := newHarness(t)
	resp, err := http.Get(h.srv.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200", resp.StatusCode)
	}
	var body bytes.Buffer
	if _, err := body.ReadFrom(resp.Body); err != nil {
		t.Fatal(err)
	}
	if body.String() != "ok\n" {
		t.Fatalf("/healthz body = %q, want %q", body.String(), "ok\n")
	}
}

func TestPresignedPostStoresAndAppearsInGet(t *testing.T) {
	h := newHarness(t)
	env := h.seal(t)
	body, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post(h.srv.URL+"/v1/claims", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST /v1/claims: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST status = %d, want 201", resp.StatusCode)
	}
	var posted struct {
		ID       int64           `json:"id"`
		Envelope claims.Envelope `json:"envelope"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&posted); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if posted.ID <= 0 {
		t.Fatalf("response id = %d, want positive", posted.ID)
	}
	if posted.Envelope.Payload != env.Payload {
		t.Fatal("response envelope payload mismatch")
	}

	// The stored claim is returned by GET with matching filters.
	q := h.srv.URL + "/v1/claims?repo=wrossmorrow/github-agent-runner&git_tree=" +
		"9f3c2a1b4e5d6c7a8b9c0d1e2f3a4b5c6d7e8f9a&kind=test-pass&command_hash=sha256%3Aabcdef&toolchain=go1.26.0%2Flinux-amd64"
	resp, err = http.Get(q)
	if err != nil {
		t.Fatalf("GET /v1/claims: %v", err)
	}
	defer resp.Body.Close()
	var list struct {
		Claims  []claims.Envelope `json:"claims"`
		Pending []json.RawMessage `json:"pending"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		t.Fatalf("decode list: %v", err)
	}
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
	// Store one claim.
	body, err := json.Marshal(h.seal(t))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post(h.srv.URL+"/v1/claims", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	base := h.srv.URL + "/v1/claims?repo=wrossmorrow/github-agent-runner&git_tree=9f3c2a1b4e5d6c7a8b9c0d1e2f3a4b5c6d7e8f9a"
	tests := []struct {
		name string
		url  string
		want int
	}{
		{"all matching filters", base + "&kind=test-pass&command_hash=sha256%3Aabcdef&toolchain=go1.26.0%2Flinux-amd64", 1},
		{"non-matching kind", base + "&kind=lint-pass", 0},
		{"non-matching command_hash", base + "&command_hash=sha256%3Adeadbeef", 0},
		{"non-matching toolchain", base + "&toolchain=go1.25.0/linux-amd64", 0},
		{"different tree", h.srv.URL + "/v1/claims?repo=wrossmorrow/github-agent-runner&git_tree=" + "0000000000000000000000000000000000000000", 0},
		{"different repo", h.srv.URL + "/v1/claims?repo=other/repo&git_tree=9f3c2a1b4e5d6c7a8b9c0d1e2f3a4b5c6d7e8f9a", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := http.Get(tc.url)
			if err != nil {
				t.Fatalf("GET: %v", err)
			}
			defer resp.Body.Close()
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
		defer resp.Body.Close()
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
			body, err := json.Marshal(env)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := http.Post(h.srv.URL+"/v1/claims", "application/json", bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode < 400 || resp.StatusCode >= 500 {
				t.Fatalf("status = %d, want 4xx", resp.StatusCode)
			}
		})
	}
	// Nothing invalid was stored: a lookup by the valid key returns zero claims.
	resp, err := http.Get(h.srv.URL + "/v1/claims?repo=wrossmorrow/github-agent-runner&git_tree=9f3c2a1b4e5d6c7a8b9c0d1e2f3a4b5c6d7e8f9a")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var list struct {
		Claims []claims.Envelope `json:"claims"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		t.Fatal(err)
	}
	if len(list.Claims) != 0 {
		t.Fatalf("claims = %d after rejecting bad envelopes, want 0", len(list.Claims))
	}
}

func TestPresignedPostRejectsMalformedBody(t *testing.T) {
	h := newHarness(t)
	for _, body := range []string{`not json`, `{}`} {
		resp, err := http.Post(h.srv.URL+"/v1/claims", "application/json", bytes.NewReader([]byte(body)))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("body %q: status = %d, want 400", body, resp.StatusCode)
		}
	}
}

func TestWellKnownKeys(t *testing.T) {
	h := newHarness(t)
	resp, err := http.Get(h.srv.URL + "/.well-known/test-proof-keys.json")
	if err != nil {
		t.Fatalf("GET well-known: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var doc struct {
		Keys map[string]string `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatalf("decode: %v", err)
	}
	pub, ok := doc.Keys[h.keyID]
	if !ok {
		t.Fatalf("keys map missing keyid %q: %+v", h.keyID, doc.Keys)
	}
	raw, err := base64.StdEncoding.DecodeString(pub)
	if err != nil {
		t.Fatalf("published pubkey not base64: %v", err)
	}
	if !bytes.Equal(raw, h.pub) {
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
	body, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post(h.srv.URL+"/v1/claims", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST /v1/claims: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 for signed-but-invalid payload", resp.StatusCode)
	}
	// Nothing was stored: a lookup matching the tree returns zero claims.
	resp2, err := http.Get(h.srv.URL + "/v1/claims?repo=any&git_tree=9f3c2a1b4e5d6c7a8b9c0d1e2f3a4b5c6d7e8f9a")
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	var list struct {
		Claims []claims.Envelope `json:"claims"`
	}
	if err := json.NewDecoder(resp2.Body).Decode(&list); err != nil {
		t.Fatal(err)
	}
	if len(list.Claims) != 0 {
		t.Fatalf("claims = %d after rejecting invalid payload, want 0", len(list.Claims))
	}
}
