package claims_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/claims"
)

func testPayload(t *testing.T) claims.ClaimPayload {
	t.Helper()
	return claims.ClaimPayload{
		Subject: claims.Subject{
			Repo:    "wrossmorrow/github-agent-runner",
			GitTree: "9f3c2a1b4e5d6c7a8b9c0d1e2f3a4b5c6d7e8f9a",
			Commit:  "44ef213",
		},
		Claim: claims.Claim{
			Kind:        "test-pass",
			Command:     "just check",
			CommandHash: "sha256:0123456789abcdef",
			Toolchain:   "go1.26.0/linux-amd64@sha256:abc",
			Egress:      "blocked",
			ExitCode:    0,
			Summary:     claims.Summary{Passed: 534, Failed: 0, Skipped: 1, DurationMS: 14200},
		},
		Issuer: claims.Issuer{
			WorkflowRef: "wrossmorrow/github-agent-runner/.github/workflows/ci.yml@refs/heads/main",
			RunID:       "50522735003",
			RunURL:      "https://github.com/wrossmorrow/github-agent-runner/actions/runs/50522735003",
		},
		IssuedAt:  time.Date(2026, 12, 20, 15, 10, 0, 0, time.UTC),
		ExpiresAt: time.Date(2026, 12, 21, 15, 10, 0, 0, time.UTC),
	}
}

func TestSealVerifyRoundTrip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	payload := testPayload(t)
	env, err := claims.Seal(payload, priv)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if env.PayloadType != claims.PayloadType {
		t.Fatalf("payloadType = %q, want %q", env.PayloadType, claims.PayloadType)
	}
	keyID, err := claims.KeyID(pub)
	if err != nil {
		t.Fatalf("keyid: %v", err)
	}
	if len(env.Signatures) != 1 || env.Signatures[0].KeyID != keyID {
		t.Fatalf("signatures = %+v, want single signature with keyid %q", env.Signatures, keyID)
	}
	got, err := claims.Verify(env, func(id string) (ed25519.PublicKey, bool) {
		return pub, id == keyID
	})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if *got != payload {
		t.Fatalf("verified payload %+v != original %+v", *got, payload)
	}
}

func TestVerifyRejectsTamperedPayload(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	env, err := claims.Seal(testPayload(t), priv)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	tampered := env
	tampered.Payload = base64.StdEncoding.EncodeToString([]byte(`{"subject":{"repo":"evil/repo","git_tree":"tampered"}}`))
	if _, err := claims.Verify(tampered, trustedLookup(pub)); err == nil {
		t.Fatal("verify accepted a tampered payload")
	}
}

func TestVerifyRejectsTamperedSignature(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	env, err := claims.Seal(testPayload(t), priv)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	tampered := env
	tampered.Signatures[0].Sig = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	if _, err := claims.Verify(tampered, trustedLookup(pub)); err == nil {
		t.Fatal("verify accepted a tampered signature")
	}
}

func TestVerifyRejectsWrongKey(t *testing.T) {
	priv, err := newKey(t)
	if err != nil {
		t.Fatal(err)
	}
	otherPriv, err := newKey(t)
	if err != nil {
		t.Fatal(err)
	}
	env, err := claims.Seal(testPayload(t), priv)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	// Only trust the other key: the keyid is bound to the signing key, so
	// verification must fail.
	if _, err := claims.Verify(env, trustedLookup(otherPriv.Public().(ed25519.PublicKey))); err == nil {
		t.Fatal("verify accepted an envelope signed by an untrusted key")
	}
}

func TestVerifyRejectsKeyidMismatch(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	env, err := claims.Seal(testPayload(t), priv)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	// Publish the key under a different keyid: the envelope's keyid must not
	// resolve, and a keyid claiming a mismatched key must be rejected.
	fakeKeyID := "ed25519:00000000000000000000000000000000"
	tampered := env
	tampered.Signatures[0].KeyID = fakeKeyID
	if _, err := claims.Verify(tampered, trustedLookup(pub)); err == nil {
		t.Fatal("verify accepted an envelope with a mismatched keyid")
	}
	_ = fakeKeyID
}

func TestVerifyRejectsBadEnvelopeShape(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	env, err := claims.Seal(testPayload(t), priv)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	wrongType := env
	wrongType.PayloadType = "application/vnd.other.claim.v1+json"
	if _, err := claims.Verify(wrongType, trustedLookup(pub)); err == nil {
		t.Fatal("verify accepted a foreign payloadType")
	}
	noSigs := env
	noSigs.Signatures = nil
	if _, err := claims.Verify(noSigs, trustedLookup(pub)); err == nil {
		t.Fatal("verify accepted an envelope without signatures")
	}
	badB64 := env
	badB64.Payload = "not-base64!!!"
	if _, err := claims.Verify(badB64, trustedLookup(pub)); err == nil {
		t.Fatal("verify accepted a non-base64 payload")
	}
}

func TestKeyIDFormat(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	keyID, err := claims.KeyID(pub)
	if err != nil {
		t.Fatalf("keyid: %v", err)
	}
	if !strings.HasPrefix(keyID, "ed25519:") {
		t.Fatalf("keyid %q missing ed25519: prefix", keyID)
	}
	if !claims.ValidKeyID(keyID) {
		t.Fatalf("ValidKeyID rejected %q", keyID)
	}
	// Deterministic for the same key.
	again, err := claims.KeyID(pub)
	if err != nil || again != keyID {
		t.Fatalf("keyid not deterministic: %q vs %q (err %v)", keyID, again, err)
	}
	for _, bad := range []string{"", "ed25519:", "ed25519:zz", "sha256:00000000000000000000000000000000", "ed25519:00"} {
		if claims.ValidKeyID(bad) {
			t.Fatalf("ValidKeyID accepted %q", bad)
		}
	}
	if _, err := claims.KeyID(ed25519.PublicKey(make([]byte, 16))); err == nil {
		t.Fatal("KeyID accepted a wrong-length public key")
	}
}

func TestPayloadJSONShape(t *testing.T) {
	body, err := json.Marshal(testPayload(t))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, field := range []string{"subject", "claim", "issuer", "issued_at", "expires_at"} {
		if _, ok := m[field]; !ok {
			t.Fatalf("payload JSON missing %q", field)
		}
	}
	subject := m["subject"].(map[string]any)
	for _, field := range []string{"repo", "git_tree", "commit"} {
		if _, ok := subject[field]; !ok {
			t.Fatalf("subject JSON missing %q", field)
		}
	}
	claim := m["claim"].(map[string]any)
	for _, field := range []string{"kind", "command", "command_hash", "toolchain", "egress", "exit_code", "summary"} {
		if _, ok := claim[field]; !ok {
			t.Fatalf("claim JSON missing %q", field)
		}
	}
}

func TestPayloadValidate(t *testing.T) {
	if err := testPayload(t).Validate(); err != nil {
		t.Fatalf("valid payload rejected: %v", err)
	}
	bad := testPayload(t)
	bad.Subject.Repo = ""
	if err := bad.Validate(); err == nil {
		t.Fatal("Validate accepted a payload without repo")
	}
	bad = testPayload(t)
	bad.IssuedAt = time.Time{}
	if err := bad.Validate(); err == nil {
		t.Fatal("Validate accepted a payload without issued_at")
	}
	bad = testPayload(t)
	bad.ExpiresAt = bad.IssuedAt.Add(-time.Hour)
	if err := bad.Validate(); err == nil {
		t.Fatal("Validate accepted expires_at before issued_at")
	}
	bad = testPayload(t)
	bad.ExpiresAt = time.Time{} // zero allowed; store applies default TTL
	if err := bad.Validate(); err != nil {
		t.Fatalf("Validate rejected zero expires_at: %v", err)
	}
}

func newKey(t *testing.T) (ed25519.PrivateKey, error) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	return priv, err
}

func trustedLookup(pub ed25519.PublicKey) func(string) (ed25519.PublicKey, bool) {
	return func(id string) (ed25519.PublicKey, bool) {
		keyID, err := claims.KeyID(pub)
		if err != nil || id != keyID {
			return nil, false
		}
		return pub, true
	}
}

func TestPAEFormat(t *testing.T) {
	got := string(claims.PAE("application/vnd.agentrunner.claim.v1+json", []byte("hi")))
	want := "DSSEv1 41 application/vnd.agentrunner.claim.v1+json 2 hi"
	if got != want {
		t.Fatalf("PAE = %q, want %q", got, want)
	}
}

// TestSealSignsDSSEPAE verifies the signature covers the DSSE Pre-Authentication
// Encoding of (payloadType, payload), so any standard DSSE verifier (dsse-go,
// in-toto tooling) accepts the envelope.
func TestSealSignsDSSEPAE(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	env, err := claims.Seal(testPayload(t), priv)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	body, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	tbs := fmt.Sprintf("DSSEv1 %d %s %d ", len(env.PayloadType), env.PayloadType, len(body)) + string(body)
	if !ed25519.Verify(pub, []byte(tbs), raw) {
		t.Fatal("signature does not cover PAE(payloadType, payload): a standard DSSE verifier would reject it")
	}
	if ed25519.Verify(pub, body, raw) {
		t.Fatal("signature also verifies over the raw payload; payloadType is not bound")
	}
}

// TestVerifyRejectsMalformedTrustedKey ensures a trusted key of the wrong
// length is an error rather than a panic in ed25519.Verify.
func TestVerifyRejectsMalformedTrustedKey(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	env, err := claims.Seal(testPayload(t), priv)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	keyID, err := claims.KeyID(pub)
	if err != nil {
		t.Fatalf("keyid: %v", err)
	}
	if _, err := claims.Verify(env, func(id string) (ed25519.PublicKey, bool) {
		if id == keyID {
			return ed25519.PublicKey(make([]byte, 16)), true
		}
		return nil, false
	}); err == nil {
		t.Fatal("verify accepted a trusted key of the wrong length")
	}
}
