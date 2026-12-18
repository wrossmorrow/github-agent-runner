package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func generateTestKey(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating test RSA key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshaling test key: %v", err)
	}
	pemPath := filepath.Join(t.TempDir(), "key.pem")
	body := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(pemPath, body, 0o600); err != nil {
		t.Fatalf("writing test key: %v", err)
	}
	return key, pemPath
}

func writeOut(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "termination-log")
}

func runCheck(t *testing.T, srvURL, keyPath string) report {
	t.Helper()
	out := writeOut(t)
	opts := options{
		privateKeyFile: keyPath,
		appID:          "12345",
		installationID: "6789",
		apiURL:         srvURL,
		out:            out,
		timeout:        10 * time.Second,
	}
	// Reported failures must exit 0, i.e. check returns nil.
	if err := check(opts); err != nil {
		t.Fatalf("check returned error (expected exit 0 with failure payload): %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("reading report: %v", err)
	}
	if len(data) > maxPayloadBytes {
		t.Fatalf("report is %d bytes, want <= %d", len(data), maxPayloadBytes)
	}
	var rep map[string]json.RawMessage
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatalf("report is not valid JSON (%q): %v", data, err)
	}
	return mustDecodeReport(t, data)
}

func mustDecodeReport(t *testing.T, data []byte) report {
	t.Helper()
	var rep report
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatalf("decoding report: %v", err)
	}
	return rep
}

// decodeJWTClaims pulls the header/claims out of a bearer token the way the
// server side of a JWT assertion would, without verifying the signature.
func decodeJWTClaims(t *testing.T, authHeader string) (header map[string]string, claims map[string]json.RawMessage) {
	t.Helper()
	token := strings.TrimPrefix(authHeader, "Bearer ")
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("bearer token is not a 3-part JWT: %q", token)
	}
	dec := func(part string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(part)
		if err != nil {
			t.Fatalf("decoding jwt segment: %v", err)
		}
		return b
	}
	if err := json.Unmarshal(dec(parts[0]), &header); err != nil {
		t.Fatalf("decoding jwt header: %v", err)
	}
	if err := json.Unmarshal(dec(parts[1]), &claims); err != nil {
		t.Fatalf("decoding jwt claims: %v", err)
	}
	return header, claims
}

func TestCheckValidInstallation(t *testing.T) {
	_, keyPath := generateTestKey(t)
	var gotAuth string
	var gotAccept string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotAccept = r.Header.Get("Accept")
		if r.Method != http.MethodGet || r.URL.Path != "/app/installations/6789" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"id": 6789,
			"slug": "acme-runner",
			"repository_selection": "selected",
			"permissions": {"issues": "write", "pull_requests": "write", "metadata": "read"},
			"events": []
		}`))
	}))
	defer srv.Close()

	rep := runCheck(t, srv.URL, keyPath)
	if rep.Slug != "acme-runner" {
		t.Errorf("slug = %q, want acme-runner", rep.Slug)
	}
	if rep.RepositorySelection != "selected" {
		t.Errorf("repositorySelection = %q, want selected", rep.RepositorySelection)
	}
	if rep.Suspended == nil {
		t.Fatal("suspended = nil on success payload, want explicit bool")
	}
	if *rep.Suspended {
		t.Error("suspended = true, want false")
	}
	if rep.Error != "" {
		t.Errorf("error = %q, want empty", rep.Error)
	}
	if rep.CheckedAt == "" {
		t.Error("checkedAt is empty")
	}
	var perms map[string]string
	if err := json.Unmarshal(rep.Permissions, &perms); err != nil {
		t.Fatalf("permissions not verbatim JSON object: %v", err)
	}
	if perms["issues"] != "write" || perms["pull_requests"] != "write" || perms["metadata"] != "read" {
		t.Errorf("permissions = %v, want verbatim from response", perms)
	}
	if gotAccept != "application/vnd.github+json" {
		t.Errorf("Accept = %q", gotAccept)
	}

	header, claims := decodeJWTClaims(t, gotAuth)
	if header["alg"] != "RS256" {
		t.Errorf("jwt alg = %q, want RS256", header["alg"])
	}
	if header["typ"] != "JWT" {
		t.Errorf("jwt typ = %q, want JWT", header["typ"])
	}
	var iss json.RawMessage
	if v, ok := claims["iss"]; !ok || string(v) != "12345" {
		t.Errorf("jwt iss = %s, want 12345", iss)
	}
	var iat, exp int64
	if err := json.Unmarshal(claims["iat"], &iat); err != nil {
		t.Fatalf("decoding iat: %v", err)
	}
	if err := json.Unmarshal(claims["exp"], &exp); err != nil {
		t.Fatalf("decoding exp: %v", err)
	}
	lifetime := time.Duration(exp-iat) * time.Second
	if lifetime < 5*time.Minute || lifetime > 6*time.Minute {
		t.Errorf("jwt lifetime = %v, want 5-6 minutes (exp=now+5m, iat=now-60s)", lifetime)
	}
	now := time.Now().Unix()
	if iat > now || exp < now {
		t.Errorf("jwt window [%d, %d] does not cover now=%d", iat, exp, now)
	}
}

func TestCheckSuspended(t *testing.T) {
	_, keyPath := generateTestKey(t)
	for _, tc := range []struct {
		name string
		body string
	}{
		{
			name: "suspended_at timestamp",
			body: `{"slug": "acme-runner", "repository_selection": "all",
			       "permissions": {"metadata": "read"},
			       "suspended_at": "2026-12-01T00:00:00Z", "suspended_by": {"login": "octocat"}}`,
		},
		{
			name: "suspended boolean",
			body: `{"slug": "acme-runner", "repository_selection": "all",
			       "permissions": {"metadata": "read"}, "suspended": true}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			rep := runCheck(t, srv.URL, keyPath)
			if rep.Suspended == nil || !*rep.Suspended {
				t.Errorf("suspended = %v, want true", rep.Suspended)
			}
		})
	}
}

func TestCheckHTTPErrorStatuses(t *testing.T) {
	_, keyPath := generateTestKey(t)
	for _, status := range []int{http.StatusUnauthorized, http.StatusNotFound} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, `{"message": "Bad credentials"}`, status)
			}))
			defer srv.Close()
			out := writeOut(t)
			opts := options{
				privateKeyFile: keyPath,
				appID:          "12345",
				installationID: "6789",
				apiURL:         srv.URL,
				out:            out,
				timeout:        10 * time.Second,
			}
			// Failure payload is the report: exit 0.
			if err := check(opts); err != nil {
				t.Fatalf("check returned %v, want nil (exit 0 on reported failure)", err)
			}
			data, err := os.ReadFile(out)
			if err != nil {
				t.Fatalf("reading report: %v", err)
			}
			rep := mustDecodeReport(t, data)
			if rep.Error == "" {
				t.Errorf("error payload is empty: %s", data)
			}
			if !strings.Contains(rep.Error, fmt.Sprintf("HTTP %d", status)) {
				t.Errorf("error = %q, want mention of HTTP %d", rep.Error, status)
			}
			if rep.Slug != "" || rep.Permissions != nil {
				t.Errorf("failure payload carries success fields: %s", data)
			}
			// Failure payloads must not assert suspended at all: a check
			// that never contacted GitHub cannot claim the installation is
			// not suspended.
			if rep.Suspended != nil {
				t.Errorf("failure payload asserts suspended=%v, want field omitted", *rep.Suspended)
			}
			if strings.Contains(string(data), `"suspended"`) {
				t.Errorf("failure payload serializes a suspended key: %s", data)
			}
			if rep.CheckedAt == "" {
				t.Errorf("checkedAt is empty")
			}
		})
	}
}

func TestCheckGarbagePEM(t *testing.T) {
	garbage := filepath.Join(t.TempDir(), "garbage.pem")
	const marker = "SECRET_MATERIAL_NEVER_ECHOED"
	if err := os.WriteFile(garbage, []byte("-----BEGIN PRIVATE KEY-----\n"+marker+"\n-----END PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("server should not be called when key parsing fails")
	}))
	defer srv.Close()

	out := writeOut(t)
	opts := options{
		privateKeyFile: garbage,
		appID:          "12345",
		installationID: "6789",
		apiURL:         srv.URL,
		out:            out,
		timeout:        10 * time.Second,
	}
	if err := check(opts); err != nil {
		t.Fatalf("check returned %v, want nil (key failure is a reported failure)", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("reading report: %v", err)
	}
	rep := mustDecodeReport(t, data)
	if !strings.Contains(rep.Error, "parsing private key") {
		t.Errorf("error = %q, want mention of key parse failure", rep.Error)
	}
	if strings.Contains(string(data), "SECRET_MATERIAL_NEVER_ECHOED") {
		t.Errorf("error payload echoed key material: %s", data)
	}
	if rep.CheckedAt == "" {
		t.Errorf("checkedAt is empty")
	}
}

func TestCheckOversizedPermissions(t *testing.T) {
	_, keyPath := generateTestKey(t)
	// Build a permissions map with plenty of entries so the raw permissions
	// object blows past the 4096-byte payload cap.
	var b strings.Builder
	b.WriteString(`{"slug": "acme-runner", "repository_selection": "all", "permissions": {`)
	for i := range 200 {
		if i > 0 {
			b.WriteByte(',')
		}
		key := "permission_" + strings.Repeat("x", i%10+1)
		val := strings.Repeat("y", 100)
		b.WriteString(jsonNumberString(key) + ":" + jsonNumberString(val))
	}
	b.WriteString(`}}`)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(b.String()))
	}))
	defer srv.Close()

	out := writeOut(t)
	opts := options{
		privateKeyFile: keyPath,
		appID:          "12345",
		installationID: "6789",
		apiURL:         srv.URL,
		out:            out,
		timeout:        10 * time.Second,
	}
	if err := check(opts); err != nil {
		t.Fatalf("check returned %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("reading report: %v", err)
	}
	if len(data) > maxPayloadBytes {
		t.Fatalf("report is %d bytes, want <= %d", len(data), maxPayloadBytes)
	}
	var generic map[string]json.RawMessage
	if err := json.Unmarshal(data, &generic); err != nil {
		t.Fatalf("report is not valid JSON (%q): %v", data, err)
	}
}

func TestCheckOversizedResponseBody(t *testing.T) {
	_, keyPath := generateTestKey(t)
	// A syntactically valid but enormous JSON value (a string far past the
	// decode cap). With the LimitReader in place the decode fails mid-value
	// and lands in the normal error-report path instead of buffering the
	// whole body in memory.
	body := `{"slug": "acme-runner", "repository_selection": "all", "permissions": {"metadata": "read"}, "padding": "` +
		strings.Repeat("a", maxResponseBytes) + `"}`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	out := writeOut(t)
	opts := options{
		privateKeyFile: keyPath,
		appID:          "12345",
		installationID: "6789",
		apiURL:         srv.URL,
		out:            out,
		timeout:        10 * time.Second,
	}
	if err := check(opts); err != nil {
		t.Fatalf("check returned %v, want nil (oversized body is a reported failure)", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("reading report: %v", err)
	}
	rep := mustDecodeReport(t, data)
	if rep.Error == "" {
		t.Errorf("oversized response should produce an error payload: %s", data)
	}
	if !strings.Contains(rep.Error, "decoding github api response") {
		t.Errorf("error = %q, want decode failure", rep.Error)
	}
	if rep.Suspended != nil {
		t.Errorf("failure payload asserts suspended=%v, want field omitted", *rep.Suspended)
	}
}

func jsonNumberString(s string) string {
	q, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	return string(q)
}
