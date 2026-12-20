// Package cli implements the testproof CLI subcommands (docs/notes/
// test-proofs.md §5–§6): `testproof verify` gates the expensive verification
// step on a cryptographically verified claim hit, `testproof attest` mints a
// claim through the notary's OIDC write path from an agent-free CI job, and
// `testproof pending` inspects in-flight single-flight leases.
//
// The backends are pluggable (§7.8): the `http` backend (any service
// implementing the v1/claims contract) and the `github` backend (Sigstore
// attestations + Check Runs, see github.go) are implemented; both plug into
// the same Backend/Attester abstractions. Verify is fail-open (§3.5): any
// store outage, unreachable server, or invalid signature is a clean miss,
// never a CI blocker.
package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/claims"
)

const maxResponseBytes = 8 << 20 // 8 MiB response cap (claims listings can be large)

// Query is a lookup-key query for claim/lease lookups (§2): empty fields
// match anything server-side.
type Query struct {
	Repo        string
	GitTree     string
	Kind        string
	CommandHash string
	Toolchain   string
}

func (q Query) values() url.Values {
	v := url.Values{}
	v.Set("repo", q.Repo)
	v.Set("git_tree", q.GitTree)
	if q.Kind != "" {
		v.Set("kind", q.Kind)
	}
	if q.CommandHash != "" {
		v.Set("command_hash", q.CommandHash)
	}
	if q.Toolchain != "" {
		v.Set("toolchain", q.Toolchain)
	}
	return v
}

// PendingLease is one active single-flight lease from GET /v1/claims (§4).
type PendingLease struct {
	ID             int64     `json:"id"`
	Repo           string    `json:"repo"`
	GitTree        string    `json:"git_tree"`
	Kind           string    `json:"kind"`
	CommandHash    string    `json:"command_hash"`
	Toolchain      string    `json:"toolchain"`
	Status         string    `json:"status"`
	RunID          string    `json:"run_id,omitempty"`
	RunURL         string    `json:"run_url,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	LeaseExpiresAt time.Time `json:"lease_expires_at"`
}

// MarshalJSON omits zero created_at / lease_expires_at: Check-Run-derived
// leases (the github backend §4 mapping) carry neither, and the
// `pending --json` output would otherwise serialize 0001-01-01T00:00:00Z as
// if it were a real timestamp.
func (p PendingLease) MarshalJSON() ([]byte, error) {
	type alias PendingLease
	out := struct {
		alias
		CreatedAt      *time.Time `json:"created_at,omitempty"`
		LeaseExpiresAt *time.Time `json:"lease_expires_at,omitempty"`
	}{alias: alias(p)}
	if !p.CreatedAt.IsZero() {
		ts := p.CreatedAt.UTC()
		out.CreatedAt = &ts
	}
	if !p.LeaseExpiresAt.IsZero() {
		ts := p.LeaseExpiresAt.UTC()
		out.LeaseExpiresAt = &ts
	}
	return json.Marshal(out)
}

// LookupResult is the decoded GET /v1/claims response.
type LookupResult struct {
	Claims  []claims.Envelope
	Pending []PendingLease
}

// Backend is the pluggable proof-store backend (§7.8).
type Backend interface {
	// Lookup fetches non-expired claims and active pending leases for the key.
	Lookup(ctx context.Context, q Query) (LookupResult, error)
}

// KeyRing is a Backend that can publish the trusted-key set consumers verify
// claim signatures against (design note §3 invariant 4 / §7.8: the http
// backend exposes /.well-known/test-proof-keys.json).
type KeyRing interface {
	TrustedKeys(ctx context.Context) (map[string]ed25519.PublicKey, error)
}

// AttestResult is the decoded POST /v1/claims response. ID is 0 when the
// submission was recorded as a failed-lease transition instead of a stored
// claim (exit_code != 0 submissions). SubjectDigest is set only by backends
// that mint attestations keyed by a subject digest (the github backend) — it
// is not part of the http notary response.
type AttestResult struct {
	ID            int64            `json:"id,omitempty"`
	Envelope      *claims.Envelope `json:"envelope,omitempty"`
	LeaseStatus   string           `json:"lease_status,omitempty"`
	SubjectDigest string           `json:"-"`
}

// Attester is a Backend that can submit claims through the notary write path.
type Attester interface {
	Attest(ctx context.Context, token string, payload claims.ClaimPayload) (*AttestResult, error)
}

// HTTPBackend talks to any service implementing the v1/claims contract
// (§5): claim/lease lookups, the trusted-key well-known endpoint, and the
// OIDC-bearer notary write path.
type HTTPBackend struct {
	baseURL string
	client  *http.Client
}

// NewHTTPBackend builds an http backend for a v1/claims service URL
// ("http://host:port" or "https://host"). A nil client uses a default with
// per-request timeouts. A plain http:// URL on a non-loopback host emits a
// prominent warning on stderr (see NewHTTPBackendWithWarn).
func NewHTTPBackend(serverURL string, client *http.Client) (*HTTPBackend, error) {
	return NewHTTPBackendWithWarn(serverURL, client, os.Stderr)
}

// NewHTTPBackendWithWarn behaves like NewHTTPBackend, writing the
// plaintext-HTTP security warning (if any) to warn instead of os.Stderr
// (a nil warn suppresses it). The verify trust model (§3 invariant 4)
// requires the trusted-key set and the claims to ride the same transport:
// over plaintext HTTP to a non-loopback host, an on-path attacker can serve
// a forged ed25519 keypair plus a matching forged claim and `verify` would
// exit 0, so this misconfiguration must never fail silently. Loopback http
// (local dev, in-cluster sidecars on a trusted network) is not warned about.
func NewHTTPBackendWithWarn(serverURL string, client *http.Client, warn io.Writer) (*HTTPBackend, error) {
	serverURL = strings.TrimSpace(serverURL)
	if serverURL == "" {
		return nil, errors.New("empty server URL: pass --server or set TESTPROOF_SERVER")
	}
	u, err := url.Parse(serverURL)
	if err != nil {
		return nil, fmt.Errorf("parse server URL %q: %w", serverURL, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("server URL %q must be an absolute http(s) URL", serverURL)
	}
	if warn != nil && u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
		fmt.Fprintf(warn, "testproof: WARNING: server URL %q is plain http:// on a non-loopback host: the trusted-key set and the claims ride this same unauthenticated channel, so an on-path attacker can forge signature-valid claims and make verify skip the suite (§3 invariant 4). Use https:// — plain http is only safe on loopback or a fully trusted network.\n", serverURL)
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	return &HTTPBackend{baseURL: strings.TrimRight(serverURL, "/"), client: client}, nil
}

// isLoopbackHost reports whether host is the localhost name or a loopback
// IP address (127.0.0.0/8 or ::1); ports are already stripped by
// url.URL.Hostname.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (b *HTTPBackend) get(ctx context.Context, path string, query url.Values) ([]byte, error) {
	endpoint := b.baseURL + path
	if len(query) > 0 {
		endpoint += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", endpoint, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("GET %s: read response: %w", endpoint, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: unexpected status %d: %s", endpoint, resp.StatusCode, excerpt(body))
	}
	return body, nil
}

// Lookup implements the GET /v1/claims half of the Backend contract.
func (b *HTTPBackend) Lookup(ctx context.Context, q Query) (LookupResult, error) {
	body, err := b.get(ctx, "/v1/claims", q.values())
	if err != nil {
		return LookupResult{}, err
	}
	var parsed struct {
		Claims  []claims.Envelope `json:"claims"`
		Pending []PendingLease    `json:"pending"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return LookupResult{}, fmt.Errorf("GET /v1/claims: response is not valid JSON: %w", err)
	}
	return LookupResult{Claims: parsed.Claims, Pending: parsed.Pending}, nil
}

// TrustedKeys fetches and decodes /.well-known/test-proof-keys.json.
func (b *HTTPBackend) TrustedKeys(ctx context.Context) (map[string]ed25519.PublicKey, error) {
	body, err := b.get(ctx, "/.well-known/test-proof-keys.json", nil)
	if err != nil {
		return nil, err
	}
	var published struct {
		Keys map[string]string `json:"keys"`
	}
	if err := json.Unmarshal(body, &published); err != nil {
		return nil, fmt.Errorf("GET /.well-known/test-proof-keys.json: response is not valid JSON: %w", err)
	}
	keys := make(map[string]ed25519.PublicKey, len(published.Keys))
	for keyID, b64 := range published.Keys {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return nil, fmt.Errorf("trusted key %q is not valid base64: %w", keyID, err)
		}
		if len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("trusted key %q must be %d raw bytes, got %d", keyID, ed25519.PublicKeySize, len(raw))
		}
		keys[keyID] = ed25519.PublicKey(raw)
	}
	return keys, nil
}

// Attest implements the notary-mode POST /v1/claims write path (§3.3): the
// bare ClaimPayload is sent with the ambient GitHub OIDC bearer token; the
// server verifies identity, countersigns, and persists.
func (b *HTTPBackend) Attest(ctx context.Context, token string, payload claims.ClaimPayload) (*AttestResult, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal claim payload: %w", err)
	}
	endpoint := b.baseURL + "/v1/claims"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("POST %s: %w", endpoint, err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("POST %s: read response: %w", endpoint, err)
	}
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("POST %s: unexpected status %d: %s", endpoint, resp.StatusCode, excerpt(respBody))
	}
	var result AttestResult
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, fmt.Errorf("POST %s: response is not valid JSON: %w", endpoint, err)
	}
	return &result, nil
}

// excerpt trims a server error body for display in fail-open miss reasons.
func excerpt(body []byte) string {
	const limit = 200
	s := strings.TrimSpace(string(body))
	if len(s) > limit {
		s = s[:limit] + "…"
	}
	if s == "" {
		return "(empty response body)"
	}
	return s
}
