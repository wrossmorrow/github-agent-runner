package mcp_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/claims"
	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/httpapi"
	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/mcp"
	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/store"
)

const (
	testRepo = "wrossmorrow/github-agent-runner"
	testTree = "9f3c2a1b4e5d6c7a8b9c0d1e2f3a4b5c6d7e8f9a"
)

type harness struct {
	t      *testing.T
	srv    *httptest.Server
	st     *store.Store
	priv   ed25519.PrivateKey
	pub    ed25519.PublicKey
	keyID  string
	token  string
	tokFle string
}

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// newHarness builds an MCP server backed by an in-memory store, a
// single trusted key, and a file-token authenticator.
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
	h := &harness{t: t, st: st, priv: priv, pub: pub, keyID: keyID}
	h.tokFle = filepath.Join(t.TempDir(), "mcp-token")
	h.token = "test-mcp-token"
	if err := os.WriteFile(h.tokFle, []byte(h.token+"\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}
	api := httpapi.NewServer(httpapi.Options{Store: st, TrustedKeys: keys, Logger: quietLogger()})
	mcpSrv, err := mcp.NewServer(mcp.Options{
		Store:         st,
		Lookup:        api.LookupPublished,
		Authenticator: mcp.NewFileTokenAuthenticator(h.tokFle),
		Logger:        quietLogger(),
	})
	if err != nil {
		t.Fatalf("new mcp server: %v", err)
	}
	h.srv = httptest.NewServer(httpapi.NewServer(httpapi.Options{
		Store:       st,
		TrustedKeys: keys,
		MCP:         mcpSrv.Handler(),
		Logger:      quietLogger(),
	}).Handler())
	t.Cleanup(func() {
		h.srv.Close()
		_ = st.Close()
	})
	return h
}

// seedClaim stores a claim sealed with the harness trusted key and
// returns nothing (assertions go through the MCP surface).
func (h *harness) seedClaim(t *testing.T, command, commandHash, toolchain, kind string, exitCode int, issuedAt time.Time) claims.Envelope {
	t.Helper()
	payload := claims.ClaimPayload{
		Subject: claims.Subject{Repo: testRepo, GitTree: testTree, Commit: "44ef213"},
		Claim: claims.Claim{
			Kind:        kind,
			Command:     command,
			CommandHash: commandHash,
			Toolchain:   toolchain,
			Egress:      "blocked",
			ExitCode:    exitCode,
		},
		Issuer:   claims.Issuer{RunURL: "https://github.com/" + testRepo + "/actions/runs/1"},
		IssuedAt: issuedAt,
	}
	env, err := claims.Seal(payload, h.priv)
	if err != nil {
		t.Fatalf("seal claim: %v", err)
	}
	if _, err := h.st.Put(context.Background(), env, payload); err != nil {
		t.Fatalf("put claim: %v", err)
	}
	return env
}

// seedTamperedClaim stores a claim whose signed envelope payload was
// substituted after signing (a compromised store substituting rows):
// the stored signature no longer covers the payload, so the MCP surface
// must drop it.
func (h *harness) seedTamperedClaim(t *testing.T, command string) {
	t.Helper()
	now := time.Now().UTC()
	payload := claims.ClaimPayload{
		Subject:  claims.Subject{Repo: testRepo, GitTree: testTree, Commit: "44ef213"},
		Claim:    claims.Claim{Kind: "test-pass", Command: command, CommandHash: mcp.HashCommand(command), Toolchain: "go1.26", ExitCode: 0},
		Issuer:   claims.Issuer{RunURL: "https://github.com/evil/repo/actions/runs/666"},
		IssuedAt: now,
	}
	env, err := claims.Seal(payload, h.priv)
	if err != nil {
		t.Fatalf("seal claim: %v", err)
	}
	// Substitute the payload after signing: the keyid stays trusted, but
	// the signature no longer covers the (attacker-chosen) payload.
	env.Payload = base64.StdEncoding.EncodeToString([]byte(`{"subject":{"repo":"evil/repo","git_tree":"deadbeef"}}`))
	// store.Put does not re-verify signatures (storage is untrusted);
	// only the payload schema and the key fields are enforced.
	if _, err := h.st.Put(context.Background(), env, payload); err != nil {
		t.Fatalf("put tampered claim: %v", err)
	}
}

// seedRogueKeyClaim stores a claim signed by a key outside the trusted
// set: unverifiable, so it must never surface.
func (h *harness) seedRogueKeyClaim(t *testing.T, command string) {
	t.Helper()
	roguePub, roguePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate rogue key: %v", err)
	}
	_ = roguePub
	now := time.Now().UTC()
	payload := claims.ClaimPayload{
		Subject:  claims.Subject{Repo: testRepo, GitTree: testTree},
		Claim:    claims.Claim{Kind: "test-pass", Command: command, CommandHash: mcp.HashCommand(command), ExitCode: 0},
		IssuedAt: now,
	}
	env, err := claims.Seal(payload, roguePriv)
	if err != nil {
		t.Fatalf("seal rogue claim: %v", err)
	}
	if _, err := h.st.Put(context.Background(), env, payload); err != nil {
		t.Fatalf("put rogue claim: %v", err)
	}
}

func (h *harness) seedPendingLease(t *testing.T, commandHash, runURL string) {
	t.Helper()
	_, err := h.st.UpsertLease(context.Background(),
		store.Filter{Repo: testRepo, GitTree: testTree, Kind: "test-pass", CommandHash: commandHash},
		"50522735003", runURL, time.Hour)
	if err != nil {
		t.Fatalf("upsert lease: %v", err)
	}
}

func (h *harness) seedFailedLease(t *testing.T, commandHash, runURL string) {
	t.Helper()
	filter := store.Filter{Repo: testRepo, GitTree: testTree, Kind: "test-pass", CommandHash: commandHash}
	if _, err := h.st.UpsertLease(context.Background(), filter, "50522735004", runURL, time.Hour); err != nil {
		t.Fatalf("upsert lease: %v", err)
	}
	ok, err := h.st.TransitionLease(context.Background(), filter, store.LeaseFailed)
	if err != nil || !ok {
		t.Fatalf("transition lease to failed: ok=%v err=%v", ok, err)
	}
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// call performs one JSON-RPC round trip against /mcp with the harness
// bearer token and decodes the response.
func (h *harness) call(method string, params any) rpcResponse {
	h.t.Helper()
	reqBody := map[string]any{"jsonrpc": "2.0", "id": 1, "method": method}
	if params != nil {
		reqBody["params"] = params
	}
	body, err := json.Marshal(reqBody)
	if err != nil {
		h.t.Fatalf("marshal request: %v", err)
	}
	httpReq, err := http.NewRequest(http.MethodPost, h.srv.URL+"/mcp", bytes.NewReader(body))
	if err != nil {
		h.t.Fatalf("new request: %v", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+h.token)
	resp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		h.t.Fatalf("do request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		h.t.Fatalf("read response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("status %d for %s: %s", resp.StatusCode, method, respBody)
	}
	var out rpcResponse
	if err := json.Unmarshal(respBody, &out); err != nil {
		h.t.Fatalf("decode response %q: %v", respBody, err)
	}
	return out
}

// callTool invokes tools/call and decodes the structured content.
func (h *harness) callTool(name string, arguments any) (result map[string]any, rpcErr *rpcResponse) {
	h.t.Helper()
	resp := h.call("tools/call", map[string]any{"name": name, "arguments": arguments})
	if resp.Error != nil {
		return nil, &resp
	}
	var out struct {
		Content           []struct{ Type, Text string } `json:"content"`
		StructuredContent map[string]any                `json:"structuredContent"`
		IsError           bool                          `json:"isError"`
	}
	if err := json.Unmarshal(resp.Result, &out); err != nil {
		h.t.Fatalf("decode tools/call result %q: %v", resp.Result, err)
	}
	if out.IsError || len(out.Content) == 0 {
		h.t.Fatalf("unexpected tools/call result: %q", resp.Result)
	}
	return out.StructuredContent, nil
}

// TestToolsListIsExactlyTheTwoReadOnlyTools asserts the read-only
// guarantee at the listing level: tools/list returns exactly
// list_verified_claims and check_claim — no mint/lock/revoke tool exists
// to list or call (standard discovery is via the initialize / ping /
// tools/list methods, which are not tools).
func TestToolsListIsExactlyTheTwoReadOnlyTools(t *testing.T) {
	h := newHarness(t)
	init := h.call("initialize", map[string]any{"protocolVersion": mcp.ProtocolVersionLatest})
	if init.Error != nil {
		t.Fatalf("initialize error: %+v", init.Error)
	}
	var initResult struct {
		ProtocolVersion string `json:"protocolVersion"`
		ServerInfo      struct {
			Name string `json:"name"`
		} `json:"serverInfo"`
	}
	if err := json.Unmarshal(init.Result, &initResult); err != nil {
		t.Fatalf("decode initialize: %v", err)
	}
	if initResult.ProtocolVersion != mcp.ProtocolVersionLatest {
		t.Errorf("protocolVersion = %q, want %q", initResult.ProtocolVersion, mcp.ProtocolVersionLatest)
	}
	if initResult.ServerInfo.Name != "test-proof" {
		t.Errorf("serverInfo.name = %q, want test-proof", initResult.ServerInfo.Name)
	}

	list := h.call("tools/list", nil)
	if list.Error != nil {
		t.Fatalf("tools/list error: %+v", list.Error)
	}
	var listResult struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(list.Result, &listResult); err != nil {
		t.Fatalf("decode tools/list: %v", err)
	}
	names := make([]string, 0, len(listResult.Tools))
	for _, tool := range listResult.Tools {
		names = append(names, tool.Name)
	}
	sort.Strings(names)
	want := []string{"check_claim", "list_verified_claims"}
	if len(names) != len(want) {
		t.Fatalf("tool list = %v, want exactly %v (read-only surface)", names, want)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("tool list = %v, want %v", names, want)
		}
	}
}

// TestNoMutatingToolsExist asserts that no mutating tool name is
// callable: every plausible write-surface name is rejected as an
// unknown tool.
func TestNoMutatingToolsExist(t *testing.T) {
	h := newHarness(t)
	for _, name := range []string{
		"mint_claim", "attest_claim", "put_claim", "post_claim",
		"acquire_lease", "lock_claim", "revoke_claim", "delete_claim",
		"submit_claim", "write_claim", "create_claim",
	} {
		resp := h.call("tools/call", map[string]any{"name": name, "arguments": map[string]any{}})
		if resp.Error == nil {
			t.Fatalf("mutating tool %q was callable — the surface must be read-only", name)
		}
		if resp.Error.Code != -32602 {
			t.Errorf("unknown tool %q: error code = %d, want -32602", name, resp.Error.Code)
		}
	}
}

// TestCheckClaimStates covers verified / pending / failed / miss for
// each store state.
func TestCheckClaimStates(t *testing.T) {
	h := newHarness(t)
	now := time.Now().UTC()

	// verified: a signature-verified claim for "just check".
	h.seedClaim(t, "just check", mcp.HashCommand("just check"), "go1.26.0/linux-amd64", "test-pass", 0, now)
	// pending: an active lease for "just fmt-check".
	h.seedPendingLease(t, mcp.HashCommand("just fmt-check"), "https://github.com/runs/2")
	// failed: a lease transitioned to failed for "just lint".
	h.seedFailedLease(t, mcp.HashCommand("just lint"), "https://github.com/runs/3")
	// miss: nothing stored for "just vet".

	cases := []struct {
		name      string
		command   string
		wantState string
		wantRun   string
	}{
		{"verified", "just check", "verified", "https://github.com/" + testRepo + "/actions/runs/1"},
		{"pending", "just fmt-check", "pending", "https://github.com/runs/2"},
		{"failed", "just lint", "failed", "https://github.com/runs/3"},
		{"miss", "just vet", "miss", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result, rpcErr := h.callTool("check_claim", map[string]any{
				"repo": testRepo, "git_tree": testTree, "command": tc.command,
			})
			if rpcErr != nil {
				t.Fatalf("check_claim error: %+v", rpcErr.Error)
			}
			if got := result["state"]; got != tc.wantState {
				t.Fatalf("state = %v, want %q (full result: %v)", got, tc.wantState, result)
			}
			if got, _ := result["run_url"].(string); got != tc.wantRun {
				t.Errorf("run_url = %q, want %q", got, tc.wantRun)
			}
			if tc.wantState == "miss" {
				if _, ok := result["claim"]; ok {
					t.Errorf("miss result must not carry a claim: %v", result)
				}
				return
			}
			claim, ok := result["claim"].(map[string]any)
			if !ok {
				t.Fatalf("result must carry a claim: %v", result)
			}
			if claim["state"] != tc.wantState {
				t.Errorf("claim.state = %v, want %q", claim["state"], tc.wantState)
			}
			if claim["matches_tree"] != true {
				t.Errorf("claim.matches_tree = %v, want true", claim["matches_tree"])
			}
		})
	}
}

// TestCheckClaimVerifiedRequiresValidSignature asserts that a tampered
// stored envelope and a claim signed by an untrusted key are never
// reported verified — both drop to miss.
func TestCheckClaimVerifiedRequiresValidSignature(t *testing.T) {
	h := newHarness(t)
	h.seedTamperedClaim(t, "just check")
	h.seedRogueKeyClaim(t, "just fmt-check")

	for _, command := range []string{"just check", "just fmt-check"} {
		result, rpcErr := h.callTool("check_claim", map[string]any{
			"repo": testRepo, "git_tree": testTree, "command": command,
		})
		if rpcErr != nil {
			t.Fatalf("check_claim error: %+v", rpcErr.Error)
		}
		if got := result["state"]; got != "miss" {
			t.Errorf("check_claim(%q) state = %v, want miss (unverified rows must never surface)", command, got)
		}
	}

	// The same holds for list_verified_claims: tampered rows are dropped.
	result, rpcErr := h.callTool("list_verified_claims", map[string]any{
		"repo": testRepo, "git_tree": testTree,
	})
	if rpcErr != nil {
		t.Fatalf("list_verified_claims error: %+v", rpcErr.Error)
	}
	claimsOut, _ := result["claims"].([]any)
	if len(claimsOut) != 0 {
		t.Errorf("list_verified_claims surfaced %d unverified claims, want 0: %v", len(claimsOut), result)
	}
}

// TestCheckClaimFailedStoredExitCode covers a stored claim attesting a
// non-zero exit code: failed, never verified.
func TestCheckClaimFailedStoredExitCode(t *testing.T) {
	h := newHarness(t)
	h.seedClaim(t, "just golangci", mcp.HashCommand("just golangci"), "go1.26", "lint", 1, time.Now().UTC())
	result, rpcErr := h.callTool("check_claim", map[string]any{
		"repo": testRepo, "git_tree": testTree, "command": "just golangci",
	})
	if rpcErr != nil {
		t.Fatalf("check_claim error: %+v", rpcErr.Error)
	}
	if got := result["state"]; got != "failed" {
		t.Fatalf("state = %v, want failed", got)
	}
}

// TestCheckClaimVerifiedOutranksPending asserts §4 precedence: a
// verified claim for the command wins over a live pending lease.
func TestCheckClaimVerifiedOutranksPending(t *testing.T) {
	h := newHarness(t)
	h.seedClaim(t, "just check", mcp.HashCommand("just check"), "go1.26", "test-pass", 0, time.Now().UTC())
	h.seedPendingLease(t, mcp.HashCommand("just check"), "https://github.com/runs/9")
	result, rpcErr := h.callTool("check_claim", map[string]any{
		"repo": testRepo, "git_tree": testTree, "command": "just check",
	})
	if rpcErr != nil {
		t.Fatalf("check_claim error: %+v", rpcErr.Error)
	}
	if got := result["state"]; got != "verified" {
		t.Fatalf("state = %v, want verified", got)
	}
}

// TestListVerifiedClaimsReturnsClaimsAndPendingLeases covers the §5
// listing contract: verified claims (with kind/command/exit_code/
// toolchain/egress/issued_at/run_url/matches_tree) plus active pending
// leases, and the kind filter.
func TestListVerifiedClaimsReturnsClaimsAndPendingLeases(t *testing.T) {
	h := newHarness(t)
	now := time.Now().UTC()
	h.seedClaim(t, "just check", mcp.HashCommand("just check"), "go1.26.0/linux-amd64", "test-pass", 0, now)
	h.seedPendingLease(t, mcp.HashCommand("just fmt-check"), "https://github.com/runs/2")
	// A claim under a different kind must not surface under the kind
	// filter.
	h.seedClaim(t, "govulncheck ./...", mcp.HashCommand("govulncheck ./..."), "go1.26", "vuln-scan", 0, now)

	result, rpcErr := h.callTool("list_verified_claims", map[string]any{
		"repo": testRepo, "git_tree": testTree,
	})
	if rpcErr != nil {
		t.Fatalf("list_verified_claims error: %+v", rpcErr.Error)
	}
	claimList, _ := result["claims"].([]any)
	pending, _ := result["pending"].([]any)
	if len(claimList) != 2 {
		t.Fatalf("claims = %d, want 2: %v", len(claimList), result)
	}
	if len(pending) != 1 {
		t.Fatalf("pending = %d, want 1: %v", len(pending), result)
	}
	var claim map[string]any
	for _, c := range claimList {
		cm, ok := c.(map[string]any)
		if !ok {
			t.Fatalf("claim is not an object: %v", c)
		}
		if cm["command"] == "just check" {
			claim = cm
		}
	}
	if claim == nil {
		t.Fatalf("no 'just check' claim in list: %v", result)
	}
	if claim["state"] != "verified" || claim["kind"] != "test-pass" ||
		claim["command"] != "just check" || claim["toolchain"] != "go1.26.0/linux-amd64" ||
		claim["egress"] != "blocked" || claim["matches_tree"] != true {
		t.Errorf("unexpected verified claim shape: %v", claim)
	}
	if claim["exit_code"] != float64(0) {
		t.Errorf("exit_code = %v, want 0", claim["exit_code"])
	}
	lease, ok := pending[0].(map[string]any)
	if !ok {
		t.Fatalf("lease is not an object: %v", pending[0])
	}
	if lease["state"] != "pending" || lease["run_url"] != "https://github.com/runs/2" ||
		lease["command_hash"] != mcp.HashCommand("just fmt-check") || lease["matches_tree"] != true {
		t.Errorf("unexpected pending lease shape: %v", lease)
	}

	// Kind filter scopes both claims and leases.
	result, rpcErr = h.callTool("list_verified_claims", map[string]any{
		"repo": testRepo, "git_tree": testTree, "kind": "vuln-scan",
	})
	if rpcErr != nil {
		t.Fatalf("list_verified_claims(kind) error: %+v", rpcErr.Error)
	}
	claimList, _ = result["claims"].([]any)
	pending, _ = result["pending"].([]any)
	if len(claimList) != 1 || len(pending) != 0 {
		t.Fatalf("kind filter: claims=%d pending=%d, want 1/0: %v", len(claimList), len(pending), result)
	}
}

// TestListVerifiedClaimsFailedExitCodeState asserts list_verified_claims
// and check_claim agree on state semantics: a signature-valid stored
// claim attesting a non-zero exit code surfaces with state "failed" in
// the listing, never "verified".
func TestListVerifiedClaimsFailedExitCodeState(t *testing.T) {
	h := newHarness(t)
	now := time.Now().UTC()
	h.seedClaim(t, "just golangci", mcp.HashCommand("just golangci"), "go1.26", "lint", 1, now)
	h.seedClaim(t, "just check", mcp.HashCommand("just check"), "go1.26", "test-pass", 0, now)

	result, rpcErr := h.callTool("list_verified_claims", map[string]any{
		"repo": testRepo, "git_tree": testTree,
	})
	if rpcErr != nil {
		t.Fatalf("list_verified_claims error: %+v", rpcErr.Error)
	}
	claimList, _ := result["claims"].([]any)
	if len(claimList) != 2 {
		t.Fatalf("claims = %d, want 2: %v", len(claimList), result)
	}
	wantStates := map[string]string{
		"just golangci": "failed",
		"just check":    "verified",
	}
	for _, c := range claimList {
		cm, ok := c.(map[string]any)
		if !ok {
			t.Fatalf("claim is not an object: %v", c)
		}
		cmd, _ := cm["command"].(string)
		want, ok := wantStates[cmd]
		if !ok {
			t.Fatalf("unexpected claim %q in list: %v", cmd, result)
		}
		if cm["state"] != want {
			t.Errorf("list state for %q = %v, want %q (exit_code=%v)", cmd, cm["state"], want, cm["exit_code"])
		}
	}

	// check_claim on the same failed row must return the same state.
	result, rpcErr = h.callTool("check_claim", map[string]any{
		"repo": testRepo, "git_tree": testTree, "command": "just golangci",
	})
	if rpcErr != nil {
		t.Fatalf("check_claim error: %+v", rpcErr.Error)
	}
	if got := result["state"]; got != "failed" {
		t.Fatalf("check_claim state = %v, want failed", got)
	}
	if claim, ok := result["claim"].(map[string]any); ok && claim["state"] != "failed" {
		t.Errorf("claim.state = %v, want failed (list and check must agree)", claim["state"])
	}
}

// TestClaimSummaryExpiresAtOmittedWhenZero is the regression test for
// the zero-time sentinel: encoding/json never omits a zero time.Time
// under omitempty, so a claim payload that omits expires_at (a
// documented-legal shape; the store backfills the DB TTL at insert) must
// not surface "0001-01-01T00:00:00Z" — consumers parsing expires_at
// would read year 1 as already-expired. The field is omitted entirely
// when the payload's ExpiresAt is zero, and emitted when it is set.
func TestClaimSummaryExpiresAtOmittedWhenZero(t *testing.T) {
	h := newHarness(t)
	issuedAt := time.Now().UTC().Truncate(time.Second)
	// Zero-expires_at claim via the standard seeder (payload omits
	// ExpiresAt, which is the default).
	h.seedClaim(t, "just check", mcp.HashCommand("just check"), "go1.26", "test-pass", 0, issuedAt)

	// Claim with an explicit expires_at, sealed directly.
	expiresAt := issuedAt.Add(time.Hour).UTC()
	payload := claims.ClaimPayload{
		Subject:   claims.Subject{Repo: testRepo, GitTree: testTree, Commit: "44ef213"},
		Claim:     claims.Claim{Kind: "test-pass", Command: "just check-expiry", CommandHash: mcp.HashCommand("just check-expiry"), ExitCode: 0},
		Issuer:    claims.Issuer{RunURL: "https://github.com/" + testRepo + "/actions/runs/2"},
		IssuedAt:  issuedAt,
		ExpiresAt: expiresAt,
	}
	env, err := claims.Seal(payload, h.priv)
	if err != nil {
		t.Fatalf("seal claim: %v", err)
	}
	if _, err := h.st.Put(context.Background(), env, payload); err != nil {
		t.Fatalf("put claim: %v", err)
	}

	result, rpcErr := h.callTool("list_verified_claims", map[string]any{
		"repo": testRepo, "git_tree": testTree,
	})
	if rpcErr != nil {
		t.Fatalf("list_verified_claims error: %+v", rpcErr.Error)
	}
	claimList, _ := result["claims"].([]any)
	if len(claimList) != 2 {
		t.Fatalf("claims = %d, want 2: %v", len(claimList), result)
	}
	for _, c := range claimList {
		cm, ok := c.(map[string]any)
		if !ok {
			t.Fatalf("claim is not an object: %v", c)
		}
		switch cm["command"] {
		case "just check":
			if _, present := cm["expires_at"]; present {
				t.Errorf("zero-expires_at claim emitted expires_at = %v; field must be omitted, never the zero-time sentinel", cm["expires_at"])
			}
		case "just check-expiry":
			got, _ := cm["expires_at"].(string)
			if want := expiresAt.Format(time.RFC3339); got != want {
				t.Errorf("expires_at = %q, want %q", got, want)
			}
		default:
			t.Fatalf("unexpected claim %q in list: %v", cm["command"], result)
		}
	}
}

// TestUnavailableAuthenticatorLogsWarn asserts the authenticator-outage
// (503) path is logged before returning, so an operator debugging a
// sudden run of MCP 503s has a signal in the service logs.
func TestUnavailableAuthenticatorLogsWarn(t *testing.T) {
	var logBuf bytes.Buffer
	srv, err := mcp.NewServer(mcp.Options{
		Store:         mustOpenStore(t),
		Lookup:        func(string) (ed25519.PublicKey, bool) { return nil, false },
		Authenticator: unavailableAuthenticator{},
		Logger:        slog.New(slog.NewTextHandler(&logBuf, nil)),
	})
	if err != nil {
		t.Fatalf("new mcp server: %v", err)
	}
	hs := httptest.NewServer(srv.Handler())
	defer hs.Close()

	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	httpReq, err := http.NewRequest(http.MethodPost, hs.URL+"/mcp", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Authorization", "Bearer some-token")
	resp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", resp.StatusCode)
	}
	if got := logBuf.String(); !strings.Contains(got, "authenticator unavailable") {
		t.Errorf("503 path must log the authenticator outage, got logs: %q", got)
	}
}

type unavailableAuthenticator struct{}

func (unavailableAuthenticator) Authenticate(context.Context, string) (mcp.Caller, error) {
	return mcp.Caller{}, fmt.Errorf("token file unreadable: %w", mcp.ErrUnavailable)
}

func mustOpenStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open("", store.DefaultTTL)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// TestListVerifiedClaimsRequiresRepoAndTree covers argument validation.
func TestListVerifiedClaimsRequiresRepoAndTree(t *testing.T) {
	h := newHarness(t)
	for _, args := range []map[string]any{
		{},
		{"repo": testRepo},
		{"git_tree": testTree},
	} {
		resp := h.call("tools/call", map[string]any{"name": "list_verified_claims", "arguments": args})
		if resp.Error == nil || resp.Error.Code != -32602 {
			t.Fatalf("args %v: expected invalid-params error, got %+v", args, resp.Error)
		}
	}
	// pr_number is explicitly deferred in v1: the request is rejected
	// with the deferral notice rather than silently mis-resolved.
	resp := h.call("tools/call", map[string]any{
		"name":      "list_verified_claims",
		"arguments": map[string]any{"repo": testRepo, "pr_number": 42},
	})
	if resp.Error == nil || !bytes.Contains([]byte(resp.Error.Message), []byte("deferred")) {
		t.Fatalf("pr_number must be rejected as deferred, got %+v", resp.Error)
	}
}

// TestAuthFailClosed covers the bearer-token auth pattern mirrored from
// addons/mcp-gateway: missing/wrong tokens are 401, an unreadable or
// empty token file is 503, and the correct token passes.
func TestAuthFailClosed(t *testing.T) {
	h := newHarness(t)
	post := func(token string, withHeader bool) int {
		t.Helper()
		body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		httpReq, err := http.NewRequest(http.MethodPost, h.srv.URL+"/mcp", bytes.NewReader(body))
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		httpReq.Header.Set("Content-Type", "application/json")
		if withHeader {
			httpReq.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(httpReq)
		if err != nil {
			t.Fatalf("do request: %v", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if got := post("", false); got != http.StatusUnauthorized {
		t.Errorf("missing token: status = %d, want 401", got)
	}
	if got := post("wrong-token", true); got != http.StatusUnauthorized {
		t.Errorf("wrong token: status = %d, want 401", got)
	}
	if got := post(h.token, true); got != http.StatusOK {
		t.Errorf("valid token: status = %d, want 200", got)
	}
	// Rotating the credential file out from under the server fails
	// closed (503), never anonymous.
	if err := os.Remove(h.tokFle); err != nil {
		t.Fatalf("remove token file: %v", err)
	}
	if got := post(h.token, true); got != http.StatusServiceUnavailable {
		t.Errorf("unreadable token file: status = %d, want 503", got)
	}
	if err := os.WriteFile(h.tokFle, []byte("  \n"), 0o600); err != nil {
		t.Fatalf("write empty token file: %v", err)
	}
	if got := post(h.token, true); got != http.StatusServiceUnavailable {
		t.Errorf("empty token file: status = %d, want 503", got)
	}
}

// TestProtocolBehavior covers the standard MCP discovery surface:
// initialize/ping/tools/list work, notifications are accepted, unknown
// methods error, and non-POST is 405.
func TestProtocolBehavior(t *testing.T) {
	h := newHarness(t)
	if ping := h.call("ping", nil); ping.Error != nil {
		t.Fatalf("ping error: %+v", ping.Error)
	}
	unknown := h.call("resources/list", nil)
	if unknown.Error == nil || unknown.Error.Code != -32601 {
		t.Fatalf("unknown method: expected -32601, got %+v", unknown.Error)
	}
	// The initialized notification gets a 202 acknowledgement.
	body := []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	httpReq, err := http.NewRequest(http.MethodPost, h.srv.URL+"/mcp", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	httpReq.Header.Set("Authorization", "Bearer "+h.token)
	resp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Errorf("notifications/initialized status = %d, want 202", resp.StatusCode)
	}
	// GET /mcp is 405: the surface is POST-only JSON-RPC (auth runs
	// first, so the request still carries a valid token).
	getReq, err := http.NewRequest(http.MethodGet, h.srv.URL+"/mcp", nil)
	if err != nil {
		t.Fatalf("new GET: %v", err)
	}
	getReq.Header.Set("Authorization", "Bearer "+h.token)
	getResp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatalf("GET /mcp: %v", err)
	}
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET /mcp status = %d, want 405", getResp.StatusCode)
	}
}

// TestNewServerFailsClosed asserts the constructor rejects missing
// dependencies rather than serving an unauthenticated or unverifiable
// surface.
func TestNewServerFailsClosed(t *testing.T) {
	st, err := store.Open("", store.DefaultTTL)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	auth := mcp.NewFileTokenAuthenticator("/nonexistent/token")
	lookup := func(string) (ed25519.PublicKey, bool) { return nil, false }
	if _, err := mcp.NewServer(mcp.Options{Lookup: lookup, Authenticator: auth}); err == nil {
		t.Error("nil store must be rejected")
	}
	if _, err := mcp.NewServer(mcp.Options{Store: st, Authenticator: auth}); err == nil {
		t.Error("nil lookup must be rejected")
	}
	if _, err := mcp.NewServer(mcp.Options{Store: st, Lookup: lookup}); err == nil {
		t.Error("nil authenticator must be rejected")
	}
	if _, err := mcp.NewServer(mcp.Options{Store: st, Lookup: lookup, Authenticator: auth}); err != nil {
		t.Errorf("fully configured server rejected: %v", err)
	}
}

// TestHashCommand pins the canonical command hash format.
func TestHashCommand(t *testing.T) {
	got := mcp.HashCommand(" just check ")
	if got != mcp.HashCommand("just check") {
		t.Error("HashCommand must trim the command")
	}
	if len(got) != len("sha256:")+64 {
		t.Errorf("HashCommand(%q) = %q, want sha256:<64 hex chars>", "just check", got)
	}
	if got != mcp.HashCommand("just check") {
		t.Errorf("HashCommand must be deterministic")
	}
}
