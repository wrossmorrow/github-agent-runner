package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wrossmorrow/github-agent-runner/addons/mcp-gateway/internal/config"
)

// fakeUpstream is a stand-in MCP server for tests: it performs the
// Streamable HTTP initialize handshake (issuing an Mcp-Session-Id),
// answers tools/list and records (and answers) tools/call, so tests
// can assert what the gateway forwarded — including that the caller's
// Authorization header never reaches the upstream and that the
// negotiated session id is resent.
type fakeUpstream struct {
	srv *httptest.Server

	mu         sync.Mutex
	tools      []toolDef
	calls      []string // bare tool names received by tools/call
	authz      []string // Authorization header values seen per call
	sessions   []string // Mcp-Session-Id header values seen per request
	failNext   bool     // make the next request fail (status 500)
	response   string   // canned tools/call result JSON
	sessionGen int      // Mcp-Session-Id issued by initialize
}

func newFakeUpstream(t *testing.T, tools ...toolDef) *fakeUpstream {
	t.Helper()
	f := &fakeUpstream{tools: tools, response: `{"content":[{"type":"text","text":"ok"}]}`}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeUpstream) url() string { return f.srv.URL + "/mcp" }

func (f *fakeUpstream) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	if f.failNext {
		f.failNext = false
		f.mu.Unlock()
		http.Error(w, "boom", http.StatusInternalServerError)
		return
	}
	authz := r.Header.Get("Authorization")
	f.sessions = append(f.sessions, r.Header.Get("Mcp-Session-Id"))
	var req rpcRequest
	_ = json.NewDecoder(r.Body).Decode(&req)
	tools := f.tools
	if req.Method == methodInitialize {
		f.sessionGen++
		w.Header().Set("Mcp-Session-Id", fmt.Sprintf("fake-session-%d", f.sessionGen))
	}
	f.mu.Unlock()

	var result any
	switch req.Method {
	case methodInitialize:
		result = map[string]any{
			"protocolVersion": ProtocolVersionLatest,
			"capabilities":    map[string]any{},
			"serverInfo":      map[string]any{"name": "fake-upstream", "version": "0"},
		}
	case methodInitializedNotif:
		// Notification acknowledgement: no response body.
		w.WriteHeader(http.StatusAccepted)
		return
	case methodToolsList:
		result = map[string]any{"tools": tools}
	case methodToolsCall:
		var params callParams
		_ = json.Unmarshal(req.Params, &params)
		f.mu.Lock()
		f.calls = append(f.calls, params.Name)
		f.authz = append(f.authz, authz)
		f.mu.Unlock()
		var raw any
		if err := json.Unmarshal([]byte(f.response), &raw); err != nil {
			http.Error(w, "bad canned response", http.StatusInternalServerError)
			return
		}
		result = raw
	default:
		errBody, _ := json.Marshal(rpcResponse{
			JSONRPC: jsonRPCVersion,
			ID:      req.ID,
			Error:   &rpcError{Code: CodeMethodNotFound, Message: "unknown method " + req.Method},
		})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(errBody)
		return
	}
	body, _ := json.Marshal(rpcResponse{JSONRPC: jsonRPCVersion, ID: req.ID, Result: mustMarshal(result)})
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

func (f *fakeUpstream) kill() {
	f.srv.Close()
}

func (f *fakeUpstream) seenCalls() (calls, authzs []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...), append([]string(nil), f.authz...)
}

func (f *fakeUpstream) seenSessions() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.sessions...)
}

// newTestServer builds a Server from a validated config whose
// upstreams point at the given URLs.
func newTestServer(t *testing.T, ttl time.Duration, upstreamsYAML string, aclYAML string) *Server {
	t.Helper()
	yamlSrc := "upstreams:\n" + upstreamsYAML + "acl:\n" + aclYAML
	cfg, err := config.Parse([]byte(yamlSrc))
	if err != nil {
		t.Fatalf("parse test config: %v", err)
	}
	return NewServerWithTTL(cfg, ttl)
}

func postJSONRPC(t *testing.T, s *Server, caller Caller, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer caller-secret-token")
	w := httptest.NewRecorder()
	s.ServeJSONRPC(w, req, caller)
	return w
}

func runnerCaller() Caller { return Caller{Namespace: "runners", ServiceAccount: "arc-runner"} }

const oneMinute = time.Minute

func decodeResponse(t *testing.T, w *httptest.ResponseRecorder) rpcResponse {
	t.Helper()
	var resp rpcResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response %q: %v", w.Body.String(), err)
	}
	return resp
}

func TestInitializePingInitialized(t *testing.T) {
	s := newTestServer(t, oneMinute,
		"  - name: hub\n    url: http://hub.invalid/mcp\n", "  []\n")

	t.Run("initialize", func(t *testing.T) {
		w := postJSONRPC(t, s, runnerCaller(),
			`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{}}}`)
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body %q)", w.Code, w.Body.String())
		}
		resp := decodeResponse(t, w)
		if resp.Error != nil {
			t.Fatalf("unexpected error: %+v", resp.Error)
		}
		var result struct {
			ProtocolVersion string `json:"protocolVersion"`
			Capabilities    any    `json:"capabilities"`
			ServerInfo      struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"serverInfo"`
		}
		if err := json.Unmarshal(resp.Result, &result); err != nil {
			t.Fatalf("decode result: %v", err)
		}
		if result.ProtocolVersion != ProtocolVersionLatest {
			t.Errorf("protocolVersion = %q, want %q", result.ProtocolVersion, ProtocolVersionLatest)
		}
		if result.Capabilities == nil || result.ServerInfo.Name == "" {
			t.Errorf("missing capabilities/serverInfo: %+v", result)
		}
	})

	t.Run("notifications/initialized", func(t *testing.T) {
		w := postJSONRPC(t, s, runnerCaller(),
			`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
		if w.Code != http.StatusAccepted {
			t.Fatalf("status = %d, want 202", w.Code)
		}
		if w.Body.Len() != 0 {
			t.Errorf("notification must have an empty body, got %q", w.Body.String())
		}
	})

	t.Run("ping", func(t *testing.T) {
		w := postJSONRPC(t, s, runnerCaller(), `{"jsonrpc":"2.0","id":"p1","method":"ping"}`)
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", w.Code)
		}
		resp := decodeResponse(t, w)
		if resp.Error != nil {
			t.Fatalf("ping errored: %+v", resp.Error)
		}
		if strings.TrimSpace(string(resp.Result)) != "{}" {
			t.Errorf("ping result = %s, want {}", resp.Result)
		}
	})
}

func TestToolsListFiltering(t *testing.T) {
	hub := newFakeUpstream(t,
		toolDef{Name: "list_tools", InputSchema: json.RawMessage(`{"type":"object"}`)},
		toolDef{Name: "call_tool"},
	)
	other := newFakeUpstream(t, toolDef{Name: "secret_tool"})
	s := newTestServer(t, oneMinute,
		fmt.Sprintf("  - name: hub\n    url: %s/mcp\n  - name: other\n    url: %s/mcp\n", hub.url(), other.url()),
		"  - namespace: runners\n    serviceAccount: arc-runner\n    tools: [\"hub__*\"]\n",
	)

	t.Run("filtered to caller's globs", func(t *testing.T) {
		w := postJSONRPC(t, s, runnerCaller(), `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", w.Code)
		}
		resp := decodeResponse(t, w)
		var result struct {
			Tools []toolDef `json:"tools"`
		}
		if err := json.Unmarshal(resp.Result, &result); err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, tool := range result.Tools {
			names = append(names, tool.Name)
		}
		want := []string{"hub__list_tools", "hub__call_tool"}
		if strings.Join(names, ",") != strings.Join(want, ",") {
			t.Errorf("tools = %v, want %v", names, want)
		}
	})

	t.Run("no matching rule yields empty list", func(t *testing.T) {
		w := postJSONRPC(t, s, Caller{Namespace: "runners", ServiceAccount: "someone-else"},
			`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		resp := decodeResponse(t, w)
		if resp.Error != nil {
			t.Fatalf("unexpected error: %+v", resp.Error)
		}
		if strings.Contains(string(resp.Result), "hub__") || strings.Contains(string(resp.Result), "other__") {
			t.Errorf("unruled caller saw tools: %s", resp.Result)
		}
	})
}

func TestToolsCallAllowedDeniedAndRewrite(t *testing.T) {
	up := newFakeUpstream(t, toolDef{Name: "echo"})
	s := newTestServer(t, oneMinute,
		fmt.Sprintf("  - name: hub\n    url: %s/mcp\n", up.url()),
		"  - namespace: runners\n    serviceAccount: arc-runner\n    tools: [\"hub__*\"]\n",
	)

	t.Run("allowed call rewrites name and strips Authorization", func(t *testing.T) {
		w := postJSONRPC(t, s, runnerCaller(),
			`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"hub__echo","arguments":{"q":"hi"}}}`)
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body %q)", w.Code, w.Body.String())
		}
		resp := decodeResponse(t, w)
		if resp.Error != nil {
			t.Fatalf("unexpected error: %+v", resp.Error)
		}
		if !strings.Contains(string(resp.Result), "ok") {
			t.Errorf("upstream result not proxied: %s", resp.Result)
		}
		if string(resp.ID) != "7" {
			t.Errorf("response id = %s, want 7 (echoed)", resp.ID)
		}
		calls, authzs := up.seenCalls()
		if len(calls) != 1 || calls[0] != "echo" {
			t.Fatalf("upstream saw calls %v, want [echo] (bare name after rewrite)", calls)
		}
		if authzs[0] != "" {
			t.Errorf("caller Authorization header leaked upstream: %q", authzs[0])
		}
	})

	t.Run("denied for unruled caller", func(t *testing.T) {
		w := postJSONRPC(t, s, Caller{Namespace: "runners", ServiceAccount: "mallory"},
			`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"hub__echo"}}`)
		if w.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", w.Code)
		}
		resp := decodeResponse(t, w)
		if resp.Error == nil || resp.Error.Code != CodeAccessDenied {
			t.Fatalf("want access-denied JSON-RPC error, got %+v", resp.Error)
		}
		calls, _ := up.seenCalls()
		if len(calls) != 1 {
			t.Errorf("denied call reached upstream (%v calls)", len(calls))
		}
	})

	t.Run("unknown server", func(t *testing.T) {
		w := postJSONRPC(t, s, runnerCaller(),
			`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"nope__echo"}}`)
		resp := decodeResponse(t, w)
		if resp.Error == nil || resp.Error.Code != CodeInvalidParams {
			t.Fatalf("want invalid-params error for unknown server, got %+v", resp.Error)
		}
	})

	t.Run("unknown tool on known server", func(t *testing.T) {
		w := postJSONRPC(t, s, runnerCaller(),
			`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"hub__ghost"}}`)
		resp := decodeResponse(t, w)
		if resp.Error == nil || resp.Error.Code != CodeInvalidParams {
			t.Fatalf("want invalid-params error for unknown tool, got %+v", resp.Error)
		}
	})

	t.Run("missing separator", func(t *testing.T) {
		w := postJSONRPC(t, s, runnerCaller(),
			`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"echo"}}`)
		resp := decodeResponse(t, w)
		if resp.Error == nil || resp.Error.Code != CodeInvalidParams {
			t.Fatalf("want invalid-params error for unnamespaced tool, got %+v", resp.Error)
		}
	})
}

func TestGrantRequiredDenial(t *testing.T) {
	up := newFakeUpstream(t, toolDef{Name: "approve_merge"})
	s := newTestServer(t, oneMinute,
		fmt.Sprintf("  - name: hub\n    url: %s/mcp\n    requireGrantTools: [\"hub__approve_*\"]\n", up.url()),
		"  - namespace: runners\n    serviceAccount: arc-runner\n    tools: [\"hub__*\"]\n",
	)

	t.Run("static ACL grants nothing for gated tools", func(t *testing.T) {
		w := postJSONRPC(t, s, runnerCaller(),
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"hub__approve_merge"}}`)
		if w.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", w.Code)
		}
		resp := decodeResponse(t, w)
		if resp.Error == nil || resp.Error.Code != CodeGrantRequired {
			t.Fatalf("want grant-required error, got %+v", resp.Error)
		}
		var data struct {
			Tool string `json:"tool"`
		}
		if err := json.Unmarshal(resp.Error.Data, &data); err != nil || data.Tool != "hub__approve_merge" {
			t.Fatalf("grant-required data = %s (err %v)", resp.Error.Data, err)
		}
	})

	t.Run("gated tools are not listed", func(t *testing.T) {
		w := postJSONRPC(t, s, runnerCaller(), `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		resp := decodeResponse(t, w)
		if strings.Contains(string(resp.Result), "approve_merge") {
			t.Errorf("grant-gated tool listed: %s", resp.Result)
		}
	})
}

// fakeGrantGate is a mcp.GrantGate stub for testing the tools/call
// integration: it records each check and answers with a canned decision.
type fakeGrantGate struct {
	mu       sync.Mutex
	allowed  bool
	grantRef string
	reason   string
	calls    []Caller
	tools    []string
}

func (f *fakeGrantGate) Check(ctx context.Context, caller Caller, tool string) GrantDecision {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, caller)
	f.tools = append(f.tools, tool)
	return GrantDecision{Allowed: f.allowed, GrantRef: f.grantRef, Reason: f.reason}
}

func TestGrantGatedCallWithGate(t *testing.T) {
	up := newFakeUpstream(t, toolDef{Name: "approve_merge"})
	s := newTestServer(t, oneMinute,
		fmt.Sprintf("  - name: hub\n    url: %s/mcp\n    requireGrantTools: [\"hub__approve_*\"]\n", up.url()),
		"  - namespace: runners\n    serviceAccount: arc-runner\n    tools: [\"hub__*\"]\n",
	)
	gate := &fakeGrantGate{allowed: true}
	s.SetGrantGate(gate)

	t.Run("approved grant lets the call through", func(t *testing.T) {
		w := postJSONRPC(t, s, Caller{Namespace: "runners", ServiceAccount: "arc-runner", Pod: "agent-pod-1"},
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"hub__approve_merge"}}`)
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body %q)", w.Code, w.Body.String())
		}
		resp := decodeResponse(t, w)
		if resp.Error != nil {
			t.Fatalf("unexpected error: %+v", resp.Error)
		}
		if len(gate.calls) != 1 || gate.calls[0].Pod != "agent-pod-1" || gate.tools[0] != "hub__approve_merge" {
			t.Fatalf("gate saw calls %+v tools %v (want caller provenance + namespaced tool)", gate.calls, gate.tools)
		}
		calls, _ := up.seenCalls()
		if len(calls) != 1 || calls[0] != "approve_merge" {
			t.Fatalf("upstream saw %v, want the rewritten bare name", calls)
		}
	})

	t.Run("denied grant returns a structured denial naming the pending CR", func(t *testing.T) {
		gate.allowed = false
		gate.grantRef = "runners/toolgrant-abc123"
		gate.reason = "tool call denied: ToolGrant runners/toolgrant-abc123 is pending approval"
		w := postJSONRPC(t, s, runnerCaller(),
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"hub__approve_merge"}}`)
		if w.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", w.Code)
		}
		resp := decodeResponse(t, w)
		if resp.Error == nil || resp.Error.Code != CodeGrantRequired {
			t.Fatalf("want grant-required error, got %+v", resp.Error)
		}
		var data struct {
			Tool     string `json:"tool"`
			GrantRef string `json:"grantRef"`
			Reason   string `json:"reason"`
		}
		if err := json.Unmarshal(resp.Error.Data, &data); err != nil {
			t.Fatalf("decode denial data: %v", err)
		}
		if data.Tool != "hub__approve_merge" || data.GrantRef != "runners/toolgrant-abc123" || data.Reason == "" {
			t.Fatalf("denial data = %+v", data)
		}
		if !strings.Contains(resp.Error.Message, "toolgrant-abc123") {
			t.Errorf("denial message must name the pending CR: %q", resp.Error.Message)
		}
		calls, _ := up.seenCalls()
		if len(calls) != 1 {
			t.Errorf("denied call reached upstream (%v calls)", len(calls))
		}
	})

	t.Run("static ACL still applies before the gate", func(t *testing.T) {
		w := postJSONRPC(t, s, Caller{Namespace: "runners", ServiceAccount: "mallory"},
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"hub__approve_merge"}}`)
		if w.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", w.Code)
		}
		resp := decodeResponse(t, w)
		if resp.Error == nil || resp.Error.Code != CodeAccessDenied {
			t.Fatalf("want access-denied error, got %+v", resp.Error)
		}
	})

	t.Run("unknown tool never reaches the gate", func(t *testing.T) {
		// The gate must run after the upstream existence check: a call to a
		// tool upstream does not list must be an invalid-params denial
		// without ever consulting the gate (which would record/reuse a
		// pending ToolGrant CR and notify approvers for a phantom tool).
		gate.mu.Lock()
		callsBefore := len(gate.tools)
		gate.mu.Unlock()

		w := postJSONRPC(t, s, runnerCaller(),
			`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"hub__ghost"}}`)
		resp := decodeResponse(t, w)
		if resp.Error == nil || resp.Error.Code != CodeInvalidParams {
			t.Fatalf("want invalid-params error for unknown tool, got %+v", resp.Error)
		}
		gate.mu.Lock()
		defer gate.mu.Unlock()
		if len(gate.tools) != callsBefore {
			t.Fatalf("gate consulted for an unlisted tool: %v", gate.tools[callsBefore:])
		}
	})
}

func TestMalformedUnknownAndOversizedRequests(t *testing.T) {
	s := newTestServer(t, oneMinute,
		"  - name: hub\n    url: http://hub.invalid/mcp\n", "  []\n")

	t.Run("malformed JSON", func(t *testing.T) {
		w := postJSONRPC(t, s, runnerCaller(), `{"jsonrpc": "2.0", "method":`)
		resp := decodeResponse(t, w)
		if resp.Error == nil || resp.Error.Code != CodeParseError {
			t.Fatalf("want parse error, got %+v", resp.Error)
		}
	})

	t.Run("wrong jsonrpc version", func(t *testing.T) {
		w := postJSONRPC(t, s, runnerCaller(), `{"jsonrpc":"1.0","id":1,"method":"ping"}`)
		resp := decodeResponse(t, w)
		if resp.Error == nil || resp.Error.Code != CodeInvalidRequest {
			t.Fatalf("want invalid-request error, got %+v", resp.Error)
		}
	})

	t.Run("unknown method", func(t *testing.T) {
		w := postJSONRPC(t, s, runnerCaller(), `{"jsonrpc":"2.0","id":1,"method":"resources/list"}`)
		resp := decodeResponse(t, w)
		if resp.Error == nil || resp.Error.Code != CodeMethodNotFound {
			t.Fatalf("want method-not-found error, got %+v", resp.Error)
		}
	})

	t.Run("oversized body", func(t *testing.T) {
		body := `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"blob":"` +
			strings.Repeat("x", MaxRequestBody) + `"}}`
		w := postJSONRPC(t, s, runnerCaller(), body)
		if w.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413", w.Code)
		}
	})

	t.Run("non-POST rejected", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
		w := httptest.NewRecorder()
		s.ServeJSONRPC(w, req, runnerCaller())
		if w.Code != http.StatusMethodNotAllowed {
			t.Fatalf("status = %d, want 405", w.Code)
		}
	})
}

func TestUnhealthyUpstreamFailsOpen(t *testing.T) {
	healthy := newFakeUpstream(t, toolDef{Name: "echo"})
	dead := newFakeUpstream(t, toolDef{Name: "never_served"})
	dead.kill() // connection refused from here on

	s := newTestServer(t, oneMinute,
		fmt.Sprintf("  - name: dead\n    url: %s/mcp\n  - name: alive\n    url: %s/mcp\n", dead.url(), healthy.url()),
		"  - namespace: runners\n    serviceAccount: arc-runner\n    tools: [\"dead__*\", \"alive__*\"]\n",
	)

	w := postJSONRPC(t, s, runnerCaller(), `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (dead upstream must not fail the aggregate)", w.Code)
	}
	resp := decodeResponse(t, w)
	if resp.Error != nil {
		t.Fatalf("aggregate tools/list errored: %+v", resp.Error)
	}
	body := string(resp.Result)
	if !strings.Contains(body, "alive__echo") {
		t.Errorf("surviving upstream's tool missing: %s", body)
	}
	if strings.Contains(body, "dead__") || strings.Contains(body, "never_served") {
		t.Errorf("dead upstream contributed tools: %s", body)
	}
}

func TestUpstreamErrorFailsClosedForCall(t *testing.T) {
	up := newFakeUpstream(t, toolDef{Name: "echo"})
	s := newTestServer(t, oneMinute,
		fmt.Sprintf("  - name: hub\n    url: %s/mcp\n", up.url()),
		"  - namespace: runners\n    serviceAccount: arc-runner\n    tools: [\"hub__*\"]\n",
	)
	up.mu.Lock()
	up.failNext = true // next tools/list (verification) fails
	up.mu.Unlock()

	w := postJSONRPC(t, s, runnerCaller(),
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"hub__echo"}}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 with a JSON-RPC error", w.Code)
	}
	resp := decodeResponse(t, w)
	if resp.Error == nil {
		t.Fatalf("unverifiable tool call must fail closed, got result %s", resp.Result)
	}
}

func TestToolsCacheServesStaleOnRefreshFailure(t *testing.T) {
	up := newFakeUpstream(t, toolDef{Name: "echo"})
	// Very short TTL so the cache expires mid-test; the second list
	// hits a failing upstream and must serve the stale entry rather
	// than dropping the tool.
	s := newTestServer(t, time.Nanosecond,
		fmt.Sprintf("  - name: hub\n    url: %s/mcp\n", up.url()),
		"  - namespace: runners\n    serviceAccount: arc-runner\n    tools: [\"hub__*\"]\n",
	)

	w := postJSONRPC(t, s, runnerCaller(), `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if !strings.Contains(w.Body.String(), "hub__echo") {
		t.Fatalf("first list missing tool: %s", w.Body.String())
	}
	up.mu.Lock()
	up.failNext = true
	up.mu.Unlock()

	w = postJSONRPC(t, s, runnerCaller(), `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (stale fail-open)", w.Code)
	}
	if !strings.Contains(w.Body.String(), "hub__echo") {
		t.Errorf("stale cache not served on refresh failure: %s", w.Body.String())
	}
}

// TestIdlessRequestsRejected covers the INFO finding: a side-effecting
// tools/call (or initialize/ping/tools/list) sent as a notification
// (no id, or id:null) is rejected with CodeInvalidRequest instead of
// executing with no correlatable response.
func TestIdlessRequestsRejected(t *testing.T) {
	up := newFakeUpstream(t, toolDef{Name: "echo"})
	s := newTestServer(t, oneMinute,
		fmt.Sprintf("  - name: hub\n    url: %s/mcp\n", up.url()),
		"  - namespace: runners\n    serviceAccount: arc-runner\n    tools: [\"hub__*\"]\n",
	)

	cases := []string{
		`{"jsonrpc":"2.0","method":"initialize"}`,
		`{"jsonrpc":"2.0","id":null,"method":"ping"}`,
		`{"jsonrpc":"2.0","method":"tools/list"}`,
		`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"hub__echo"}}`,
		`{"jsonrpc":"2.0","id":null,"method":"tools/call","params":{"name":"hub__echo"}}`,
	}
	for _, body := range cases {
		w := postJSONRPC(t, s, runnerCaller(), body)
		resp := decodeResponse(t, w)
		if resp.Error == nil || resp.Error.Code != CodeInvalidRequest {
			t.Errorf("%s: error = %+v, want CodeInvalidRequest", body, resp.Error)
		}
	}
	calls, _ := up.seenCalls()
	if len(calls) != 0 {
		t.Errorf("idless tools/call executed upstream: %v", calls)
	}
}

// TestGrantRequiredInvalidGlobFailsClosed covers the ACL finding: an
// invalid requireGrantTools glob (unreachable via validated config)
// must treat the tool as grant-required rather than un-gating it.
func TestGrantRequiredInvalidGlobFailsClosed(t *testing.T) {
	up := config.Upstream{Name: "hub", RequireGrantTools: []string{"[bad"}}
	if !grantRequired(up, "hub__echo") {
		t.Fatal("invalid glob must treat the tool as grant-required (fail closed)")
	}
}

// TestUpstreamHandshakeAndSessionPinning asserts that the gateway
// performs the MCP initialize handshake against each upstream before
// tools/list/tools/call and resends the negotiated Mcp-Session-Id on
// subsequent requests (stateful SDK servers require it).
func TestUpstreamHandshakeAndSessionPinning(t *testing.T) {
	up := newFakeUpstream(t, toolDef{Name: "echo"})
	s := newTestServer(t, oneMinute,
		fmt.Sprintf("  - name: hub\n    url: %s/mcp\n", up.url()),
		"  - namespace: runners\n    serviceAccount: arc-runner\n    tools: [\"hub__*\"]\n",
	)

	w := postJSONRPC(t, s, runnerCaller(), `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "hub__echo") {
		t.Fatalf("tools/list: status = %d body = %s", w.Code, w.Body.String())
	}
	sessions := up.seenSessions()
	if len(sessions) < 2 {
		t.Fatalf("upstream saw %d requests, want initialize handshake before tools/list", len(sessions))
	}
	// First request is initialize: no session id yet. Everything after
	// carries the negotiated id.
	if sessions[0] != "" {
		t.Errorf("initialize sent with session %q, want none", sessions[0])
	}
	for _, sess := range sessions[1:] {
		if sess != "fake-session-1" {
			t.Errorf("post-handshake request sent session %q, want fake-session-1", sess)
		}
	}
}
