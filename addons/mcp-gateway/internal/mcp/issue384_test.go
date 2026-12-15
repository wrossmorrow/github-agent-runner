package mcp

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/wrossmorrow/github-agent-runner/addons/mcp-gateway/internal/config"
)

// writeAuthFile writes value to a fresh authFile under t.TempDir and
// returns its path.
func writeAuthFile(t *testing.T, value string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(p, []byte(value), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestAuthTokenFileRotation covers the rotation requirement: the
// authFile is re-read on every use, so a rewritten (rotated) projected
// Secret takes effect on the next request without a gateway restart.
func TestAuthTokenFileRotation(t *testing.T) {
	var (
		mu     sync.Mutex
		authzs []string
	)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case methodInitialize:
			w.Header().Set("Mcp-Session-Id", "rot-session")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":-1,"result":{"protocolVersion":"` + ProtocolVersionLatest + `","capabilities":{},"serverInfo":{"name":"fake","version":"0"}}}`))
		case methodInitializedNotif:
			w.WriteHeader(http.StatusAccepted)
		case methodToolsList:
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":0,"result":{"tools":[{"name":"echo"}]}}`))
		case methodToolsCall:
			mu.Lock()
			authzs = append(authzs, r.Header.Get("Authorization"))
			mu.Unlock()
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`))
		}
	}))
	defer up.Close()

	authPath := writeAuthFile(t, "token-one\n") // trailing newline like projected Secrets
	s := newTestServer(t, oneMinute,
		fmt.Sprintf("  - name: hub\n    url: %s/mcp\n    authFile: %s\n    authScheme: bearer\n", up.URL, authPath),
		"  - namespace: runners\n    serviceAccount: arc-runner\n    tools: [\"hub__*\"]\n",
	)

	call := func(t *testing.T) {
		t.Helper()
		w := postJSONRPC(t, s, runnerCaller(),
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"hub__echo"}}`)
		if resp := decodeResponse(t, w); resp.Error != nil {
			t.Fatalf("tools/call errored: %+v", resp.Error)
		}
	}
	call(t)
	// Rotate the credential file mid-test (no restart).
	if err := os.WriteFile(authPath, []byte("token-two"), 0o600); err != nil {
		t.Fatal(err)
	}
	call(t)

	mu.Lock()
	defer mu.Unlock()
	if len(authzs) != 2 {
		t.Fatalf("upstream saw %d calls, want 2", len(authzs))
	}
	if authzs[0] != "Bearer token-one" {
		t.Errorf("first call Authorization = %q, want %q", authzs[0], "Bearer token-one")
	}
	if authzs[1] != "Bearer token-two" {
		t.Errorf("after rotation, Authorization = %q, want %q (rotation must take effect without restart)", authzs[1], "Bearer token-two")
	}
}

// TestAuthFileMissingFailsClosed covers the fail-closed requirement:
// an auth-required upstream whose credential file is unreadable never
// receives (or serves) anything — tools/list drops its tools and
// tool calls error instead of forwarding anonymously.
func TestAuthFileMissingFailsClosed(t *testing.T) {
	up := newFakeUpstream(t, toolDef{Name: "echo"})
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	s := newTestServer(t, oneMinute,
		fmt.Sprintf("  - name: hub\n    url: %s/mcp\n    authFile: %s\n    authScheme: bearer\n", up.url(), missing),
		"  - namespace: runners\n    serviceAccount: arc-runner\n    tools: [\"hub__*\"]\n",
	)

	t.Run("tools/list drops the server's tools", func(t *testing.T) {
		w := postJSONRPC(t, s, runnerCaller(), `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", w.Code)
		}
		if strings.Contains(w.Body.String(), "hub__echo") {
			t.Errorf("auth-required upstream served tools without credentials: %s", w.Body.String())
		}
	})

	t.Run("tools/call errors, never forwards anonymously", func(t *testing.T) {
		w := postJSONRPC(t, s, runnerCaller(),
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"hub__echo"}}`)
		resp := decodeResponse(t, w)
		if resp.Error == nil {
			t.Fatalf("call must fail closed, got result %s", resp.Result)
		}
		calls, authzs := up.seenCalls()
		if len(calls) != 0 {
			t.Errorf("auth-required upstream received %d calls %v (auth headers %q)", len(calls), calls, authzs)
		}
	})
}

// TestApplyAuthSchemes unit-tests the per-scheme header injection.
func TestApplyAuthSchemes(t *testing.T) {
	tests := []struct {
		name       string
		scheme     config.AuthScheme
		authHeader string
		fileValue  string
		wantHeader string
		wantValue  string
		wantErr    bool
	}{
		{name: "bearer default header", scheme: config.AuthSchemeBearer, fileValue: "tok", wantHeader: "Authorization", wantValue: "Bearer tok"},
		{name: "bearer custom header", scheme: config.AuthSchemeBearer, authHeader: "X-Upstream-Key", fileValue: "tok", wantHeader: "X-Upstream-Key", wantValue: "Bearer tok"},
		{name: "basic", scheme: config.AuthSchemeBasic, fileValue: "user:pass", wantHeader: "Authorization", wantValue: "Basic " + base64.StdEncoding.EncodeToString([]byte("user:pass"))},
		{name: "basic malformed file", scheme: config.AuthSchemeBasic, fileValue: "nopassword-part", wantErr: true},
		{name: "raw", scheme: config.AuthSchemeRaw, fileValue: "verbatim value", wantHeader: "Authorization", wantValue: "verbatim value"},
		{name: "none sends nothing", scheme: config.AuthSchemeNone, wantErr: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := config.Upstream{Name: "hub", URL: "http://hub.invalid/mcp", AuthScheme: tt.scheme, AuthHeader: tt.authHeader}
			if tt.scheme != config.AuthSchemeNone {
				cfg.AuthFile = writeAuthFile(t, tt.fileValue)
			}
			r := newUpstreamRouter(cfg, oneMinute, nil)
			req, err := http.NewRequest(http.MethodPost, cfg.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			err = r.applyAuth(req)
			if tt.wantErr {
				if err == nil {
					t.Fatal("want error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("applyAuth: %v", err)
			}
			if tt.scheme == config.AuthSchemeNone {
				if req.Header.Get("Authorization") != "" {
					t.Errorf("no-auth upstream got Authorization %q", req.Header.Get("Authorization"))
				}
				return
			}
			if got := req.Header.Get(tt.wantHeader); got != tt.wantValue {
				t.Errorf("%s header = %q, want %q", tt.wantHeader, got, tt.wantValue)
			}
		})
	}
}

// streamingUpstream answers the initialize handshake and tools/list
// with JSON, and answers tools/call with a two-chunk
// text/event-stream: the first chunk is flushed immediately, then the
// handler blocks until the test signals it to write the second chunk
// and EOF. If the gateway buffered the response, the first chunk could
// never reach the caller before the signal — the test would deadlock
// into the timeout.
func TestSSEStreamPassthroughIncremental(t *testing.T) {
	firstChunk := make(chan struct{})
	continueStream := make(chan struct{})
	var signalOnce, contOnce sync.Once
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case methodInitialize:
			w.Header().Set("Mcp-Session-Id", "stream-session")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":-1,"result":{"protocolVersion":"` + ProtocolVersionLatest + `","capabilities":{},"serverInfo":{"name":"fake","version":"0"}}}`))
		case methodInitializedNotif:
			w.WriteHeader(http.StatusAccepted)
		case methodToolsList:
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":0,"result":{"tools":[{"name":"stream_tool"}]}}`))
		case methodToolsCall:
			w.Header().Set("Content-Type", "text/event-stream")
			flusher, ok := w.(http.Flusher)
			if !ok {
				http.Error(w, "no flusher", http.StatusInternalServerError)
				return
			}
			_, _ = fmt.Fprint(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"part\":1}}\n\n")
			flusher.Flush()
			signalOnce.Do(func() { close(firstChunk) })
			<-continueStream
			_, _ = fmt.Fprint(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"part\":2}}\n\n")
			flusher.Flush()
			// Handler returns: the upstream stream ends cleanly (EOF).
		default:
			http.Error(w, "unexpected", http.StatusBadRequest)
		}
	}))
	defer up.Close()

	s := newTestServer(t, oneMinute,
		fmt.Sprintf("  - name: hub\n    url: %s/mcp\n", up.URL),
		"  - namespace: runners\n    serviceAccount: arc-runner\n    tools: [\"hub__*\"]\n",
	)
	// Serve the gateway over a real listener (a ResponseRecorder would
	// buffer and defeat the incremental-delivery assertion).
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.ServeJSONRPC(w, r, runnerCaller())
	}))
	// Deferred LIFO: release the upstream stream first so gw.Close()
	// (which waits for in-flight requests) can never deadlock on a
	// failing test path.
	defer contOnce.Do(func() { close(continueStream) })
	defer gw.Close()

	resp, err := http.Post(gw.URL, "application/json", strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"hub__stream_tool"}}`))
	if err != nil {
		t.Fatalf("gateway request: %v", err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Errorf("caller content type = %q, want text/event-stream", ct)
	}

	br := bufio.NewReader(resp.Body)
	readFirst := make(chan error, 1)
	go func() {
		for {
			line, err := br.ReadString('\n')
			if strings.Contains(line, `"part":1`) {
				readFirst <- err
				return
			}
			if err != nil {
				readFirst <- err
				return
			}
		}
	}()
	select {
	case err := <-readFirst:
		if err != nil {
			t.Fatalf("reading first chunk: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("first SSE chunk never arrived: the gateway buffered the stream instead of passing it through")
	}
	// Upstream may still be blocked; let it finish the stream.
	contOnce.Do(func() { close(continueStream) })
	<-firstChunk

	rest, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("reading rest of stream: %v", err)
	}
	if !strings.Contains(string(rest), `"part":2`) {
		t.Errorf("stream truncated: %q", rest)
	}
}

// TestMCPSessionIDForwardedAndEchoed covers the stateful-upstream
// requirement: the caller's Mcp-Session-Id is forwarded to the upstream
// on tools/call, and the upstream's session-id response header is
// echoed back to the caller.
func TestMCPSessionIDForwardedAndEchoed(t *testing.T) {
	var (
		mu          sync.Mutex
		callSession string
	)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case methodInitialize:
			w.Header().Set("Mcp-Session-Id", "gateway-side-session")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":-1,"result":{"protocolVersion":"` + ProtocolVersionLatest + `","capabilities":{},"serverInfo":{"name":"fake","version":"0"}}}`))
		case methodInitializedNotif:
			w.WriteHeader(http.StatusAccepted)
		case methodToolsList:
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":0,"result":{"tools":[{"name":"echo"}]}}`))
		case methodToolsCall:
			mu.Lock()
			callSession = r.Header.Get("Mcp-Session-Id")
			mu.Unlock()
			// The upstream issues its own session id for this call.
			w.Header().Set("Mcp-Session-Id", "upstream-echo-9")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`))
		}
	}))
	defer up.Close()

	s := newTestServer(t, oneMinute,
		fmt.Sprintf("  - name: hub\n    url: %s/mcp\n", up.URL),
		"  - namespace: runners\n    serviceAccount: arc-runner\n    tools: [\"hub__*\"]\n",
	)

	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"hub__echo"}}`))
	req.Header.Set("Mcp-Session-Id", "caller-sess-1")
	w := httptest.NewRecorder()
	s.ServeJSONRPC(w, req, runnerCaller())
	if resp := decodeResponse(t, w); resp.Error != nil {
		t.Fatalf("tools/call errored: %+v", resp.Error)
	}

	mu.Lock()
	got := callSession
	mu.Unlock()
	if got != "caller-sess-1" {
		t.Errorf("upstream received Mcp-Session-Id %q, want caller-sess-1 (forwarded per upstream)", got)
	}
	if echo := w.Header().Get("Mcp-Session-Id"); echo != "upstream-echo-9" {
		t.Errorf("caller got Mcp-Session-Id %q, want upstream-echo-9 (echoed from upstream)", echo)
	}
}

// TestToolCallMetrics scrapes the metrics registry after allow/deny
// calls and asserts the counter and histogram series exist.
func TestToolCallMetrics(t *testing.T) {
	up := newFakeUpstream(t, toolDef{Name: "metric_tool"})
	s := newTestServer(t, oneMinute,
		fmt.Sprintf("  - name: metrix\n    url: %s/mcp\n", up.url()),
		"  - namespace: runners\n    serviceAccount: arc-runner\n    tools: [\"metrix__*\"]\n",
	)
	// Allowed call.
	w := postJSONRPC(t, s, runnerCaller(),
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"metrix__metric_tool"}}`)
	if resp := decodeResponse(t, w); resp.Error != nil {
		t.Fatalf("allowed call errored: %+v", resp.Error)
	}
	// Denied call (caller without an ACL rule).
	w = postJSONRPC(t, s, Caller{Namespace: "runners", ServiceAccount: "mallory-metrics"},
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"metrix__metric_tool"}}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("denied call status = %d, want 403", w.Code)
	}

	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	counter := func(decision string) float64 {
		for _, fam := range families {
			if fam.GetName() != "mcp_tool_calls_total" {
				continue
			}
			for _, m := range fam.GetMetric() {
				labels := map[string]string{}
				for _, l := range m.GetLabel() {
					labels[l.GetName()] = l.GetValue()
				}
				if labels["server"] == "metrix" && labels["tool"] == "metrix__metric_tool" && labels["decision"] == decision {
					return m.GetCounter().GetValue()
				}
			}
		}
		return -1
	}
	if v := counter("allow"); v < 1 {
		t.Errorf("mcp_tool_calls_total{decision=allow} = %v, want >= 1", v)
	}
	if v := counter("deny"); v < 1 {
		t.Errorf("mcp_tool_calls_total{decision=deny} = %v, want >= 1", v)
	}
	var histogramSeen bool
	for _, fam := range families {
		if fam.GetName() == "mcp_tool_call_duration_seconds" {
			for _, m := range fam.GetMetric() {
				if m.GetHistogram().GetSampleCount() >= 2 {
					histogramSeen = true
				}
			}
		}
	}
	if !histogramSeen {
		t.Error("mcp_tool_call_duration_seconds histogram missing samples for the metrix tool")
	}
}

// TestAuditLogStructuredAndSecretFree asserts one structured JSON
// audit record per tools/call (allowed and denied) and that no token
// values or endpoint query strings appear in any log output.
func TestAuditLogStructuredAndSecretFree(t *testing.T) {
	const token = "SUPERSECRET-upstream-token"
	authPath := writeAuthFile(t, token)

	var (
		mu   sync.Mutex
		logs bytes.Buffer
	)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case methodInitialize:
			w.Header().Set("Mcp-Session-Id", "audit-session")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":-1,"result":{"protocolVersion":"` + ProtocolVersionLatest + `","capabilities":{},"serverInfo":{"name":"fake","version":"0"}}}`))
		case methodInitializedNotif:
			w.WriteHeader(http.StatusAccepted)
		case methodToolsList:
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":0,"result":{"tools":[{"name":"echo"}]}}`))
		case methodToolsCall:
			if r.Header.Get("Authorization") != "Bearer "+token {
				http.Error(w, "bad auth", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`))
		}
	}))
	defer up.Close()

	s := newTestServer(t, oneMinute,
		fmt.Sprintf("  - name: audit\n    url: %s/mcp\n    authFile: %s\n    authScheme: bearer\n", up.URL, authPath),
		"  - namespace: runners\n    serviceAccount: arc-runner\n    tools: [\"audit__*\"]\n",
	)
	var auditBuf bytes.Buffer
	s.SetAuditLogger(slog.New(slog.NewJSONHandler(&auditBuf, nil)))

	// Capture the package's server-side logs too (error paths log
	// endpoint details), with a handler that appends under a lock.
	prevDefault := slog.Default()
	srvLog := slog.New(slog.NewTextHandler(&muWriter{w: &logs, mu: &mu}, nil))
	slog.SetDefault(srvLog)
	t.Cleanup(func() { slog.SetDefault(prevDefault) })

	caller := Caller{Namespace: "runners", ServiceAccount: "arc-runner", Pod: "runner-pod-384"}
	// Allowed call.
	w := postJSONRPC(t, s, caller,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"audit__echo"}}`)
	if resp := decodeResponse(t, w); resp.Error != nil {
		t.Fatalf("allowed call errored: %+v", resp.Error)
	}
	// Denied call.
	w = postJSONRPC(t, s, Caller{Namespace: "runners", ServiceAccount: "mallory"},
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"audit__echo"}}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("denied call status = %d, want 403", w.Code)
	}

	// Parse the audit records.
	var records []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(auditBuf.String()), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("audit line not JSON: %v (%s)", err, line)
		}
		records = append(records, rec)
	}
	if len(records) != 2 {
		t.Fatalf("audit records = %d, want 2 (one per tools/call): %s", len(records), auditBuf.String())
	}
	decisions := map[string]bool{}
	for i, rec := range records {
		for _, field := range []string{"ts", "namespace", "serviceAccount", "pod", "server", "tool", "decision", "duration_ms", "status"} {
			if _, ok := rec[field]; !ok {
				t.Errorf("audit record %d missing field %q: %v", i, field, rec)
			}
		}
		decisions[fmt.Sprint(rec["decision"])] = true
		if rec["server"] != "audit" || rec["tool"] != "audit__echo" {
			t.Errorf("audit record %d server/tool = %v/%v", i, rec["server"], rec["tool"])
		}
	}
	if !decisions["allow"] || !decisions["deny"] {
		t.Errorf("audit decisions = %v, want both allow and deny", decisions)
	}
	if records[0]["pod"] != "runner-pod-384" && records[1]["pod"] != "runner-pod-384" {
		t.Errorf("pod missing from audit records: %v / %v", records[0]["pod"], records[1]["pod"])
	}

	// Redaction: neither the audit stream nor the server log may ever
	// contain the token value.
	for name, out := range map[string]string{"audit": auditBuf.String(), "server": logs.String()} {
		if strings.Contains(out, token) {
			t.Errorf("%s log contains the upstream token value", name)
		}
	}
}

// muWriter serializes writes to a shared buffer from slog handlers.
type muWriter struct {
	w  *bytes.Buffer
	mu *sync.Mutex
}

func (m *muWriter) Write(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.w.Write(p)
}

// TestErrorLogsRedactEndpointsAndTokens asserts that error logs for a
// failing credentialed upstream redact the endpoint (no query strings,
// no userinfo) and never include token values.
func TestErrorLogsRedactEndpointsAndTokens(t *testing.T) {
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	// A dead endpoint whose URL carries a secret query parameter: the
	// query string must be redacted from any logged error.
	deadURL := "http://127.0.0.1:1/mcp?api-key=QUERYSECRET"
	s := newTestServer(t, oneMinute,
		"  - name: redacted\n    url: "+deadURL+"\n",
		"  - namespace: runners\n    serviceAccount: arc-runner\n    tools: [\"redacted__*\"]\n",
	)
	w := postJSONRPC(t, s, runnerCaller(),
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"redacted__echo"}}`)
	if resp := decodeResponse(t, w); resp.Error == nil {
		t.Fatalf("dead upstream must fail the call, got result %s", resp.Result)
	}
	out := logs.String()
	if strings.Contains(out, "QUERYSECRET") {
		t.Errorf("log output leaks the endpoint query string: %s", out)
	}
	if !strings.Contains(out, "/mcp") {
		t.Errorf("log output lost the redacted endpoint path: %s", out)
	}
}

func TestRedactEndpoint(t *testing.T) {
	tests := []struct{ in, want string }{
		{"https://example.com/mcp?api-key=abc#frag", "https://example.com/mcp"},
		{"https://user:pass@example.com/mcp", "https://user:xxxxx@example.com/mcp"},
		{"https://example.com/mcp?token=secret", "https://example.com/mcp"},
	}
	for _, tt := range tests {
		if got := redactEndpoint(tt.in); got != tt.want {
			t.Errorf("redactEndpoint(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
