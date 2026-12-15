package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wrossmorrow/github-agent-runner/addons/mcp-gateway/internal/config"
)

// sseUpstream is a Streamable-HTTP MCP upstream that answers every
// request with a text/event-stream frame (the default behavior of
// major MCP SDKs), echoing the request id.
type sseUpstream struct {
	srv *httptest.Server
}

func newSSEUpstream(t *testing.T, result string) *sseUpstream {
	t.Helper()
	u := &sseUpstream{}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		payload := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":%s}`, req.ID, result)
		w.Header().Set("Content-Type", "text/event-stream")
		// A leading notification frame and keep-alive comment must be
		// skipped by the frame scanner.
		_, _ = fmt.Fprint(w, ": keep-alive\n\n",
			"event: message\ndata: ", `{"jsonrpc":"2.0","method":"notifications/message"}`, "\n\n",
			"event: message\ndata: ", payload, "\n\n")
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func newRouter(t *testing.T, url string) *upstreamRouter {
	t.Helper()
	return newUpstreamRouter(config.Upstream{Name: "hub", URL: url}, oneMinute, nil)
}

func TestSSEUpstreamToolsListAndCall(t *testing.T) {
	up := newSSEUpstream(t, `{"tools":[{"name":"echo","description":"d"}]}`)
	r := newRouter(t, up.srv.URL+"/mcp")

	t.Run("tools/list parses the SSE data frame", func(t *testing.T) {
		tools, err := r.fetchTools(context.Background())
		if err != nil {
			t.Fatalf("fetchTools: %v", err)
		}
		if len(tools) != 1 || tools[0].Name != "echo" {
			t.Fatalf("tools = %+v, want [echo]", tools)
		}
	})

	t.Run("tools/call unwraps the SSE frame and proxies as JSON", func(t *testing.T) {
		sse := newSSEUpstream(t, `{"content":[{"type":"text","text":"ok"}]}`)
		r := newRouter(t, sse.srv.URL+"/mcp")
		body, ct, err := r.callTool(context.Background(),
			rpcRequest{JSONRPC: jsonRPCVersion, ID: json.RawMessage(`7`), Method: methodToolsCall},
			"echo", json.RawMessage(`{"q":"hi"}`))
		if err != nil {
			t.Fatalf("callTool: %v", err)
		}
		if ct != "application/json" {
			t.Errorf("content type = %q, want application/json (unwrapped frame)", ct)
		}
		if !strings.Contains(string(body), `"ok"`) || !strings.Contains(string(body), `"id":7`) {
			t.Errorf("SSE frame not unwrapped to the JSON-RPC response: %s", body)
		}
	})
}

func TestSSEUpstreamWithoutResponseFrameFails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\"}\n\n"))
	}))
	t.Cleanup(srv.Close)
	r := newRouter(t, srv.URL+"/mcp")
	if _, err := r.fetchTools(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "no JSON-RPC response") {
		t.Fatalf("fetchTools err = %v, want a no-response-frame error", err)
	}
}

func TestNonJSONContentTypeRejected(t *testing.T) {
	for _, ct := range []string{"text/html", "text/plain", ""} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if ct != "" {
				w.Header().Set("Content-Type", ct)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html>proxy error page</html>"))
		}))
		r := newRouter(t, srv.URL+"/mcp")
		_, err := r.fetchTools(context.Background())
		if err == nil || !strings.Contains(err.Error(), "unsupported content type") {
			t.Errorf("content type %q: fetchTools err = %v, want unsupported-content-type error", ct, err)
		}
		srv.Close()
	}
}

func TestRedirectNotFollowed(t *testing.T) {
	var targetHits int
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":0,"result":{"tools":[]}}`))
	}))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/mcp", http.StatusTemporaryRedirect)
	}))
	defer source.Close()

	r := newRouter(t, source.URL+"/mcp")
	_, err := r.fetchTools(context.Background())
	if err == nil || !strings.Contains(err.Error(), "status 307") {
		t.Fatalf("fetchTools err = %v, want an ordinary failing status 307", err)
	}
	if targetHits != 0 {
		t.Fatalf("redirect target received %d requests; the gateway leg must be pinned to the configured URL", targetHits)
	}
}

func TestOversizedUpstreamResponseFailsExplicitly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(make([]byte, MaxRequestBody+1))
	}))
	defer srv.Close()
	r := newRouter(t, srv.URL+"/mcp")
	if _, err := r.fetchTools(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "response exceeds") {
		t.Fatalf("fetchTools err = %v, want an explicit overflow error (truncation must never pass as complete)", err)
	}
}

func TestExtractSSEResponse(t *testing.T) {
	t.Run("multi-line data joins with newlines", func(t *testing.T) {
		body := "data: {\"jsonrpc\":\"2.0\",\ndata: \"id\":1,\"result\":{}}\n\n"
		msg, err := extractSSEResponse([]byte(body))
		if err != nil {
			t.Fatalf("extractSSEResponse: %v", err)
		}
		var resp rpcResponse
		if err := json.Unmarshal(msg, &resp); err != nil {
			t.Fatalf("frame not valid JSON: %v (%s)", err, msg)
		}
	})

	t.Run("error frame is a response", func(t *testing.T) {
		msg, err := extractSSEResponse([]byte("data: {\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32601,\"message\":\"nope\"}}\r\n\r\n"))
		if err != nil {
			t.Fatalf("extractSSEResponse: %v", err)
		}
		if !strings.Contains(string(msg), "nope") {
			t.Errorf("unexpected frame: %s", msg)
		}
	})

	t.Run("no frames", func(t *testing.T) {
		if _, err := extractSSEResponse([]byte("event: ping\n\n")); err == nil {
			t.Fatal("want error for stream without a JSON-RPC response frame")
		}
	})
}

// TestCallFailureReturnsGenericMessage covers the INFO finding: the
// detailed upstream error (hostnames, ports) is logged server-side,
// and the caller only ever sees a generic message.
func TestCallFailureReturnsGenericMessage(t *testing.T) {
	up := newFakeUpstream(t, toolDef{Name: "echo"})
	s := newTestServer(t, oneMinute,
		fmt.Sprintf("  - name: hub\n    url: %s/mcp\n", up.url()),
		"  - namespace: runners\n    serviceAccount: arc-runner\n    tools: [\"hub__*\"]\n",
	)
	// Warm the tools/list cache with a successful listing, then make
	// the next request (the tools/call forward) fail.
	if w := postJSONRPC(t, s, runnerCaller(), `{"jsonrpc":"2.0","id":0,"method":"tools/list"}`); w.Code != http.StatusOK {
		t.Fatalf("warm-up tools/list status = %d", w.Code)
	}
	up.mu.Lock()
	up.failNext = true
	up.mu.Unlock()

	w := postJSONRPC(t, s, runnerCaller(),
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"hub__echo"}}`)
	if w.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", w.Code)
	}
	resp := decodeResponse(t, w)
	if resp.Error == nil || resp.Error.Message != "upstream call failed" {
		t.Fatalf("error = %+v, want generic 'upstream call failed'", resp.Error)
	}
	if strings.Contains(w.Body.String(), up.srv.Listener.Addr().String()) {
		t.Errorf("upstream address leaked to caller: %s", w.Body.String())
	}
}
