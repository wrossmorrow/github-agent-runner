package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newTestServer(t *testing.T, opt Options) (*Server, *httptest.Server) {
	t.Helper()
	reg := NewRegistry()
	reg.Register(Tool{
		Name:        "echo_tool",
		Description: "test tool",
		InputSchema: json.RawMessage(`{"type":"object"}`),
		Handler: func(_ context.Context, args json.RawMessage) (any, error) {
			var in map[string]string
			_ = json.Unmarshal(args, &in)
			return map[string]any{"valid": false, "errors": []string{"fake failure for " + in["text"]}}, nil
		},
	})
	srv := NewServer(reg, opt)
	return srv, httptest.NewServer(srv.Handler())
}

func postMCP(t *testing.T, ts *httptest.Server, body string, headers map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func decodeResponse(t *testing.T, resp *http.Response) rpcResponse {
	t.Helper()
	var out rpcResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return out
}

func TestJSONRPCInitializeSupportedVersions(t *testing.T) {
	_, ts := newTestServer(t, Options{})
	t.Cleanup(ts.Close)
	for _, version := range []string{"2025-03-26", "2024-11-05"} {
		body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":%q}}`, version)
		resp := postMCP(t, ts, body, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("initialize %s: status %d", version, resp.StatusCode)
		}
		out := decodeResponse(t, resp)
		if out.Error != nil {
			t.Fatalf("initialize %s: rpc error %v", version, out.Error)
		}
		result, ok := out.Result.(map[string]any)
		if !ok {
			t.Fatalf("initialize %s: result is %T", version, out.Result)
		}
		if got := result["protocolVersion"]; got != version {
			t.Errorf("initialize %s: protocolVersion = %v", version, got)
		}
	}
}

func TestJSONRPCInitializeUnknownVersionFallsBack(t *testing.T) {
	_, ts := newTestServer(t, Options{})
	t.Cleanup(ts.Close)
	body := `{"jsonrpc":"2.0","id":"a","method":"initialize","params":{"protocolVersion":"1996-01-01"}}`
	resp := postMCP(t, ts, body, nil)
	out := decodeResponse(t, resp)
	result := out.Result.(map[string]any)
	if got := result["protocolVersion"]; got != "2025-03-26" {
		t.Errorf("expected default protocolVersion, got %v", got)
	}
}

func TestJSONRPCGetAndDeleteMethodNotAllowed(t *testing.T) {
	_, ts := newTestServer(t, Options{Auth: "tok"})
	t.Cleanup(ts.Close)
	for _, method := range []string{http.MethodGet, http.MethodDelete, http.MethodPut} {
		req, err := http.NewRequest(method, ts.URL+"/mcp", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer tok")
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("%s /mcp: status = %d, want 405", method, resp.StatusCode)
		}
	}
}

func TestJSONRPCNotificationReturns202(t *testing.T) {
	_, ts := newTestServer(t, Options{})
	t.Cleanup(ts.Close)
	resp := postMCP(t, ts, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, nil)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("notification status = %d, want 202", resp.StatusCode)
	}
	_ = resp.Body.Close()
}

func TestJSONRPCAuthRequired(t *testing.T) {
	_, ts := newTestServer(t, Options{Auth: "secret-token"})
	t.Cleanup(ts.Close)
	body := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	resp := postMCP(t, ts, body, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("missing token: status = %d, want 401", resp.StatusCode)
	}
	_ = resp.Body.Close()
	resp = postMCP(t, ts, body, map[string]string{"Authorization": "Bearer wrong"})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("wrong token: status = %d, want 401", resp.StatusCode)
	}
	_ = resp.Body.Close()
	resp = postMCP(t, ts, body, map[string]string{"Authorization": "Bearer secret-token"})
	if resp.StatusCode != http.StatusOK {
		t.Errorf("good token: status = %d, want 200", resp.StatusCode)
	}
	out := decodeResponse(t, resp)
	if out.Error != nil {
		t.Errorf("good token: rpc error %v", out.Error)
	}
}

func TestJSONRPCPingAndToolsList(t *testing.T) {
	_, ts := newTestServer(t, Options{})
	t.Cleanup(ts.Close)
	resp := postMCP(t, ts, `{"jsonrpc":"2.0","id":2,"method":"ping"}`, nil)
	out := decodeResponse(t, resp)
	if out.Error != nil || string(out.ID) != "2" {
		t.Fatalf("ping: %+v", out)
	}

	resp = postMCP(t, ts, `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`, nil)
	out = decodeResponse(t, resp)
	result, ok := out.Result.(map[string]any)
	if !ok {
		t.Fatalf("tools/list result: %T", out.Result)
	}
	tools, ok := result["tools"].([]any)
	if !ok || len(tools) != 1 {
		t.Fatalf("tools/list tools: %v", result["tools"])
	}
}

func TestJSONRPCToolsCallStructuredFailure(t *testing.T) {
	_, ts := newTestServer(t, Options{})
	t.Cleanup(ts.Close)
	body := `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo_tool","arguments":{"text":"boom"}}}`
	resp := postMCP(t, ts, body, nil)
	out := decodeResponse(t, resp)
	if out.Error != nil {
		t.Fatalf("unexpected rpc error: %v", out.Error)
	}
	result, ok := out.Result.(map[string]any)
	if !ok {
		t.Fatalf("result type %T", out.Result)
	}
	if result["isError"] != false {
		t.Errorf("isError = %v, want false for validation failures", result["isError"])
	}
	content := result["content"].([]any)[0].(map[string]any)
	text := content["text"].(string)
	if !strings.Contains(text, `"valid": false`) || !strings.Contains(text, "fake failure for boom") {
		t.Errorf("content text missing structured diagnostics: %s", text)
	}
}

func TestJSONRPCToolsCallUnknownTool(t *testing.T) {
	_, ts := newTestServer(t, Options{})
	t.Cleanup(ts.Close)
	body := `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"nope","arguments":{}}}`
	resp := postMCP(t, ts, body, nil)
	out := decodeResponse(t, resp)
	if out.Error == nil || out.Error.Code != codeInvalidParams {
		t.Fatalf("expected invalid params error, got %+v", out)
	}
}

func TestJSONRPCMethodNotFound(t *testing.T) {
	_, ts := newTestServer(t, Options{})
	t.Cleanup(ts.Close)
	resp := postMCP(t, ts, `{"jsonrpc":"2.0","id":6,"method":"bogus/method"}`, nil)
	out := decodeResponse(t, resp)
	if out.Error == nil || out.Error.Code != codeMethodNotFound {
		t.Fatalf("expected method not found, got %+v", out)
	}
}

func TestJSONRPCBodySizeLimit(t *testing.T) {
	_, ts := newTestServer(t, Options{MaxBodyBytes: 64})
	t.Cleanup(ts.Close)
	huge := `{"jsonrpc":"2.0","id":7,"method":"ping","pad":"` + strings.Repeat("x", 200) + `"}`
	resp := postMCP(t, ts, huge, nil)
	out := decodeResponse(t, resp)
	if out.Error == nil || out.Error.Code != codeParseError {
		t.Fatalf("expected parse error for oversized body, got %+v", out)
	}
}

func TestJSONRPCMalformedParseError(t *testing.T) {
	_, ts := newTestServer(t, Options{})
	t.Cleanup(ts.Close)
	resp := postMCP(t, ts, `{not json`, nil)
	out := decodeResponse(t, resp)
	if out.Error == nil || out.Error.Code != codeParseError {
		t.Fatalf("expected parse error, got %+v", out)
	}
}
