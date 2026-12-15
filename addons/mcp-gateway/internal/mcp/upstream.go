package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/wrossmorrow/github-agent-runner/addons/mcp-gateway/internal/config"
)

// upstreamRouter is one configured upstream MCP server: it fetches and
// caches that server's tools/list (bounded TTL) and forwards
// tools/call requests with the tool name rewritten back to the bare
// upstream name.
//
// Upstream credentials (config.AuthFile/AuthScheme) are not applied at
// this stage: requests go out with no Authorization header, and the
// caller's token is never forwarded upstream.
type upstreamRouter struct {
	cfg    config.Upstream
	client *http.Client
	ttl    time.Duration
	now    func() time.Time

	// mu guards the cached listing. The fetch itself runs outside the
	// lock (concurrent callers may fetch simultaneously; the cache only
	// bounds staleness, it does not serialize refreshes).
	mu        sync.Mutex
	cached    []toolDef
	fetchedAt time.Time
}

func newUpstreamRouter(cfg config.Upstream, ttl time.Duration, now func() time.Time) *upstreamRouter {
	if now == nil {
		now = time.Now
	}
	return &upstreamRouter{
		// A per-upstream client bounds each request by the configured
		// (or default) timeout; there is no shared connection pool, so
		// one slow upstream cannot occupy another's capacity.
		cfg:    cfg,
		client: &http.Client{Timeout: cfg.TimeoutOrDefault()},
		ttl:    ttl,
		now:    now,
	}
}

// tools returns the upstream's current tool list, serving a fresh cache
// entry when possible. Fetch errors fall back to a stale cache entry
// (degraded fail-open) before surfacing the error, so one unhealthy
// upstream can never fail the aggregate tools/list.
func (u *upstreamRouter) tools(ctx context.Context) ([]toolDef, error) {
	u.mu.Lock()
	if u.cached != nil && u.now().Sub(u.fetchedAt) < u.ttl {
		cached := u.cached
		u.mu.Unlock()
		return cached, nil
	}
	u.mu.Unlock()

	tools, err := u.fetchTools(ctx)
	if err != nil {
		u.mu.Lock()
		stale := u.cached
		u.mu.Unlock()
		if stale != nil {
			slog.Warn("upstream tools/list failed; serving stale cache",
				"server", u.cfg.Name, "err", err)
			return stale, nil
		}
		return nil, err
	}
	u.mu.Lock()
	u.cached = tools
	u.fetchedAt = u.now()
	u.mu.Unlock()
	return tools, nil
}

// hasTool reports whether the upstream currently lists tool (bare
// name). Fetch/lookup failures fail closed: an unverifiable tool is
// never callable.
func (u *upstreamRouter) hasTool(ctx context.Context, tool string) (bool, error) {
	tools, err := u.tools(ctx)
	if err != nil {
		return false, err
	}
	for _, t := range tools {
		if t.Name == tool {
			return true, nil
		}
	}
	return false, nil
}

// callTool forwards a tools/call to the upstream with the tool name
// rewritten to the bare upstream name and no caller credentials, and
// returns the upstream's raw JSON-RPC response body plus its content
// type for verbatim proxying.
func (u *upstreamRouter) callTool(ctx context.Context, req rpcRequest, bareName string, arguments json.RawMessage) ([]byte, string, error) {
	fwd := rpcRequest{
		JSONRPC: jsonRPCVersion,
		ID:      req.ID,
		Method:  methodToolsCall,
		Params:  mustMarshal(callParams{Name: bareName, Arguments: arguments}),
	}
	body, err := u.post(ctx, fwd)
	if err != nil {
		return nil, "", err
	}
	return body, "application/json", nil
}

// fetchTools performs a tools/list round trip against the upstream.
func (u *upstreamRouter) fetchTools(ctx context.Context) ([]toolDef, error) {
	body, err := u.post(ctx, rpcRequest{JSONRPC: jsonRPCVersion, ID: json.RawMessage(`0`), Method: methodToolsList})
	if err != nil {
		return nil, err
	}
	var resp rpcResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("upstream %q: malformed tools/list response: %w", u.cfg.Name, err)
	}
	if resp.Error != nil {
		return nil, fmt.Errorf("upstream %q: tools/list error: %s", u.cfg.Name, resp.Error.Message)
	}
	var result struct {
		Tools []toolDef `json:"tools"`
	}
	if err := json.Unmarshal(resp.Result, &result); err != nil {
		return nil, fmt.Errorf("upstream %q: malformed tools/list result: %w", u.cfg.Name, err)
	}
	return result.Tools, nil
}

// post sends one JSON-RPC request to the upstream endpoint. The
// response body is bounded by MaxRequestBody: an upstream cannot
// stream an unbounded reply into gateway memory.
func (u *upstreamRouter) post(ctx context.Context, req rpcRequest) ([]byte, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("upstream %q: marshal request: %w", u.cfg.Name, err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, u.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("upstream %q: build request: %w", u.cfg.Name, err)
	}
	// Deliberately constructed from scratch: the caller's headers
	// (notably Authorization) are never copied onto this request, so
	// the gateway can never leak a caller token upstream.
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json, text/event-stream")

	httpResp, err := u.client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("upstream %q: %w", u.cfg.Name, err)
	}
	defer httpResp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(httpResp.Body, MaxRequestBody))
	if err != nil {
		return nil, fmt.Errorf("upstream %q: read response: %w", u.cfg.Name, err)
	}
	if httpResp.StatusCode < 200 || httpResp.StatusCode > 299 {
		return nil, fmt.Errorf("upstream %q: status %d", u.cfg.Name, httpResp.StatusCode)
	}
	return respBody, nil
}

func mustMarshal(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage("{}")
	}
	return b
}
