package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/wrossmorrow/github-agent-runner/addons/mcp-gateway/internal/config"
)

const (
	// MCP Streamable HTTP session headers: the session id is negotiated
	// in the initialize response and echoed on every subsequent
	// request, along with the protocol version the gateway speaks.
	headerMCPProtocolVersion = "MCP-Protocol-Version"
	headerMCPSessionID       = "Mcp-Session-Id"
)

// errExpiredSession marks the 404 an upstream returns for a request
// carrying an Mcp-Session-Id it no longer recognizes (session
// expired or server restarted); post() re-initializes and retries
// the request once.
var errExpiredSession = errors.New("upstream session expired")

// upstreamRouter is one configured upstream MCP server: it performs
// the Streamable HTTP initialize handshake on first use (caching the
// negotiated Mcp-Session-Id and resending it on every request), fetches
// and caches that server's tools/list (bounded TTL), and forwards
// tools/call requests with the tool name rewritten back to the bare
// upstream name.
//
// Upstream credentials (config.AuthFile/AuthScheme) are not applied at
// this stage: requests go out with no Authorization header, and the
// caller's token is never forwarded upstream. NewServerWithTTL logs a
// startup warning for every upstream with credentials configured so
// the gap is never silent.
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

	// MCP session state negotiated via the initialize handshake, also
	// guarded by mu. sessionID stays empty for stateless upstreams
	// that do not return an Mcp-Session-Id header.
	initialized bool
	sessionID   string
}

func newUpstreamRouter(cfg config.Upstream, ttl time.Duration, now func() time.Time) *upstreamRouter {
	if now == nil {
		now = time.Now
	}
	return &upstreamRouter{
		// A per-upstream client bounds each request by the configured
		// (or default) timeout; there is no shared connection pool, so
		// one slow upstream cannot occupy another's capacity.
		//
		// Redirects are never followed: the gateway↔upstream leg is
		// pinned to the configured URL. Following a 307/308 would
		// re-POST the caller's tool arguments to the redirect target,
		// and a 301/302 would silently flip POST to GET. A redirect
		// status is reported as an ordinary (failing) upstream status.
		cfg: cfg,
		client: &http.Client{
			Timeout: cfg.TimeoutOrDefault(),
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		ttl: ttl,
		now: now,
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
// returns the upstream's JSON-RPC response body (already unwrapped
// from an SSE frame when the upstream answered with text/event-stream)
// plus its content type for verbatim proxying.
func (u *upstreamRouter) callTool(ctx context.Context, req rpcRequest, bareName string, arguments json.RawMessage) ([]byte, string, error) {
	fwd := rpcRequest{
		JSONRPC: jsonRPCVersion,
		ID:      req.ID,
		Method:  methodToolsCall,
		Params:  mustMarshal(callParams{Name: bareName, Arguments: arguments}),
	}
	body, contentType, err := u.post(ctx, fwd)
	if err != nil {
		return nil, "", err
	}
	return body, contentType, nil
}

// fetchTools performs a tools/list round trip against the upstream.
func (u *upstreamRouter) fetchTools(ctx context.Context) ([]toolDef, error) {
	body, _, err := u.post(ctx, rpcRequest{JSONRPC: jsonRPCVersion, ID: json.RawMessage(`0`), Method: methodToolsList})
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

// ensureSession guarantees the MCP initialize handshake has run before
// any other upstream request. Per the Streamable HTTP transport, a
// client must initialize before issuing other requests: stateful MCP
// servers (the official TypeScript/Python SDKs in stateful mode)
// reject pre-handshake tools/list and tools/call, which would silently
// surface as a degraded (tool-less) upstream. The negotiated
// Mcp-Session-Id is cached and resent on every request; stateless
// upstreams simply get no session header.
func (u *upstreamRouter) ensureSession(ctx context.Context) error {
	u.mu.Lock()
	initialized := u.initialized
	u.mu.Unlock()
	if initialized {
		return nil
	}
	return u.initialize(ctx)
}

// initialize performs the Streamable HTTP initialize handshake (plus
// the notifications/initialized follow-up) and caches the negotiated
// session id. Callers must not hold u.mu.
func (u *upstreamRouter) initialize(ctx context.Context) error {
	resp, err := u.send(ctx, rpcRequest{
		JSONRPC: jsonRPCVersion,
		ID:      json.RawMessage(`-1`),
		Method:  methodInitialize,
		Params: mustMarshal(map[string]any{
			"protocolVersion": ProtocolVersionLatest,
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": serverInfoName, "version": serverVersion},
		}),
	})
	if err != nil {
		return fmt.Errorf("upstream %q: initialize: %w", u.cfg.Name, err)
	}
	var rpcResp rpcResponse
	if err := json.Unmarshal(resp.body, &rpcResp); err != nil {
		return fmt.Errorf("upstream %q: malformed initialize response: %w", u.cfg.Name, err)
	}
	if rpcResp.Error != nil {
		return fmt.Errorf("upstream %q: initialize error: %s", u.cfg.Name, rpcResp.Error.Message)
	}
	u.mu.Lock()
	u.initialized = true
	u.sessionID = resp.sessionID
	u.mu.Unlock()

	// The handshake closes with the initialized notification; surface
	// failures loudly (best effort: the session is established even if
	// the notification itself fails).
	if _, err := u.send(ctx, rpcRequest{JSONRPC: jsonRPCVersion, Method: methodInitializedNotif}); err != nil {
		slog.Warn("upstream notifications/initialized failed after initialize",
			"server", u.cfg.Name, "err", err)
	}
	return nil
}

// post sends one JSON-RPC request to the upstream endpoint (after
// ensuring the initialize handshake has run) and returns the upstream's
// JSON-RPC response body plus its content type. If the upstream
// reports the session as expired (404 on a request carrying
// Mcp-Session-Id), the router re-initializes and retries once.
func (u *upstreamRouter) post(ctx context.Context, req rpcRequest) ([]byte, string, error) {
	if err := u.ensureSession(ctx); err != nil {
		return nil, "", err
	}
	resp, err := u.send(ctx, req)
	if errors.Is(err, errExpiredSession) {
		u.mu.Lock()
		u.initialized = false
		u.sessionID = ""
		u.mu.Unlock()
		if err := u.initialize(ctx); err != nil {
			return nil, "", err
		}
		resp, err = u.send(ctx, req)
	}
	if err != nil {
		return nil, "", err
	}
	return resp.body, resp.contentType, nil
}

// upstreamResponse is one parsed upstream reply: the JSON-RPC body,
// the content type it is proxied as, and the Mcp-Session-Id header
// value from the initialize response (if the upstream returned one).
type upstreamResponse struct {
	body        []byte
	contentType string
	sessionID   string
}

// send transmits one JSON-RPC message carrying the negotiated session
// headers and returns the parsed response.
//
// The response body is bounded by MaxRequestBody (read one byte past
// the limit and failing explicitly on overflow, so truncation can
// never be mistaken for a complete response). Only JSON and SSE
// responses are accepted: the request advertises both (major MCP SDKs
// answer with text/event-stream by default), so an SSE body is parsed
// for its JSON-RPC data frame; any other content type (an HTML error
// page, plain text, ...) is a clear error rather than a silently
// mislabeled response.
func (u *upstreamRouter) send(ctx context.Context, req rpcRequest) (upstreamResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return upstreamResponse{}, fmt.Errorf("upstream %q: marshal request: %w", u.cfg.Name, err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, u.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return upstreamResponse{}, fmt.Errorf("upstream %q: build request: %w", u.cfg.Name, err)
	}
	// Deliberately constructed from scratch: the caller's headers
	// (notably Authorization) are never copied onto this request, so
	// the gateway can never leak a caller token upstream.
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json, text/event-stream")
	httpReq.Header.Set(headerMCPProtocolVersion, ProtocolVersionLatest)
	u.mu.Lock()
	sessionID := u.sessionID
	u.mu.Unlock()
	if sessionID != "" {
		httpReq.Header.Set(headerMCPSessionID, sessionID)
	}

	httpResp, err := u.client.Do(httpReq)
	if err != nil {
		return upstreamResponse{}, fmt.Errorf("upstream %q: %w", u.cfg.Name, err)
	}
	defer httpResp.Body.Close()
	respBody, err := readBoundedBody(httpResp.Body)
	if err != nil {
		return upstreamResponse{}, fmt.Errorf("upstream %q: %w", u.cfg.Name, err)
	}
	if httpResp.StatusCode == http.StatusNotFound && sessionID != "" {
		// The upstream does not know this session (expired or the
		// server restarted): signal re-initialization rather than a
		// plain failure.
		return upstreamResponse{}, fmt.Errorf("upstream %q: %w", u.cfg.Name, errExpiredSession)
	}
	if httpResp.StatusCode < 200 || httpResp.StatusCode > 299 {
		return upstreamResponse{}, fmt.Errorf("upstream %q: status %d", u.cfg.Name, httpResp.StatusCode)
	}
	if httpResp.StatusCode == http.StatusAccepted || httpResp.StatusCode == http.StatusNoContent {
		// Notification acknowledgement: nothing to parse.
		return upstreamResponse{}, nil
	}
	respSessionID := httpResp.Header.Get(headerMCPSessionID)
	switch mediaType(httpResp.Header.Get("Content-Type")) {
	case "application/json":
		return upstreamResponse{body: respBody, contentType: "application/json", sessionID: respSessionID}, nil
	case "text/event-stream":
		msg, err := extractSSEResponse(respBody)
		if err != nil {
			return upstreamResponse{}, fmt.Errorf("upstream %q: %w", u.cfg.Name, err)
		}
		// The unwrapped JSON-RPC message is proxied as JSON.
		return upstreamResponse{body: msg, contentType: "application/json", sessionID: respSessionID}, nil
	default:
		return upstreamResponse{}, fmt.Errorf("upstream %q: unsupported content type %q (want application/json or text/event-stream)",
			u.cfg.Name, httpResp.Header.Get("Content-Type"))
	}
}

// readBoundedBody reads an upstream response body with a hard
// MaxRequestBody bound, erroring explicitly when the body exceeds it
// (io.LimitReader alone would silently truncate).
func readBoundedBody(r io.Reader) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, MaxRequestBody+1))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if len(body) > MaxRequestBody {
		return nil, fmt.Errorf("response exceeds %d bytes", MaxRequestBody)
	}
	return body, nil
}

// mediaType strips parameters from a Content-Type header value
// ("application/json; charset=utf-8" → "application/json").
func mediaType(contentType string) string {
	if i := strings.Index(contentType, ";"); i >= 0 {
		contentType = contentType[:i]
	}
	return strings.ToLower(strings.TrimSpace(contentType))
}

// extractSSEResponse parses a text/event-stream body and returns the
// JSON-RPC response carried in its first `data:` frame. The stream may
// interleave other events (notifications, keep-alive comments); frames
// are scanned until one whose payload parses as a JSON-RPC 2.0 response
// (a non-empty result or error object). The scan is bounded: post()
// already capped the body at MaxRequestBody.
func extractSSEResponse(body []byte) (json.RawMessage, error) {
	var data []string
	flush := func() (json.RawMessage, bool) {
		if len(data) == 0 {
			return nil, false
		}
		payload := []byte(strings.Join(data, "\n"))
		data = nil
		var resp rpcResponse
		if err := json.Unmarshal(payload, &resp); err != nil {
			return nil, false
		}
		if resp.Result == nil && resp.Error == nil {
			// A notification or request, not a response: keep scanning.
			return nil, false
		}
		return payload, true
	}
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			// Blank line: end of event.
			if msg, ok := flush(); ok {
				return msg, nil
			}
			continue
		}
		if !strings.HasPrefix(line, "data:") {
			// event:, id:, retry:, and comment (:) lines are irrelevant
			// for a single response-bearing event.
			continue
		}
		data = append(data, strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
	}
	if msg, ok := flush(); ok {
		return msg, nil
	}
	return nil, fmt.Errorf("text/event-stream body contains no JSON-RPC response frame")
}

func mustMarshal(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage("{}")
	}
	return b
}
