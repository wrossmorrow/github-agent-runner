package mcp

import (
	"bytes"
	"context"
	"encoding/base64"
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

	// defaultAuthHeader is the header the gateway injects credentials
	// into for bearer/raw schemes when the upstream config does not
	// override it with authHeader.
	defaultAuthHeader = "Authorization"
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
// Upstream credentials (config.AuthFile/AuthScheme) are read from disk
// on every request via a config.CredentialSource, so rotated projected
// Secrets take effect without a restart. An upstream whose credential
// file is missing/unreadable fails closed: tool calls error and its
// tools drop from the aggregate listing — the gateway never falls back
// to anonymous forwarding for an auth-required upstream. The caller's
// own token is never forwarded upstream.
type upstreamRouter struct {
	cfg    config.Upstream
	client *http.Client
	// streamClient serves tools/call requests: it has no whole-request
	// timeout so long-lived text/event-stream responses are never cut
	// off mid-stream, but its Transport bounds time-to-first-byte via
	// ResponseHeaderTimeout — a stalled or black-holing upstream that
	// accepts the connection but never finishes its response headers
	// fails at the configured (or default) timeout instead of hanging
	// the caller forever, and buffered application/json replies on this
	// client are bounded by the same header bound.
	streamClient *http.Client
	// cred reads the upstream credential from disk on every use; nil
	// when the upstream requires no auth.
	cred *config.CredentialSource
	ttl  time.Duration
	now  func() time.Time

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
	// Redirects are never followed on either client: the
	// gateway↔upstream leg is pinned to the configured URL. Following
	// a 307/308 would re-POST the caller's tool arguments to the
	// redirect target, and a 301/302 would silently flip POST to GET.
	// A redirect status is reported as an ordinary (failing) status.
	mkClient := func(timeout time.Duration) *http.Client {
		return &http.Client{
			Timeout: timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	// The stream client must not carry a whole-request Timeout (SSE
	// streams are legitimately unbounded), but time-to-first-byte is
	// bounded via ResponseHeaderTimeout on the transport so a stalled
	// upstream cannot hang the caller's connection forever.
	streamTransport := http.DefaultTransport.(*http.Transport).Clone()
	streamTransport.ResponseHeaderTimeout = cfg.TimeoutOrDefault()
	r := &upstreamRouter{
		// A per-upstream client bounds each buffered request by the
		// configured (or default) timeout; there is no shared
		// connection pool, so one slow upstream cannot occupy another's
		// capacity.
		cfg:    cfg,
		client: mkClient(cfg.TimeoutOrDefault()),
		streamClient: &http.Client{
			Transport: streamTransport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		ttl: ttl,
		now: now,
	}
	if cfg.RequiresAuth() {
		r.cred = config.NewCredentialSource(cfg.AuthFile)
	}
	return r
}

// tools returns the upstream's current tool list, serving a fresh cache
// entry when possible. Fetch errors fall back to a stale cache entry
// (degraded fail-open) before surfacing the error — except credential
// failures, which fail closed (the server's tools drop from the
// aggregate listing rather than being served with credentials the
// gateway no longer holds).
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
		var credErr *config.CredentialError
		if errors.As(err, &credErr) {
			// Fail closed: never serve a listing (or forward a call)
			// for an auth-required upstream whose credential cannot be
			// read.
			slog.Error("upstream credential unavailable; failing closed",
				"server", u.cfg.Name, "err", err)
			return nil, err
		}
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

// knownTool reports whether tool (bare upstream name) appears in the
// currently cached tools/list — a pure cache lookup, no fetch. It is
// used to bound the Prometheus tool label to tools the upstream
// actually serves instead of arbitrary caller-supplied strings (a miss
// simply records the "unknown" label value).
func (u *upstreamRouter) knownTool(tool string) bool {
	u.mu.Lock()
	cached := u.cached
	u.mu.Unlock()
	for _, t := range cached {
		if t.Name == tool {
			return true
		}
	}
	return false
}

// toolCallResponse is one upstream tools/call answer: either a
// buffered JSON-RPC body (proxied verbatim) or a live SSE stream to
// pass through to the caller untouched.
type toolCallResponse struct {
	body        []byte
	stream      io.ReadCloser
	contentType string
	sessionID   string
}

// callTool forwards a tools/call to the upstream with the tool name
// rewritten to the bare upstream name, the gateway's own credential
// (when configured), and the caller's Mcp-Session-Id (when present,
// forwarded verbatim per upstream). JSON responses are returned
// buffered; text/event-stream responses are returned as an
// io.ReadCloser stream for passthrough (no full-body buffering).
func (u *upstreamRouter) callTool(ctx context.Context, req rpcRequest, bareName string, arguments json.RawMessage, callerSession string) (*toolCallResponse, error) {
	fwd := rpcRequest{
		JSONRPC: jsonRPCVersion,
		ID:      req.ID,
		Method:  methodToolsCall,
		Params:  mustMarshal(callParams{Name: bareName, Arguments: arguments}),
	}
	resp, err := u.post(ctx, fwd, callerSession, true)
	if err != nil {
		return nil, err
	}
	return &toolCallResponse{
		body:        resp.body,
		stream:      resp.stream,
		contentType: resp.contentType,
		sessionID:   resp.sessionID,
	}, nil
}

// fetchTools performs a tools/list round trip against the upstream.
func (u *upstreamRouter) fetchTools(ctx context.Context) ([]toolDef, error) {
	resp, err := u.post(ctx, rpcRequest{JSONRPC: jsonRPCVersion, ID: json.RawMessage(`0`), Method: methodToolsList}, "", false)
	if err != nil {
		return nil, err
	}
	var rpcResp rpcResponse
	if err := json.Unmarshal(resp.body, &rpcResp); err != nil {
		return nil, fmt.Errorf("upstream %q: malformed tools/list response: %w", u.cfg.Name, err)
	}
	if rpcResp.Error != nil {
		return nil, fmt.Errorf("upstream %q: tools/list error: %s", u.cfg.Name, rpcResp.Error.Message)
	}
	var result struct {
		Tools []toolDef `json:"tools"`
	}
	if err := json.Unmarshal(rpcResp.Result, &result); err != nil {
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
	}, "", false)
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
	if _, err := u.send(ctx, rpcRequest{JSONRPC: jsonRPCVersion, Method: methodInitializedNotif}, "", false); err != nil {
		slog.Warn("upstream notifications/initialized failed after initialize",
			"server", u.cfg.Name, "err", err)
	}
	return nil
}

// post sends one JSON-RPC request to the upstream endpoint (after
// ensuring the initialize handshake has run) and returns the upstream's
// response. If the upstream reports the gateway's own session as
// expired (404 on a request carrying the gateway-negotiated
// Mcp-Session-Id), the router re-initializes and retries once; a
// caller-supplied session that is rejected is reported as-is (see
// sendPost). Every terminal failure increments the per-server
// upstream-error metric.
func (u *upstreamRouter) post(ctx context.Context, req rpcRequest, callerSession string, stream bool) (upstreamResponse, error) {
	resp, err := u.sendPost(ctx, req, callerSession, stream)
	if err != nil {
		upstreamErrorsTotal.WithLabelValues(u.cfg.Name).Inc()
	}
	return resp, err
}

func (u *upstreamRouter) sendPost(ctx context.Context, req rpcRequest, callerSession string, stream bool) (upstreamResponse, error) {
	if err := u.ensureSession(ctx); err != nil {
		return upstreamResponse{}, err
	}
	resp, err := u.send(ctx, req, callerSession, stream)
	if errors.Is(err, errExpiredSession) && callerSession == "" {
		// Only the gateway's own session triggers re-initialization.
		// When the caller supplied the session id, the 404 rejects
		// *their* (stale/bogus) session: tearing down the shared
		// gateway-side session used by every header-less caller — and
		// retrying with the same doomed caller session — would be both
		// disruptive and futile, so the 404-derived error is returned
		// as-is.
		u.mu.Lock()
		u.initialized = false
		u.sessionID = ""
		u.mu.Unlock()
		if err := u.initialize(ctx); err != nil {
			return upstreamResponse{}, err
		}
		resp, err = u.send(ctx, req, callerSession, stream)
	}
	return resp, err
}

// upstreamResponse is one parsed upstream reply: the JSON-RPC body
// (buffered responses), the live SSE stream (stream passthrough), the
// content type it is proxied as, and any Mcp-Session-Id response header
// value (echoed back to the caller).
type upstreamResponse struct {
	body        []byte
	stream      io.ReadCloser
	contentType string
	sessionID   string
}

// send transmits one JSON-RPC message carrying the negotiated session
// headers, the configured upstream credential, and (when non-empty)
// the caller's Mcp-Session-Id verbatim, and returns the response.
//
// Buffered responses are bounded by MaxRequestBody (read one byte past
// the limit and failing explicitly on overflow, so truncation can
// never be mistaken for a complete response). Only JSON and SSE
// responses are accepted: the request advertises both (major MCP SDKs
// answer with text/event-stream by default), so a buffered SSE body is
// parsed for its JSON-RPC data frame; when stream is true an SSE reply
// is returned unbuffered for io.Copy-style passthrough; any other
// content type (an HTML error page, plain text, ...) is a clear error
// rather than a silently mislabeled response.
func (u *upstreamRouter) send(ctx context.Context, req rpcRequest, callerSession string, stream bool) (upstreamResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return upstreamResponse{}, fmt.Errorf("upstream %q: marshal request: %w", u.cfg.Name, err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, u.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return upstreamResponse{}, fmt.Errorf("upstream %q: build request: %w", u.cfg.Name, redactTransportError(err))
	}
	// Deliberately constructed from scratch: the caller's headers
	// (notably Authorization) are never copied onto this request, so
	// the gateway can never leak a caller token upstream.
	if err := u.applyAuth(httpReq); err != nil {
		return upstreamResponse{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json, text/event-stream")
	httpReq.Header.Set(headerMCPProtocolVersion, ProtocolVersionLatest)
	u.mu.Lock()
	sessionID := u.sessionID
	u.mu.Unlock()
	if callerSession != "" {
		// The caller's session wins for this request: session ids are
		// forwarded per upstream and the upstream's answer is echoed
		// back to the caller.
		sessionID = callerSession
	}
	if sessionID != "" {
		httpReq.Header.Set(headerMCPSessionID, sessionID)
	}

	httpClient := u.client
	if stream {
		httpClient = u.streamClient
	}
	httpResp, err := httpClient.Do(httpReq)
	if err != nil {
		return upstreamResponse{}, fmt.Errorf("upstream %q: %w", u.cfg.Name, redactTransportError(err))
	}
	// The streamed response (when returned) owns its body; every other
	// path closes it here.
	ownBody := true
	defer func() {
		if ownBody {
			_ = httpResp.Body.Close()
		}
	}()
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
		respBody, err := readBoundedBody(httpResp.Body)
		if err != nil {
			return upstreamResponse{}, fmt.Errorf("upstream %q: %w", u.cfg.Name, err)
		}
		return upstreamResponse{body: respBody, contentType: "application/json", sessionID: respSessionID}, nil
	case "text/event-stream":
		if stream {
			// Passthrough: hand the live stream to the caller
			// untouched (no buffering, no premature termination).
			ownBody = false
			return upstreamResponse{stream: httpResp.Body, contentType: "text/event-stream", sessionID: respSessionID}, nil
		}
		respBody, err := readBoundedBody(httpResp.Body)
		if err != nil {
			return upstreamResponse{}, fmt.Errorf("upstream %q: %w", u.cfg.Name, err)
		}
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

// applyAuth injects the upstream credential into an outbound request
// according to the configured scheme: bearer ⇒ "Authorization: Bearer
// <token>" (or authHeader), basic ⇒ "Authorization: Basic
// <base64(user:pass)>", raw ⇒ the file contents verbatim into authHeader
// (default Authorization). The file is re-read on every request so a
// rotated projected Secret takes effect immediately. A missing or
// unreadable credential file fails closed (an auth-required upstream is
// never called anonymously); the token value itself is never logged.
func (u *upstreamRouter) applyAuth(req *http.Request) error {
	if u.cred == nil {
		return nil
	}
	value, err := u.cred.Value()
	if err != nil {
		return fmt.Errorf("upstream %q: %w", u.cfg.Name, err)
	}
	header := u.cfg.AuthHeader
	if header == "" {
		header = defaultAuthHeader
	}
	switch u.cfg.AuthScheme {
	case config.AuthSchemeBearer:
		req.Header.Set(header, "Bearer "+value)
	case config.AuthSchemeBasic:
		if _, _, ok := strings.Cut(value, ":"); !ok {
			return fmt.Errorf("upstream %q: basic auth file must contain \"user:password\"", u.cfg.Name)
		}
		req.Header.Set(defaultAuthHeader, "Basic "+base64.StdEncoding.EncodeToString([]byte(value)))
	case config.AuthSchemeRaw:
		req.Header.Set(header, value)
	default:
		// Unreachable via validated config; fail closed.
		return fmt.Errorf("upstream %q: unsupported authScheme %q", u.cfg.Name, u.cfg.AuthScheme)
	}
	return nil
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
		line := strings.TrimSuffix(line, "\r")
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
