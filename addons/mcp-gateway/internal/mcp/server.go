// Package mcp implements the gateway's MCP Streamable HTTP surface:
// JSON-RPC 2.0 handling for initialize / notifications/initialized /
// ping / tools/list / tools/call, tool aggregation and namespacing
// ("<server>__<tool>") across the configured upstream MCP servers, and
// fail-closed ACL enforcement on both listing and calling.
//
// Enforcement model (all fail closed):
//   - tools/list shows only the aggregated tools matching the caller's
//     verified (namespace, serviceAccount) ACL globs, minus any tool
//     gated behind requireGrantTools (dynamic grants land in a later
//     issue; until then such tools are neither listed nor callable).
//   - tools/call re-checks the ACL statically, denies grant-required
//     tools with a structured error, verifies the tool exists upstream,
//     rewrites the name back to the bare upstream tool name, and
//     forwards with no caller credentials (the caller's Authorization
//     header is never copied onto the upstream request).
//   - listing aggregates are fail-open per upstream: one dead upstream
//     degrades (its tools are absent), it never fails the whole
//     tools/list, and no tool is ever invented.
package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/wrossmorrow/github-agent-runner/addons/mcp-gateway/internal/config"
)

const (
	// ProtocolVersionLatest is the MCP protocol version the gateway
	// speaks. Per the Streamable HTTP transport, initialize answers
	// with the version the server intends to speak regardless of the
	// client's requested version; a client that cannot honor it
	// disconnects.
	ProtocolVersionLatest = "2025-06-18"

	// MaxRequestBody bounds accepted JSON-RPC request bodies (also the
	// bound on upstream response bodies read by the gateway).
	MaxRequestBody = 1 << 20 // 1 MiB

	// DefaultToolsCacheTTL is the per-upstream tools/list cache TTL.
	DefaultToolsCacheTTL = 30 * time.Second

	serverInfoName = "mcp-gateway"
	serverVersion  = "0.1.0"

	jsonRPCVersion = "2.0"

	methodInitialize       = "initialize"
	methodInitializedNotif = "notifications/initialized"
	methodPing             = "ping"
	methodToolsList        = "tools/list"
	methodToolsCall        = "tools/call"
	nameSeparator          = "__"
)

// JSON-RPC 2.0 error codes. CodeGrantRequired is a gateway-defined
// code distinguishing "dynamic grant required" denials (swappable once
// ToolGrant enforcement lands) from generic internal failures.
const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603
	CodeAccessDenied   = -32001
	CodeGrantRequired  = -32002
)

// Caller is the verified identity a tool request is enforced against.
// It mirrors auth.Caller but is defined here so the mcp package stays
// independent of the Kubernetes auth plumbing.
type Caller struct {
	Namespace      string
	ServiceAccount string
}

// toolDef is one upstream tool description, passed through to clients
// (with only the name rewritten to its namespaced form).
type toolDef struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
}

// rpcRequest is one JSON-RPC 2.0 request or notification.
type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

func (r rpcRequest) isNotification() bool {
	return len(r.ID) == 0 || string(r.ID) == "null"
}

// rpcResponse is one JSON-RPC 2.0 response.
type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// callParams is the MCP tools/call parameter object.
type callParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

// Server routes MCP JSON-RPC traffic to configured upstreams.
type Server struct {
	acl       []config.ACLRule
	upstreams []*upstreamRouter
	byName    map[string]*upstreamRouter
}

// NewServer builds a Server from validated gateway configuration using
// the default tools/list cache TTL.
func NewServer(cfg *config.Config) *Server {
	return NewServerWithTTL(cfg, DefaultToolsCacheTTL)
}

// NewServerWithTTL is NewServer with an explicit per-upstream
// tools/list cache TTL (tests use a short TTL; production uses the
// default).
func NewServerWithTTL(cfg *config.Config, ttl time.Duration) *Server {
	s := &Server{acl: cfg.ACL, byName: map[string]*upstreamRouter{}}
	for _, u := range cfg.Upstreams {
		// Upstream credentials are validated at load time but not yet
		// applied to outbound requests: warn loudly so an operator who
		// configures authFile/authScheme is never left believing the
		// upstream is being authenticated against. (Application lands
		// in a later issue; until then the upstream sees anonymous
		// calls.)
		if u.AuthScheme != config.AuthSchemeNone {
			slog.Warn("upstream credentials configured but not yet applied; upstream will be called with no Authorization header (upstream auth lands in a later issue)",
				"server", u.Name, "authScheme", u.AuthScheme)
		}
		r := newUpstreamRouter(u, ttl, nil)
		s.upstreams = append(s.upstreams, r)
		s.byName[u.Name] = r
	}
	return s
}

// ServeJSONRPC handles one authenticated MCP request: it decodes the
// JSON-RPC body, dispatches the method, and writes the response. The
// caller identity (caller) is what ACL enforcement is evaluated
// against; HTTP-level authentication happened before this call.
//
// Status mapping: 202 for accepted notifications, 403 for ACL/grant
// denials (DeniedError / GrantRequiredError), 405 for non-POST, 413 for
// oversized bodies, 502 when an upstream call fails, and 200 with a
// JSON-RPC error object for protocol errors (parse, invalid request,
// unknown method, internal).
func (s *Server) ServeJSONRPC(w http.ResponseWriter, r *http.Request, caller Caller) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, nil, CodeInvalidRequest, "mcp-gateway only accepts POST for JSON-RPC messages")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxRequestBody))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, nil, CodeInvalidRequest, "request body exceeds the size limit")
			return
		}
		writeError(w, http.StatusOK, nil, CodeParseError, "failed to read request body: "+err.Error())
		return
	}

	var req rpcRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusOK, nil, CodeParseError, "malformed JSON-RPC request: "+err.Error())
		return
	}
	if req.JSONRPC != jsonRPCVersion || strings.TrimSpace(req.Method) == "" {
		writeError(w, http.StatusOK, req.ID, CodeInvalidRequest, "request must be a JSON-RPC 2.0 message with a method")
		return
	}
	// Response-bearing methods must carry an id. Per JSON-RPC 2.0 a
	// notification (no id, or id:null) must not be answered — but a
	// side-effecting tools/call (or an initialize/ping/tools/list
	// whose result the client needs) sent as a notification would
	// execute with no correlatable response, so it is rejected.
	if req.isNotification() && req.Method != methodInitializedNotif {
		switch req.Method {
		case methodInitialize, methodPing, methodToolsList, methodToolsCall:
			writeError(w, http.StatusOK, req.ID, CodeInvalidRequest, "method "+req.Method+" requires a request id (idless notifications are not supported)")
			return
		}
	}

	switch req.Method {
	case methodInitializedNotif:
		// Notifications get no response body; 202 Accepted with an
		// empty body is the Streamable HTTP acknowledgement.
		w.WriteHeader(http.StatusAccepted)
		return
	case methodInitialize:
		s.handleInitialize(w, req)
		return
	case methodPing:
		s.handlePing(w, req)
		return
	case methodToolsList:
		s.handleToolsList(w, r.Context(), req, caller)
		return
	case methodToolsCall:
		s.handleToolsCall(w, r.Context(), req, caller)
		return
	default:
		if req.isNotification() {
			// Unknown notification: nothing to answer, but accept it
			// rather than erroring a message the client will never
			// correlate.
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeError(w, http.StatusOK, req.ID, CodeMethodNotFound, "unknown method "+req.Method)
	}
}

func (s *Server) handleInitialize(w http.ResponseWriter, req rpcRequest) {
	result := map[string]any{
		// The gateway always answers with the protocol version it
		// speaks (the "gateway-proxied" version): clients that cannot
		// honor it disconnect per the MCP version-negotiation rules.
		"protocolVersion": ProtocolVersionLatest,
		"capabilities":    map[string]any{"tools": map[string]any{}},
		"serverInfo":      map[string]any{"name": serverInfoName, "version": serverVersion},
	}
	writeResult(w, req.ID, result)
}

func (s *Server) handlePing(w http.ResponseWriter, req rpcRequest) {
	writeResult(w, req.ID, map[string]any{})
}

func (s *Server) handleToolsList(w http.ResponseWriter, ctx context.Context, req rpcRequest, caller Caller) {
	tools := s.aggregateTools(ctx, caller)
	writeResult(w, req.ID, map[string]any{"tools": tools})
}

// aggregateTools collects the caller-visible tool set across all
// upstreams, in config order. Each upstream is fetched concurrently
// and independently: an unreachable or erroring upstream contributes
// no tools (fail-open per upstream, never inventing tools) instead of
// failing the aggregate. Tools are namespaced "<server>__<tool>",
// filtered to the caller's ACL globs, and grant-gated tools are
// excluded until dynamic grants land.
func (s *Server) aggregateTools(ctx context.Context, caller Caller) []toolDef {
	type result struct {
		tools []toolDef
		err   error
	}
	results := make([]result, len(s.upstreams))
	var wg sync.WaitGroup
	for i, u := range s.upstreams {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tools, err := u.tools(ctx)
			results[i] = result{tools: tools, err: err}
		}()
	}
	wg.Wait()
	out := []toolDef{} // marshal as [] (not null) when nothing matches
	for i, u := range s.upstreams {
		res := results[i]
		if res.err != nil {
			slog.Warn("upstream unavailable for tools/list; failing open",
				"server", u.cfg.Name, "err", res.err)
			continue
		}
		for _, t := range res.tools {
			namespaced := u.cfg.Name + nameSeparator + t.Name
			if grantRequired(u.cfg, namespaced) {
				continue
			}
			if !callerAllowed(s.acl, caller, namespaced) {
				continue
			}
			t.Name = namespaced
			out = append(out, t)
		}
	}
	return out
}

func (s *Server) handleToolsCall(w http.ResponseWriter, ctx context.Context, req rpcRequest, caller Caller) {
	var params callParams
	if len(req.Params) > 0 {
		if err := json.Unmarshal(req.Params, &params); err != nil {
			writeError(w, http.StatusOK, req.ID, CodeInvalidParams, "malformed tools/call params: "+err.Error())
			return
		}
	}
	serverName, toolName, found := strings.Cut(params.Name, nameSeparator)
	up := s.byName[serverName]
	if !found || up == nil {
		writeError(w, http.StatusOK, req.ID, CodeInvalidParams, "unknown tool "+params.Name)
		return
	}

	// Fail closed at every step: ACL, grant gate, upstream existence.
	if !callerAllowed(s.acl, caller, params.Name) {
		deny(w, req, &DeniedError{Tool: params.Name}, CodeAccessDenied)
		return
	}
	if grantRequired(up.cfg, params.Name) {
		deny(w, req, &GrantRequiredError{Tool: params.Name}, CodeGrantRequired)
		return
	}
	ok, err := up.hasTool(ctx, toolName)
	if err != nil {
		// Detailed cause (upstream names, dial errors) goes to the
		// server log only; callers get a generic message so internal
		// hostnames/ports are never disclosed over the wire.
		slog.Error("tool verification against upstream failed", "server", serverName, "tool", params.Name, "err", err)
		writeError(w, http.StatusOK, req.ID, CodeInternalError, "cannot verify tool availability upstream")
		return
	}
	if !ok {
		writeError(w, http.StatusOK, req.ID, CodeInvalidParams, "unknown tool "+params.Name)
		return
	}

	body, contentType, err := up.callTool(ctx, req, toolName, params.Arguments)
	if err != nil {
		slog.Error("upstream tools/call failed", "server", serverName, "tool", params.Name, "err", err)
		writeError(w, http.StatusBadGateway, req.ID, CodeInternalError, "upstream call failed")
		return
	}
	// Proxy the upstream response verbatim (same JSON-RPC id, so the
	// client correlates the result with its request).
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// deny writes a structured ACL/grant denial: HTTP 403 with a JSON-RPC
// error object whose code and data carry the structured reason.
func deny(w http.ResponseWriter, req rpcRequest, denial error, code int) {
	data, err := json.Marshal(map[string]any{
		"tool": denialText(denial),
	})
	if err != nil {
		data = nil
	}
	writeError(w, http.StatusForbidden, req.ID, code, denial.Error(), data)
}

func denialText(err error) string {
	switch e := err.(type) {
	case *DeniedError:
		return e.Tool
	case *GrantRequiredError:
		return e.Tool
	}
	return err.Error()
}

func writeResult(w http.ResponseWriter, id json.RawMessage, result any) {
	raw, err := json.Marshal(result)
	if err != nil {
		writeError(w, http.StatusOK, id, CodeInternalError, "failed to encode result")
		return
	}
	writeResponse(w, http.StatusOK, rpcResponse{JSONRPC: jsonRPCVersion, ID: id, Result: raw})
}

func writeError(w http.ResponseWriter, status int, id json.RawMessage, code int, message string, data ...json.RawMessage) {
	resp := rpcResponse{
		JSONRPC: jsonRPCVersion,
		ID:      id,
		Error:   &rpcError{Code: code, Message: message},
	}
	if len(data) > 0 {
		resp.Error.Data = data[0]
	}
	writeResponse(w, status, resp)
}

func writeResponse(w http.ResponseWriter, status int, resp rpcResponse) {
	body, err := json.Marshal(resp)
	if err != nil {
		http.Error(w, "internal error encoding response", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
