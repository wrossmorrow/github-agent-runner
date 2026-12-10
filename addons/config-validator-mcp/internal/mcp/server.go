package mcp

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

// SupportedMCPProtocolVersions lists the MCP protocol versions this server
// understands. initialize echoes the client's version when supported.
var SupportedMCPProtocolVersions = []string{"2025-03-26", "2024-11-05"}

// defaultProtocolVersion is returned when the client requests nothing or an
// unknown version.
const defaultProtocolVersion = "2025-03-26"

// Options configures the MCP HTTP handler.
type Options struct {
	// Auth is the required bearer token. Empty disables authentication.
	Auth string
	// MaxBodyBytes caps the request body (2 MiB by convention).
	MaxBodyBytes int64
	// CallTimeout bounds each tools/call invocation (context deadline).
	CallTimeout time.Duration
	// ServerName and ServerVersion are advertised via initialize.
	ServerName    string
	ServerVersion string
}

// Server serves the stateless Streamable HTTP MCP protocol on POST /mcp.
type Server struct {
	reg *Registry
	opt Options
}

// NewServer builds an MCP server around a tool registry.
func NewServer(reg *Registry, opt Options) *Server {
	if opt.MaxBodyBytes <= 0 {
		opt.MaxBodyBytes = 2 << 20 // 2 MiB
	}
	if opt.ServerName == "" {
		opt.ServerName = "config-validator-mcp"
	}
	if opt.ServerVersion == "" {
		opt.ServerVersion = "0.1.0"
	}
	return &Server{reg: reg, opt: opt}
}

// Handler returns the main mux: POST /mcp serves JSON-RPC while GET and
// DELETE on /mcp return 405 per the stateless transport spec.
func (s *Server) Handler() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /mcp", s.handleMCP)
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "method not allowed: stateless server accepts POST only", http.StatusMethodNotAllowed)
	})
	return mux
}

// handleMCP decodes and dispatches one JSON-RPC request.
func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var req rpcRequest
	r.Body = http.MaxBytesReader(w, r.Body, s.opt.MaxBodyBytes)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, nil, codeParseError, "parse error: "+err.Error())
		return
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		writeError(w, req.ID, codeInvalidRequest, "invalid request: jsonrpc 2.0 with a method is required")
		return
	}
	if req.isNotification() {
		// notifications/initialized and any other notification: 202 Accepted
		// with no body per the Streamable HTTP spec.
		w.WriteHeader(http.StatusAccepted)
		return
	}
	switch req.Method {
	case "initialize":
		s.handleInitialize(w, req)
	case "ping":
		writeResult(w, req.ID, map[string]any{})
	case "tools/list":
		writeResult(w, req.ID, toolsListResult{Tools: s.reg.List()})
	case "tools/call":
		s.handleToolCall(w, r, req)
	default:
		writeError(w, req.ID, codeMethodNotFound, "method not found: "+req.Method)
	}
}

// handleInitialize answers the initialize handshake, echoing supported
// protocol versions.
func (s *Server) handleInitialize(w http.ResponseWriter, req rpcRequest) {
	var params struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	_ = json.Unmarshal(req.Params, &params) // params are optional; tolerate junk
	version := defaultProtocolVersion
	for _, v := range SupportedMCPProtocolVersions {
		if params.ProtocolVersion == v {
			version = v
		}
	}
	writeResult(w, req.ID, initializeResult{
		ProtocolVersion: version,
		Capabilities:    map[string]any{"tools": map[string]any{}},
		ServerInfo:      map[string]string{"name": s.opt.ServerName, "version": s.opt.ServerVersion},
	})
}

// handleToolCall executes tools/call. Handler errors become isError:true
// results; validation diagnostics are returned with isError:false.
func (s *Server) handleToolCall(w http.ResponseWriter, r *http.Request, req rpcRequest) {
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil {
		writeError(w, req.ID, codeInvalidParams, "invalid params: "+err.Error())
		return
	}
	if params.Name == "" {
		writeError(w, req.ID, codeInvalidParams, "invalid params: tool name is required")
		return
	}
	ctx := r.Context()
	if s.opt.CallTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.opt.CallTimeout)
		defer cancel()
	}
	payload, err := s.reg.Call(ctx, params.Name, params.Arguments)
	result := toolCallResult{}
	switch {
	case errors.Is(err, ErrUnknownTool):
		writeError(w, req.ID, codeInvalidParams, "unknown tool: "+params.Name)
		return
	case err != nil:
		result.IsError = true
		result.Content = []toolContent{{Type: "text", Text: err.Error()}}
	default:
		text, mErr := json.MarshalIndent(payload, "", "  ")
		if mErr != nil {
			result.IsError = true
			result.Content = []toolContent{{Type: "text", Text: "internal error serializing result"}}
		} else {
			result.Content = []toolContent{{Type: "text", Text: string(text)}}
		}
	}
	writeResult(w, req.ID, result)
}

// authorized enforces optional bearer-token auth compatible with
// AgenticRunnerMCPServer.spec.authSecretRef semantics.
func (s *Server) authorized(r *http.Request) bool {
	if s.opt.Auth == "" {
		return true
	}
	const prefix = "Bearer "
	hdr := r.Header.Get("Authorization")
	if len(hdr) <= len(prefix) || hdr[:len(prefix)] != prefix {
		return false
	}
	got := hdr[len(prefix):]
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.opt.Auth)) == 1
}
