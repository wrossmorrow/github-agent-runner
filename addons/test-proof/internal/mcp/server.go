// Package mcp implements the read-only MCP surface of the test-proof
// claims service (docs/notes/test-proofs.md §5), mirroring the JSON-RPC
// plumbing of addons/mcp-gateway/internal/mcp: Streamable HTTP JSON-RPC
// 2.0 over POST /mcp for initialize / notifications/initialized / ping /
// tools/list / tools/call, serving exactly two read-only tools:
//
//   - list_verified_claims(repo, git_tree, kind?)
//   - check_claim(repo, git_tree, command, toolchain?)
//
// The surface is strictly read-only: both tools map onto the existing
// GET /v1/claims store read path (store.Get + store.ListActiveLeases),
// never the notary or pre-signed write endpoints, so an agent can never
// mint, lock, or revoke a claim through MCP. Stored envelopes are
// untrusted (design note §3 invariant 4): every claim surfaced through
// MCP is re-verified against the published trusted key set (and its TTL
// re-checked) before it is returned — tampered or untrusted rows are
// dropped, never surfaced.
//
// Authentication mirrors the gateway's MCP servers: every request must
// carry an "Authorization: Bearer <token>" verified by an Authenticator
// (fail closed — no authenticator configured, missing token, and bad
// tokens are all rejections). Aggregation behind addons/mcp-gateway with
// a projected bearer token keeps runner pods secret-free.
package mcp

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/store"
)

const (
	// ProtocolVersionLatest is the MCP protocol version this server
	// speaks: per the Streamable HTTP transport, initialize answers
	// with the version the server intends to speak regardless of the
	// client's requested version; a client that cannot honor it
	// disconnects.
	ProtocolVersionLatest = "2025-06-18"

	// MaxRequestBody bounds accepted JSON-RPC request bodies.
	MaxRequestBody = 1 << 20 // 1 MiB

	serverInfoName = "test-proof"
	serverVersion  = "0.1.0"

	jsonRPCVersion = "2.0"

	methodInitialize       = "initialize"
	methodInitializedNotif = "notifications/initialized"
	methodPing             = "ping"
	methodToolsList        = "tools/list"
	methodToolsCall        = "tools/call"
)

// JSON-RPC 2.0 error codes (mirrors addons/mcp-gateway/internal/mcp).
const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603
)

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
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// callParams is the MCP tools/call parameter object.
type callParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

// Options configures a Server. All three dependencies are required and
// enforced fail-closed: with no Store, no key lookup, or no
// Authenticator, NewServer returns an error rather than serving an
// unauthenticated or unverifiable surface.
type Options struct {
	// Store is required: the claim store the read-only tools query.
	Store *store.Store
	// Lookup resolves a keyid to a trusted Ed25519 public key for DSSE
	// signature verification (the published key set from
	// /.well-known/test-proof-keys.json). Required: claims that cannot
	// be verified are never surfaced.
	Lookup func(keyID string) (ed25519.PublicKey, bool)
	// Authenticator verifies the bearer token on every request.
	Authenticator Authenticator
	// Logger (nil → slog.Default()).
	Logger *slog.Logger
}

// Server routes MCP JSON-RPC traffic to the read-only claim tools.
type Server struct {
	store  *store.Store
	lookup func(keyID string) (ed25519.PublicKey, bool)
	auth   Authenticator
	log    *slog.Logger
}

// NewServer builds a Server from opts, failing closed on missing
// dependencies.
func NewServer(opts Options) (*Server, error) {
	if opts.Store == nil {
		return nil, errors.New("mcp: store is required")
	}
	if opts.Lookup == nil {
		return nil, errors.New("mcp: trusted-key lookup is required (claims are never surfaced unverified)")
	}
	if opts.Authenticator == nil {
		return nil, errors.New("mcp: authenticator is required (the MCP surface never serves unauthenticated requests)")
	}
	log := opts.Logger
	if log == nil {
		log = slog.Default()
	}
	return &Server{store: opts.Store, lookup: opts.Lookup, auth: opts.Authenticator, log: log}, nil
}

// Handler returns the HTTP handler serving the read-only MCP surface.
// Only POST /mcp is routed (Streamable HTTP JSON-RPC); other methods on
// /mcp get 405 from ServeJSONRPC.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", s.handleMCP)
	return mux
}

// handleMCP is the authenticated JSON-RPC entry point: it verifies the
// bearer token first (401 for token-level failures, 503 for
// authenticator outages), then routes the request. The router never runs
// for an unauthenticated request.
func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	token, ok := bearerToken(r.Header.Get("Authorization"))
	if !ok {
		writeAuthError(w)
		return
	}
	caller, err := s.auth.Authenticate(r.Context(), token)
	if err != nil {
		if errors.Is(err, ErrUnavailable) {
			// Operators debugging a sudden run of MCP 503s need a signal
			// from the service logs: log the authenticator outage before
			// returning to the client.
			s.log.Warn("mcp authenticator unavailable", slog.Any("error", err))
			http.Error(w, "authenticator unavailable", http.StatusServiceUnavailable)
			return
		}
		writeAuthError(w)
		return
	}
	s.serveJSONRPC(w, r, caller)
}

// serveJSONRPC decodes one JSON-RPC body, dispatches the method, and
// writes the response. Status mapping mirrors addons/mcp-gateway:
// 405 for non-POST, 413 for oversized bodies, and 200 with a JSON-RPC
// error object for protocol errors.
func (s *Server) serveJSONRPC(w http.ResponseWriter, r *http.Request, caller Caller) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, nil, CodeInvalidRequest, "test-proof MCP only accepts POST for JSON-RPC messages")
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
	// Response-bearing methods must carry an id; a side-effecting
	// request sent as a notification would execute with no correlatable
	// response.
	if req.isNotification() && req.Method != methodInitializedNotif {
		switch req.Method {
		case methodInitialize, methodPing, methodToolsList, methodToolsCall:
			writeError(w, http.StatusOK, req.ID, CodeInvalidRequest, "method "+req.Method+" requires a request id (idless notifications are not supported)")
			return
		}
	}

	switch req.Method {
	case methodInitializedNotif:
		// Notifications get no response body; 202 Accepted is the
		// Streamable HTTP acknowledgement.
		w.WriteHeader(http.StatusAccepted)
	case methodInitialize:
		s.handleInitialize(w, req, caller)
	case methodPing:
		writeResult(w, req.ID, map[string]any{})
	case methodToolsList:
		writeResult(w, req.ID, map[string]any{"tools": toolDefs()})
	case methodToolsCall:
		s.handleToolsCall(w, r, req, caller)
	default:
		if req.isNotification() {
			// Unknown notification: accept rather than error a message
			// the client will never correlate.
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeError(w, http.StatusOK, req.ID, CodeMethodNotFound, "unknown method "+req.Method)
	}
}

func (s *Server) handleInitialize(w http.ResponseWriter, req rpcRequest, caller Caller) {
	s.log.Debug("mcp initialize", "caller", caller.Identity)
	writeResult(w, req.ID, map[string]any{
		"protocolVersion": ProtocolVersionLatest,
		"capabilities":    map[string]any{"tools": map[string]any{}},
		"serverInfo":      map[string]any{"name": serverInfoName, "version": serverVersion},
	})
}

// handleToolsCall dispatches exactly the two read-only tools. The
// read-only guarantee is structural: this switch is the only tools/call
// surface, and it never references a write path (store.Put,
// store.UpsertLease, the notary, or the pre-signed POST endpoints).
func (s *Server) handleToolsCall(w http.ResponseWriter, r *http.Request, req rpcRequest, caller Caller) {
	start := time.Now()
	var params callParams
	if len(req.Params) > 0 {
		if err := json.Unmarshal(req.Params, &params); err != nil {
			writeError(w, http.StatusOK, req.ID, CodeInvalidParams, "malformed tools/call params: "+err.Error())
			return
		}
	}
	s.log.Info("mcp tools/call",
		"ts", start.UTC().Format(time.RFC3339Nano),
		"caller", caller.Identity,
		"tool", params.Name,
		"read_only", true)

	switch params.Name {
	case toolListVerifiedClaimsName:
		s.callListVerifiedClaims(w, r.Context(), req, params.Arguments)
	case toolCheckClaimName:
		s.callCheckClaim(w, r.Context(), req, params.Arguments)
	default:
		writeError(w, http.StatusOK, req.ID, CodeInvalidParams, "unknown tool "+params.Name)
	}
}

// bearerToken extracts the token from an "Authorization: Bearer <token>"
// header value (scheme comparison is case-insensitive per RFC 9110).
func bearerToken(authz string) (string, bool) {
	scheme, token, ok := strings.Cut(strings.TrimSpace(authz), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(token) == "" {
		return "", false
	}
	return strings.TrimSpace(token), true
}

func writeAuthError(w http.ResponseWriter) {
	http.Error(w, "missing or invalid bearer token", http.StatusUnauthorized)
}

func writeResult(w http.ResponseWriter, id json.RawMessage, result any) {
	raw, err := json.Marshal(result)
	if err != nil {
		writeError(w, http.StatusOK, id, CodeInternalError, "failed to encode result")
		return
	}
	writeResponse(w, http.StatusOK, rpcResponse{JSONRPC: jsonRPCVersion, ID: id, Result: raw})
}

func writeError(w http.ResponseWriter, status int, id json.RawMessage, code int, message string) {
	writeResponse(w, status, rpcResponse{
		JSONRPC: jsonRPCVersion,
		ID:      id,
		Error:   &rpcError{Code: code, Message: message},
	})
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
