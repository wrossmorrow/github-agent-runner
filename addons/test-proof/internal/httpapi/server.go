// Package httpapi serves the v1/claims read + pre-signed-write surface from
// docs/notes/test-proofs.md §5: claim lookup by the (repo, git_tree, kind,
// command_hash, toolchain) key, pre-signed DSSE envelope submission (verified
// against configured trusted public keys before storing), publication of the
// trusted key set for offline verification, and /healthz.
package httpapi

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/claims"
	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/store"
)

const maxBodyBytes = 1 << 20 // 1 MiB envelope cap

// ParseTrustedKeys parses a TESTPROOF_TRUSTED_KEYS-style spec of
// comma-separated "keyid=base64(raw-ed25519-pubkey)" entries.
func ParseTrustedKeys(spec string) (map[string]ed25519.PublicKey, error) {
	keys := map[string]ed25519.PublicKey{}
	for _, entry := range strings.Split(spec, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		keyID, b64, ok := strings.Cut(entry, "=")
		keyID = strings.TrimSpace(keyID)
		if !ok || keyID == "" || !claims.ValidKeyID(keyID) {
			return nil, fmt.Errorf("httpapi: malformed trusted key entry %q (want keyid=base64pubkey)", entry)
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
		if err != nil {
			return nil, fmt.Errorf("httpapi: trusted key %q: pubkey is not valid base64: %w", keyID, err)
		}
		if len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("httpapi: trusted key %q: pubkey must be %d bytes, got %d", keyID, ed25519.PublicKeySize, len(raw))
		}
		// The configured keyid must match the keyid derived from the pubkey:
		// a mismatched pair would publish a /.well-known binding that can never
		// verify anything.
		derived, err := claims.KeyID(ed25519.PublicKey(raw))
		if err != nil || derived != keyID {
			return nil, fmt.Errorf("httpapi: trusted key %q does not match its pubkey (want %q)", keyID, derived)
		}
		keys[keyID] = ed25519.PublicKey(raw)
	}
	return keys, nil
}

// Server routes the v1/claims HTTP contract over a claim store.
type Server struct {
	store *store.Store
	keys  map[string]ed25519.PublicKey
	log   *slog.Logger
}

// NewServer builds a Server over st. trusted is the keyid→pubkey set used to
// verify pre-signed envelopes; an empty set rejects every POST /v1/claims. A
// nil logger falls back to slog.Default().
func NewServer(st *store.Store, trusted map[string]ed25519.PublicKey, log *slog.Logger) *Server {
	if log == nil {
		log = slog.Default()
	}
	if trusted == nil {
		trusted = map[string]ed25519.PublicKey{}
	}
	return &Server{store: st, keys: trusted, log: log}
}

// lookup resolves a keyid to a trusted public key.
func (s *Server) lookup(keyID string) (ed25519.PublicKey, bool) {
	pub, ok := s.keys[keyID]
	return pub, ok
}

// Handler returns the HTTP handler serving the full contract.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /v1/claims", s.handleGetClaims)
	mux.HandleFunc("POST /v1/claims", s.handlePostClaim)
	mux.HandleFunc("GET /.well-known/test-proof-keys.json", s.handleWellKnownKeys)
	return mux
}

type errorBody struct {
	Error string `json:"error"`
}

type listResponse struct {
	Claims  []claims.Envelope `json:"claims"`
	Pending []pendingLease    `json:"pending"`
}

// pendingLease is the in-flight lease state machine from design note §4; the
// pending endpoint lands with the OIDC notary, so the list is wired but empty.
type pendingLease struct{}

func (s *Server) handleGetClaims(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	repo := strings.TrimSpace(q.Get("repo"))
	gitTree := strings.TrimSpace(q.Get("git_tree"))
	if repo == "" || gitTree == "" {
		writeJSONError(w, http.StatusBadRequest, "repo and git_tree query parameters are required")
		return
	}
	filter := store.Filter{
		Repo:        repo,
		GitTree:     gitTree,
		Kind:        strings.TrimSpace(q.Get("kind")),
		CommandHash: strings.TrimSpace(q.Get("command_hash")),
		Toolchain:   strings.TrimSpace(q.Get("toolchain")),
	}
	envs, err := s.store.Get(r.Context(), filter)
	if err != nil {
		s.log.Error("claims lookup failed", slog.Any("error", err))
		writeJSONError(w, http.StatusInternalServerError, "claim lookup failed")
		return
	}
	if envs == nil {
		envs = []claims.Envelope{}
	}
	writeJSON(w, http.StatusOK, listResponse{Claims: envs, Pending: []pendingLease{}})
}

type postResponse struct {
	ID       int64           `json:"id"`
	Envelope claims.Envelope `json:"envelope"`
}

func (s *Server) handlePostClaim(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	var env claims.Envelope
	if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
		writeJSONError(w, http.StatusBadRequest, "request body is not a DSSE envelope: "+err.Error())
		return
	}
	payload, err := claims.Verify(env, s.lookup)
	if err != nil {
		// Invalid signature or unknown keyid: reject with 4xx, never store.
		writeJSONError(w, http.StatusBadRequest, "envelope verification failed: "+err.Error())
		return
	}
	if err := payload.Validate(); err != nil {
		// Signed but schema-invalid payload: reject with 4xx, never store.
		writeJSONError(w, http.StatusBadRequest, "claim payload failed validation: "+err.Error())
		return
	}
	id, err := s.store.Put(r.Context(), env, *payload)
	if err != nil {
		s.log.Error("claim store failed", slog.Any("error", err))
		writeJSONError(w, http.StatusInternalServerError, "failed to store claim")
		return
	}
	writeJSON(w, http.StatusCreated, postResponse{ID: id, Envelope: env})
}

type wellKnownKeys struct {
	Keys map[string]string `json:"keys"`
}

func (s *Server) handleWellKnownKeys(w http.ResponseWriter, _ *http.Request) {
	keys := make(map[string]string, len(s.keys))
	for keyID, pub := range s.keys {
		keys[keyID] = base64.StdEncoding.EncodeToString(pub)
	}
	writeJSON(w, http.StatusOK, wellKnownKeys{Keys: keys})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, errorBody{Error: msg})
}
