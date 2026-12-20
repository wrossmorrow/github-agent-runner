// Package httpapi serves the v1/claims contract from docs/notes/test-proofs.md
// §3–§5: claim lookup by the (repo, git_tree, kind, command_hash, toolchain)
// key, pre-signed DSSE envelope submission (verified against configured
// trusted public keys before storing), GitHub OIDC notary mode (POST
// /v1/claims with `Authorization: Bearer <github-oidc-jwt>`, where the server
// verifies the workflow identity and countersigns with its own Ed25519 key
// that never leaves the notary), single-flight pending leases
// (POST /v1/claims/pending, design note §4), the read-only MCP surface
// mounted at /mcp (design note §5, see internal/mcp), publication of the
// trusted key set for offline verification, and /healthz.
package httpapi

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/claims"
	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/oidc"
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

// ParseSigningKey loads the notary's Ed25519 private key from a TESTPROOF_SIGNING_KEY-style
// spec: either a path to a key file (PEM PKCS#8, or raw 32-byte seed bytes) or
// an inline base64-encoded 32-byte seed. The private key is only ever held in
// memory by the notary and is never serialized into responses.
func ParseSigningKey(spec string) (ed25519.PrivateKey, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, errors.New("httpapi: empty signing key")
	}
	var raw []byte
	if fi, err := os.Stat(spec); err == nil && !fi.IsDir() {
		fileBytes, err := os.ReadFile(spec)
		if err != nil {
			return nil, fmt.Errorf("httpapi: read signing key file: %w", err)
		}
		raw = fileBytes
	} else {
		decoded, err := base64.StdEncoding.DecodeString(spec)
		if err != nil {
			return nil, errors.New("httpapi: signing key is neither a readable file path nor valid base64")
		}
		raw = decoded
	}
	if block, _ := pem.Decode(bytes.TrimSpace(raw)); block != nil {
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("httpapi: parse PEM signing key: %w", err)
		}
		priv, ok := parsed.(*ed25519.PrivateKey)
		if !ok {
			return nil, errors.New("httpapi: PEM signing key is not an Ed25519 key")
		}
		return *priv, nil
	}
	if len(raw) != ed25519.SeedSize {
		return nil, fmt.Errorf("httpapi: signing key must be %d raw seed bytes (or a PKCS#8 PEM), got %d", ed25519.SeedSize, len(raw))
	}
	return ed25519.NewKeyFromSeed(raw), nil
}

// Notary is the notary-mode signer of §3.3: it verifies GitHub Actions OIDC
// tokens, then seals claim payloads with its Ed25519 key. The private key
// never leaves the notary; only its public half is published via
// /.well-known/test-proof-keys.json.
type Notary struct {
	signKey  ed25519.PrivateKey
	keyID    string
	verifier *oidc.Verifier
}

// NewNotary builds a Notary from an Ed25519 private key and a GitHub OIDC
// verifier. Both are required: notary mode without identity verification
// would let any caller mint claims, and without a signing key nothing to
// countersign with.
func NewNotary(signKey ed25519.PrivateKey, verifier *oidc.Verifier) (*Notary, error) {
	if len(signKey) == 0 {
		return nil, errors.New("httpapi: notary signing key is empty")
	}
	if verifier == nil {
		return nil, errors.New("httpapi: notary OIDC verifier is nil")
	}
	pub, ok := signKey.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("httpapi: notary signing key is not an Ed25519 private key")
	}
	keyID, err := claims.KeyID(pub)
	if err != nil {
		return nil, err
	}
	return &Notary{signKey: signKey, keyID: keyID, verifier: verifier}, nil
}

// Options configures a Server.
type Options struct {
	// Store is required.
	Store *store.Store
	// TrustedKeys is the keyid→pubkey set used to verify pre-signed
	// envelopes; an empty set rejects every pre-signed POST /v1/claims.
	TrustedKeys map[string]ed25519.PublicKey
	// Notary enables notary mode (Bearer JWT + server countersign) and
	// POST /v1/claims/pending; nil disables both (501 responses).
	Notary *Notary
	// LeaseTTL is the default single-flight lease TTL (<= 0 →
	// store.DefaultLeaseTTL).
	LeaseTTL time.Duration
	// MCP, when non-nil, is mounted at /mcp: the read-only MCP surface
	// (design note §5). It carries its own bearer-token authentication.
	MCP http.Handler
	// Logger (nil → slog.Default()).
	Logger *slog.Logger
}

// Server routes the v1/claims HTTP contract over a claim store.
type Server struct {
	store     *store.Store
	keys      map[string]ed25519.PublicKey // pre-signed trust set
	published map[string]ed25519.PublicKey // trusted ∪ notary public keys
	notary    *Notary
	leaseTTL  time.Duration
	mcp       http.Handler
	log       *slog.Logger
}

// NewServer builds a Server from opts.
func NewServer(opts Options) *Server {
	log := opts.Logger
	if log == nil {
		log = slog.Default()
	}
	trusted := opts.TrustedKeys
	if trusted == nil {
		trusted = map[string]ed25519.PublicKey{}
	}
	published := make(map[string]ed25519.PublicKey, len(trusted)+1)
	for keyID, pub := range trusted {
		published[keyID] = pub
	}
	leaseTTL := opts.LeaseTTL
	if leaseTTL <= 0 {
		leaseTTL = store.DefaultLeaseTTL
	}
	if opts.Notary != nil {
		pub, ok := opts.Notary.signKey.Public().(ed25519.PublicKey)
		if ok {
			published[opts.Notary.keyID] = pub
		}
	}
	return &Server{
		store:     opts.Store,
		keys:      trusted,
		published: published,
		notary:    opts.Notary,
		leaseTTL:  leaseTTL,
		mcp:       opts.MCP,
		log:       log,
	}
}

// LookupPublished resolves a keyid against the full published trusted key
// set (configured trusted keys ∪ the notary's public key — the set
// /.well-known/test-proof-keys.json publishes). The read-only MCP surface
// uses it to re-verify stored envelopes before surfacing them.
func (s *Server) LookupPublished(keyID string) (ed25519.PublicKey, bool) {
	pub, ok := s.published[keyID]
	return pub, ok
}

// lookup resolves a keyid to a pre-signed trusted public key.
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
	mux.HandleFunc("POST /v1/claims/pending", s.handlePostPending)
	mux.HandleFunc("GET /.well-known/test-proof-keys.json", s.handleWellKnownKeys)
	if s.mcp != nil {
		// Read-only MCP surface (design note §5); the mounted handler
		// enforces its own bearer-token authentication and 405s
		// non-POST requests.
		mux.Handle("/mcp", s.mcp)
	}
	return mux
}

type errorBody struct {
	Error string `json:"error"`
}

// bearerToken extracts the token from an "Authorization: Bearer <token>"
// header value.
func bearerToken(authz string) (string, bool) {
	scheme, token, ok := strings.Cut(strings.TrimSpace(authz), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(token) == "" {
		return "", false
	}
	return strings.TrimSpace(token), true
}

// authenticate verifies a Bearer GitHub OIDC token, mapping the OIDC error
// classes to 401 (bad/unsigned/expired token) and 403 (valid token, but the
// workflow is not allowlisted). On failure it writes the error response and
// returns ok=false.
func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) (*oidc.Identity, bool) {
	token, ok := bearerToken(r.Header.Get("Authorization"))
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "Authorization header must be 'Bearer <github-oidc-jwt>'")
		return nil, false
	}
	if s.notary == nil {
		writeJSONError(w, http.StatusNotImplemented, "notary mode is not configured on this server")
		return nil, false
	}
	identity, err := s.notary.verifier.Verify(r.Context(), token)
	if err != nil {
		switch {
		case errors.Is(err, oidc.ErrForbidden):
			s.log.Warn("notary: rejected non-allowlisted workflow", slog.Any("error", err))
			writeJSONError(w, http.StatusForbidden, "workflow is not in the notary allowlist: "+err.Error())
		default:
			s.log.Warn("notary: rejected invalid OIDC token", slog.Any("error", err))
			writeJSONError(w, http.StatusUnauthorized, "invalid OIDC token: "+err.Error())
		}
		return nil, false
	}
	return identity, true
}

type listResponse struct {
	Claims  []claims.Envelope `json:"claims"`
	Pending []store.Lease     `json:"pending"`
}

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
	// §4: expired leases read as misses — only live pending leases are listed.
	leases, err := s.store.ListActiveLeases(r.Context(), filter)
	if err != nil {
		s.log.Error("lease lookup failed", slog.Any("error", err))
		writeJSONError(w, http.StatusInternalServerError, "claim lookup failed")
		return
	}
	if leases == nil {
		leases = []store.Lease{}
	}
	writeJSON(w, http.StatusOK, listResponse{Claims: envs, Pending: leases})
}

// postResponse is the POST /v1/claims result. On a verified claim, id and
// envelope are set; a claim submitted with exit_code != 0 is persisted as a
// failed lease transition instead of a verified claim (id and envelope
// omitted, lease_status "failed"), so clients can distinguish a stored claim
// from a non-stored submission by id > 0.
type postResponse struct {
	ID          int64            `json:"id,omitempty"`
	Envelope    *claims.Envelope `json:"envelope,omitempty"`
	LeaseStatus string           `json:"lease_status,omitempty"`
}

func (s *Server) handlePostClaim(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "" {
		s.handleNotaryPostClaim(w, r)
		return
	}
	s.handlePresignedPostClaim(w, r)
}

// bindIdentity binds a notary-submitted payload to the verified GitHub OIDC
// identity (§3.3): the notary only countersigns claims asserting the
// caller's own repository, workflow, and run, so an allowlisted workflow
// cannot mint signed claims naming an unrelated repo or run. Missing identity
// fields are filled from the verified token; mismatches are rejected.
func bindIdentity(payload *claims.ClaimPayload, identity *oidc.Identity) error {
	bind := func(dst *string, verified, field string) error {
		if *dst == "" {
			*dst = verified
			return nil
		}
		if *dst != verified {
			return fmt.Errorf("%s %q does not match the verified identity %q", field, *dst, verified)
		}
		return nil
	}
	if err := bind(&payload.Subject.Repo, identity.Repository, "subject.repo"); err != nil {
		return err
	}
	if err := bind(&payload.Issuer.WorkflowRef, identity.JobWorkflowRef, "issuer.workflow_ref"); err != nil {
		return err
	}
	if err := bind(&payload.Issuer.RunID, identity.RunID, "issuer.run_id"); err != nil {
		return err
	}
	if strings.TrimSpace(payload.Issuer.RunURL) == "" && identity.RunID != "" {
		payload.Issuer.RunURL = fmt.Sprintf("https://github.com/%s/actions/runs/%s", identity.Repository, identity.RunID)
	}
	return nil
}

// handleNotaryPostClaim implements notary mode (§3.3 / §5): the body is a
// bare ClaimPayload, the caller is authenticated by GitHub OIDC JWT +
// allowlist, the payload is bound to the verified identity, and the server
// countersigns the DSSE envelope with its own Ed25519 key before persisting.
func (s *Server) handleNotaryPostClaim(w http.ResponseWriter, r *http.Request) {
	identity, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	var payload claims.ClaimPayload
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		writeJSONError(w, http.StatusBadRequest, "request body is not a ClaimPayload: "+err.Error())
		return
	}
	// The notary never seals an identity the caller cannot prove: fill or
	// reject payload identity fields against the verified OIDC identity
	// before validating, keying, or signing.
	if err := bindIdentity(&payload, identity); err != nil {
		s.log.Warn("notary: rejected payload whose identity does not match the token",
			slog.String("repository", identity.Repository),
			slog.String("job_workflow_ref", identity.JobWorkflowRef),
			slog.Any("error", err))
		writeJSONError(w, http.StatusForbidden, "claim payload does not match the verified identity: "+err.Error())
		return
	}
	if err := payload.Validate(); err != nil {
		writeJSONError(w, http.StatusBadRequest, "claim payload failed validation: "+err.Error())
		return
	}
	filter := store.Filter{
		Repo:        payload.Subject.Repo,
		GitTree:     payload.Subject.GitTree,
		Kind:        payload.Claim.Kind,
		CommandHash: payload.Claim.CommandHash,
		Toolchain:   payload.Claim.Toolchain,
	}

	// §4: exit_code != 0 never becomes a verified claim — record the failed
	// lease transition instead and stop.
	if payload.Claim.ExitCode != 0 {
		transitioned, err := s.store.TransitionLease(r.Context(), filter, store.LeaseFailed)
		if err != nil {
			s.log.Error("lease transition failed", slog.Any("error", err))
			writeJSONError(w, http.StatusInternalServerError, "failed to transition lease")
			return
		}
		s.log.Info("notary: claim submitted with non-zero exit code; recorded failed lease transition",
			slog.String("repository", identity.Repository),
			slog.String("job_workflow_ref", identity.JobWorkflowRef),
			slog.String("run_id", identity.RunID),
			slog.Int("exit_code", payload.Claim.ExitCode),
			slog.Bool("lease_transitioned", transitioned))
		writeJSON(w, http.StatusOK, postResponse{LeaseStatus: store.LeaseFailed})
		return
	}

	env, err := claims.Seal(payload, s.notary.signKey)
	if err != nil {
		s.log.Error("notary signing failed", slog.Any("error", err))
		writeJSONError(w, http.StatusInternalServerError, "failed to sign claim")
		return
	}
	id, err := s.store.Put(r.Context(), env, payload)
	if err != nil {
		s.log.Error("claim store failed", slog.Any("error", err))
		writeJSONError(w, http.StatusInternalServerError, "failed to store claim")
		return
	}
	leaseStatus := ""
	if transitioned, err := s.store.TransitionLease(r.Context(), filter, store.LeaseVerified); err != nil {
		// The claim is stored and signed; a lease bookkeeping failure must not
		// fail the attestation, but never swallow it silently.
		s.log.Error("lease transition failed after storing claim", slog.Any("error", err))
	} else if transitioned {
		leaseStatus = store.LeaseVerified
	}
	s.log.Info("notary: attested claim",
		slog.String("repository", identity.Repository),
		slog.String("job_workflow_ref", identity.JobWorkflowRef),
		slog.String("run_id", identity.RunID),
		slog.Int64("id", id),
		slog.String("lease_status", leaseStatus))
	writeJSON(w, http.StatusCreated, postResponse{ID: id, Envelope: &env, LeaseStatus: leaseStatus})
}

func (s *Server) handlePresignedPostClaim(w http.ResponseWriter, r *http.Request) {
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
	writeJSON(w, http.StatusCreated, postResponse{ID: id, Envelope: &env})
}

// pendingRequest is the body of POST /v1/claims/pending (§4): the lease key
// plus the run URL to show consumers. repo, git_tree, kind, and command_hash
// are required; toolchain and run_url are optional.
type pendingRequest struct {
	Repo        string `json:"repo"`
	GitTree     string `json:"git_tree"`
	Kind        string `json:"kind"`
	CommandHash string `json:"command_hash"`
	Toolchain   string `json:"toolchain"`
	RunURL      string `json:"run_url"`
}

type pendingResponse struct {
	ID             int64     `json:"id"`
	Status         string    `json:"status"`
	RunURL         string    `json:"run_url,omitempty"`
	LeaseExpiresAt time.Time `json:"lease_expires_at"`
}

// handlePostPending acquires or refreshes a single-flight pending lease. Only
// allowlisted GitHub OIDC identities may acquire (§4), so untrusted PR code
// can never park fake locks; a second live lease for the same key is an
// idempotent refresh.
func (s *Server) handlePostPending(w http.ResponseWriter, r *http.Request) {
	identity, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	var req pendingRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "request body is not a pending-lease request: "+err.Error())
		return
	}
	filter := store.Filter{
		Repo:        strings.TrimSpace(req.Repo),
		GitTree:     strings.TrimSpace(req.GitTree),
		Kind:        strings.TrimSpace(req.Kind),
		CommandHash: strings.TrimSpace(req.CommandHash),
		Toolchain:   strings.TrimSpace(req.Toolchain),
	}
	if filter.Repo == "" || filter.GitTree == "" || filter.Kind == "" || filter.CommandHash == "" {
		writeJSONError(w, http.StatusBadRequest, "repo, git_tree, kind, and command_hash are required")
		return
	}
	// Same identity binding as claim submission (§3.3): a workflow may only
	// park leases for its own repository, never for a third party's.
	if filter.Repo != identity.Repository {
		s.log.Warn("notary: rejected pending lease for a repository other than the token's",
			slog.String("token_repository", identity.Repository),
			slog.String("lease_repo", filter.Repo))
		writeJSONError(w, http.StatusForbidden, "lease repo does not match the verified identity")
		return
	}
	lease, err := s.store.UpsertLease(r.Context(), filter, identity.RunID, strings.TrimSpace(req.RunURL), s.leaseTTL)
	if err != nil {
		s.log.Error("lease acquire failed", slog.Any("error", err))
		writeJSONError(w, http.StatusInternalServerError, "failed to acquire lease")
		return
	}
	s.log.Info("notary: pending lease acquired",
		slog.String("repository", identity.Repository),
		slog.String("job_workflow_ref", identity.JobWorkflowRef),
		slog.String("run_id", identity.RunID),
		slog.Int64("lease_id", lease.ID),
		slog.Time("lease_expires_at", lease.LeaseExpiresAt))
	writeJSON(w, http.StatusCreated, pendingResponse{
		ID:             lease.ID,
		Status:         lease.Status,
		RunURL:         lease.RunURL,
		LeaseExpiresAt: lease.LeaseExpiresAt,
	})
}

type wellKnownKeys struct {
	Keys map[string]string `json:"keys"`
}

func (s *Server) handleWellKnownKeys(w http.ResponseWriter, _ *http.Request) {
	keys := make(map[string]string, len(s.published))
	for keyID, pub := range s.published {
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
