package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/claims"
	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/store"
)

// Tool names of the strictly read-only surface. These are the only
// names handleToolsCall dispatches; there is no mint/lock/revoke tool.
const (
	toolListVerifiedClaimsName = "list_verified_claims"
	toolCheckClaimName         = "check_claim"
)

// maxFailedLeaseScan bounds how many terminal (failed) lease rows a
// check_claim lookup scans for the key: terminal rows accumulate for
// history, but a command-matching scan never needs the full backlog.
const maxFailedLeaseScan = 50

// toolDef is one MCP tool description (Streamable HTTP tools/list).
type toolDef struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

// toolDefs returns the exact tool list served over MCP: the two
// read-only claim tools plus nothing else — the read-only guarantee is
// that no mutating tool exists to list or call.
func toolDefs() []toolDef {
	return []toolDef{
		{
			Name: toolListVerifiedClaimsName,
			Description: "List verified test-proof claims and active pending leases for a " +
				"(repo, git_tree) key (docs/notes/test-proofs.md §5). Read-only: stored " +
				"DSSE envelopes are signature- and TTL-verified before being returned; " +
				"tampered or untrusted rows are dropped, never surfaced. Claims attesting a " +
				"non-zero exit code surface with state \"failed\" (never \"verified\"). v1 accepts git_tree " +
				"only — pr_number → tree resolution is deferred (pass the tree SHAs you " +
				"already have from checkout).",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"repo": {"type": "string", "description": "Repository full name (owner/name)."},
					"git_tree": {"type": "string", "description": "Git tree SHA to resolve proofs for (e.g. git rev-parse HEAD^{tree})."},
					"kind": {"type": "string", "description": "Optional claim-kind equality filter (e.g. \"test-pass\"); omitted matches any kind."}
				},
				"required": ["repo", "git_tree"],
				"additionalProperties": false
			}`),
		},
		{
			Name: toolCheckClaimName,
			Description: "Check whether a verification command already has a proof for a " +
				"(repo, git_tree) tree: returns state \"verified\" (a signature-verified claim), " +
				"\"pending\" (an active single-flight lease, design note §4), \"failed\", or " +
				"\"miss\". Read-only. `command` matches the claim command, an explicit command " +
				"hash, or the canonical sha256 command hash (see HashCommand). Known limitation: the failed-lease " +
				"scan is bounded to the newest 50 failed leases for the (repo, git_tree, toolchain) key across all " +
				"commands, so an older failure buried under >50 newer failures for other commands may report " +
				"\"miss\" instead of \"failed\" (fails safe — re-run rather than trust a stale red).",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"repo": {"type": "string", "description": "Repository full name (owner/name)."},
					"git_tree": {"type": "string", "description": "Git tree SHA to check."},
					"command": {"type": "string", "description": "Verification command (e.g. \"just check\") or its command hash."},
					"toolchain": {"type": "string", "description": "Optional toolchain fingerprint equality filter."}
				},
				"required": ["repo", "git_tree", "command"],
				"additionalProperties": false
			}`),
		},
	}
}

// HashCommand returns the canonical command hash binding a verification
// command to its claim/lease lookup key: "sha256:" followed by the
// lowercase hex of SHA-256 over the trimmed command string.
func HashCommand(command string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(command)))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// claimSummary is one §5-contract entry: a verified claim or an active
// pending lease. ExitCode and ExpiresAt are pointers so a verified
// exit_code 0 is reported explicitly while pending leases omit them, and
// a claim whose payload omits expires_at (a documented-legal shape the
// store backfills at insert) omits the field instead of emitting the
// zero time sentinel 0001-01-01T00:00:00Z — encoding/json never omits a
// zero time.Time under omitempty.
type claimSummary struct {
	State       string     `json:"state"`
	Kind        string     `json:"kind,omitempty"`
	Command     string     `json:"command,omitempty"`
	CommandHash string     `json:"command_hash,omitempty"`
	ExitCode    *int       `json:"exit_code,omitempty"`
	Toolchain   string     `json:"toolchain,omitempty"`
	Egress      string     `json:"egress,omitempty"`
	IssuedAt    time.Time  `json:"issued_at"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	RunURL      string     `json:"run_url,omitempty"`
	MatchesTree bool       `json:"matches_tree"`
}

type listResult struct {
	Repo    string         `json:"repo"`
	GitTree string         `json:"git_tree"`
	Claims  []claimSummary `json:"claims"`
	Pending []claimSummary `json:"pending"`
}

type checkResult struct {
	State   string        `json:"state"`
	Claim   *claimSummary `json:"claim,omitempty"`
	RunURL  string        `json:"run_url,omitempty"`
	Message string        `json:"message,omitempty"`
}

// contentBlock is one MCP text content entry of a tools/call result.
type contentBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// callToolResult is the Streamable HTTP tools/call result: a text
// rendering plus the structured payload for machine consumers.
type callToolResult struct {
	Content           []contentBlock `json:"content"`
	StructuredContent any            `json:"structuredContent"`
	IsError           bool           `json:"isError,omitempty"`
}

func writeCallResult(w http.ResponseWriter, id json.RawMessage, result any) {
	text, err := json.Marshal(result)
	if err != nil {
		writeError(w, http.StatusOK, id, CodeInternalError, "failed to encode result")
		return
	}
	writeResult(w, id, callToolResult{
		Content:           []contentBlock{{Type: "text", Text: string(text)}},
		StructuredContent: result,
	})
}

// listArgs is the list_verified_claims argument object. PRNumber is
// deliberately parsed only to reject it with the deferral notice: v1
// accepts git_tree only.
type listArgs struct {
	Repo     string `json:"repo"`
	GitTree  string `json:"git_tree"`
	Kind     string `json:"kind"`
	PRNumber any    `json:"pr_number"`
}

type checkArgs struct {
	Repo      string `json:"repo"`
	GitTree   string `json:"git_tree"`
	Command   string `json:"command"`
	Toolchain string `json:"toolchain"`
	PRNumber  any    `json:"pr_number"`
}

// callListVerifiedClaims resolves active proofs for the key: it reads
// the same store read path as GET /v1/claims (store.Get +
// store.ListActiveLeases), re-verifies every stored envelope's signature
// and TTL, and returns claims plus active pending leases. Tampered or
// untrusted rows are dropped, never surfaced.
func (s *Server) callListVerifiedClaims(w http.ResponseWriter, ctx context.Context, req rpcRequest, raw json.RawMessage) {
	var args listArgs
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &args); err != nil {
			writeError(w, http.StatusOK, req.ID, CodeInvalidParams, "malformed list_verified_claims arguments: "+err.Error())
			return
		}
	}
	if args.PRNumber != nil {
		writeError(w, http.StatusOK, req.ID, CodeInvalidParams,
			"pr_number → tree resolution is deferred in v1 (it requires GitHub API access); pass the git_tree SHA you already have from checkout")
		return
	}
	repo := strings.TrimSpace(args.Repo)
	gitTree := strings.TrimSpace(args.GitTree)
	if repo == "" || gitTree == "" {
		writeError(w, http.StatusOK, req.ID, CodeInvalidParams, "repo and git_tree are required")
		return
	}
	filter := store.Filter{Repo: repo, GitTree: gitTree, Kind: strings.TrimSpace(args.Kind)}
	envs, err := s.store.Get(ctx, filter)
	if err != nil {
		s.log.Error("mcp claim lookup failed", slog.Any("error", err))
		writeError(w, http.StatusOK, req.ID, CodeInternalError, "claim lookup failed")
		return
	}
	leases, err := s.store.ListActiveLeases(ctx, filter)
	if err != nil {
		s.log.Error("mcp lease lookup failed", slog.Any("error", err))
		writeError(w, http.StatusOK, req.ID, CodeInternalError, "claim lookup failed")
		return
	}
	now := time.Now()
	result := listResult{Repo: repo, GitTree: gitTree, Claims: []claimSummary{}, Pending: []claimSummary{}}
	for _, env := range envs {
		payload, ok := s.verifiedPayload(env, repo, gitTree, now)
		if !ok {
			continue
		}
		result.Claims = append(result.Claims, summarizeClaim(*payload))
	}
	for _, lease := range leases {
		result.Pending = append(result.Pending, summarizeLease(lease))
	}
	writeCallResult(w, req.ID, result)
}

// callCheckClaim maps check_claim(repo, git_tree, command, toolchain?)
// onto the store read path and resolves the §5 state:
//
//	verified — a signature-verified claim for the command (exit_code 0)
//	pending  — an active single-flight lease for the command key
//	failed   — a stored failed claim or the newest failed lease
//	miss     — nothing stored for the key
func (s *Server) callCheckClaim(w http.ResponseWriter, ctx context.Context, req rpcRequest, raw json.RawMessage) {
	var args checkArgs
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &args); err != nil {
			writeError(w, http.StatusOK, req.ID, CodeInvalidParams, "malformed check_claim arguments: "+err.Error())
			return
		}
	}
	if args.PRNumber != nil {
		writeError(w, http.StatusOK, req.ID, CodeInvalidParams,
			"pr_number → tree resolution is deferred in v1 (it requires GitHub API access); pass the git_tree SHA you already have from checkout")
		return
	}
	repo := strings.TrimSpace(args.Repo)
	gitTree := strings.TrimSpace(args.GitTree)
	command := strings.TrimSpace(args.Command)
	if repo == "" || gitTree == "" || command == "" {
		writeError(w, http.StatusOK, req.ID, CodeInvalidParams, "repo, git_tree, and command are required")
		return
	}
	filter := store.Filter{Repo: repo, GitTree: gitTree, Toolchain: strings.TrimSpace(args.Toolchain)}
	envs, err := s.store.Get(ctx, filter)
	if err != nil {
		s.log.Error("mcp claim lookup failed", slog.Any("error", err))
		writeError(w, http.StatusOK, req.ID, CodeInternalError, "claim lookup failed")
		return
	}
	now := time.Now()
	var verified *claimSummary
	var failedClaim *claimSummary
	for _, env := range envs {
		payload, ok := s.verifiedPayload(env, repo, gitTree, now)
		if !ok || !commandMatches(payload.Claim, command) {
			continue
		}
		summary := summarizeClaim(*payload)
		if payload.Claim.ExitCode != 0 {
			// A stored claim attesting a non-zero exit code is a failed
			// run, never a verified proof.
			if failedClaim == nil {
				failedClaim = &summary
			}
			continue
		}
		verified = &summary
		break
	}
	if verified != nil {
		writeCallResult(w, req.ID, checkResult{
			State:  store.LeaseVerified,
			Claim:  verified,
			RunURL: verified.RunURL,
		})
		return
	}
	// §4: live pending leases outrank terminal history. Match the command
	// in Go (leases carry command_hash only, so the command string can
	// match it directly or via HashCommand).
	leases, err := s.store.ListActiveLeases(ctx, filter)
	if err != nil {
		s.log.Error("mcp lease lookup failed", slog.Any("error", err))
		writeError(w, http.StatusOK, req.ID, CodeInternalError, "claim lookup failed")
		return
	}
	for _, lease := range leases {
		if !leaseMatches(lease, command) {
			continue
		}
		summary := summarizeLease(lease)
		writeCallResult(w, req.ID, checkResult{
			State:  store.LeasePending,
			Claim:  &summary,
			RunURL: lease.RunURL,
		})
		return
	}
	// Terminal failed state: the newest failed lease for the key whose
	// command matches, else a stored failed claim.
	failedLeases, err := s.store.LatestFailedLeases(ctx, filter, maxFailedLeaseScan)
	if err != nil {
		s.log.Error("mcp failed-lease lookup failed", slog.Any("error", err))
		writeError(w, http.StatusOK, req.ID, CodeInternalError, "claim lookup failed")
		return
	}
	for _, lease := range failedLeases {
		if !leaseMatches(lease, command) {
			continue
		}
		summary := summarizeLease(lease)
		writeCallResult(w, req.ID, checkResult{
			State:  store.LeaseFailed,
			Claim:  &summary,
			RunURL: lease.RunURL,
		})
		return
	}
	if failedClaim != nil {
		writeCallResult(w, req.ID, checkResult{
			State:  store.LeaseFailed,
			Claim:  failedClaim,
			RunURL: failedClaim.RunURL,
		})
		return
	}
	writeCallResult(w, req.ID, checkResult{
		State:   "miss",
		Message: fmt.Sprintf("no verified, pending, or failed proof for repo=%s git_tree=%s command=%s", repo, gitTree, command),
	})
}

// verifiedPayload verifies one stored envelope against the published
// trusted key set and returns its decoded payload, or ok=false when the
// row must be dropped: an unverifiable signature, an unknown key, a
// payload whose subject does not match the requested key (storage is
// untrusted — a substituted row can name any tree), or an expired TTL.
// Dropped rows are logged, never surfaced.
func (s *Server) verifiedPayload(env claims.Envelope, repo, gitTree string, now time.Time) (*claims.ClaimPayload, bool) {
	payload, err := claims.Verify(env, s.lookup)
	if err != nil {
		s.log.Warn("mcp: dropping stored claim that failed signature verification", slog.Any("error", err))
		return nil, false
	}
	if payload.Subject.Repo != repo || payload.Subject.GitTree != gitTree {
		s.log.Warn("mcp: dropping stored claim whose subject does not match the lookup key",
			slog.String("claim_repo", payload.Subject.Repo),
			slog.String("claim_tree", payload.Subject.GitTree),
			slog.String("want_repo", repo),
			slog.String("want_tree", gitTree))
		return nil, false
	}
	if err := payload.Validate(); err != nil {
		s.log.Warn("mcp: dropping stored claim that failed payload validation", slog.Any("error", err))
		return nil, false
	}
	if !payload.ExpiresAt.IsZero() && !payload.ExpiresAt.After(now) {
		s.log.Warn("mcp: dropping expired stored claim", slog.Time("expires_at", payload.ExpiresAt))
		return nil, false
	}
	return payload, true
}

// summarizeClaim renders one stored claim payload as a §5 entry. The
// state is derived from the attested exit code so both read tools agree
// on its meaning: a signature-valid claim attesting a non-zero exit
// code is a failed run, never "verified" (check_claim resolves its
// result state independently, so this stays consistent there too).
func summarizeClaim(payload claims.ClaimPayload) claimSummary {
	exitCode := payload.Claim.ExitCode
	state := store.LeaseVerified
	if exitCode != 0 {
		state = store.LeaseFailed
	}
	return claimSummary{
		State:       state,
		Kind:        payload.Claim.Kind,
		Command:     payload.Claim.Command,
		CommandHash: payload.Claim.CommandHash,
		ExitCode:    &exitCode,
		Toolchain:   payload.Claim.Toolchain,
		Egress:      payload.Claim.Egress,
		IssuedAt:    payload.IssuedAt.UTC(),
		ExpiresAt:   utcTimePtr(payload.ExpiresAt),
		RunURL:      payload.Issuer.RunURL,
		MatchesTree: true,
	}
}

func summarizeLease(lease store.Lease) claimSummary {
	return claimSummary{
		State:       lease.Status,
		Kind:        lease.Kind,
		CommandHash: lease.CommandHash,
		Toolchain:   lease.Toolchain,
		IssuedAt:    lease.CreatedAt,
		ExpiresAt:   utcTimePtr(lease.LeaseExpiresAt),
		RunURL:      lease.RunURL,
		MatchesTree: true,
	}
}

// utcTimePtr returns t as a UTC pointer, or nil for the zero time so
// the field is omitted from the JSON envelope instead of serializing
// the 0001-01-01T00:00:00Z sentinel.
func utcTimePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	utc := t.UTC()
	return &utc
}

// commandMatches reports whether a stored claim was produced by the
// requested command: an exact command-string match, an explicit
// command-hash match, or a match against the canonical HashCommand.
func commandMatches(claim claims.Claim, command string) bool {
	return claim.Command == command ||
		claim.CommandHash == command ||
		claim.CommandHash == HashCommand(command)
}

// leaseMatches reports whether a lease was acquired for the requested
// command: leases carry command_hash only, so the caller's value must
// match it directly or via HashCommand.
func leaseMatches(lease store.Lease, command string) bool {
	return lease.CommandHash == command || lease.CommandHash == HashCommand(command)
}
