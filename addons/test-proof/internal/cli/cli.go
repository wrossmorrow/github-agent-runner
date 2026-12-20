package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/claims"
	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/oidc"
)

// Exit codes of the fail-open contract (§3.5): testproof verify exits 0 only
// on a verified, signature-valid, non-expired hit and 1 on any miss
// (including store errors, invalid signatures, and pending timeouts) so CI
// can gate the expensive suite on the exit status alone.
const (
	ExitHit  = 0
	ExitMiss = 1
)

const (
	// defaultPollInterval is how often verify re-checks the store while a
	// single-flight lease is pending (§4).
	defaultPollInterval = 2 * time.Second
	// defaultGitHubServerURL is the base URL for deriving run URLs when
	// $GITHUB_SERVER_URL is unset (local runs).
	defaultGitHubServerURL = "https://github.com"
)

// CommandHash returns the §2 command_hash for a verification command:
// "sha256:" + lowercase hex of sha256(cmd).
func CommandHash(command string) string {
	sum := sha256.Sum256([]byte(command))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// getenv is the test seam for reading process environment variables.
type getenv func(string) string

func envGetter(fn getenv) getenv {
	if fn == nil {
		return os.Getenv
	}
	return fn
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

// ---------- verify ----------

// VerifyResult is the machine-readable outcome of testproof verify
// (--json), plus the same fields in the human-readable stderr reason.
type VerifyResult struct {
	Result      string `json:"result"` // "hit" | "miss"
	Reason      string `json:"reason"`
	Repo        string `json:"repo,omitempty"`
	GitTree     string `json:"git_tree,omitempty"`
	Kind        string `json:"kind,omitempty"`
	CommandHash string `json:"command_hash,omitempty"`
	Toolchain   string `json:"toolchain,omitempty"`
	RunURL      string `json:"run_url,omitempty"`
	Issuer      string `json:"issuer,omitempty"`
}

// VerifyOptions configures RunVerify.
type VerifyOptions struct {
	Repo         string // defaults to $GITHUB_REPOSITORY
	GitTree      string // required (--tree)
	Kind         string // required (--kind)
	Command      string // required (--cmd); hashed into command_hash
	Toolchain    string // optional toolchain fingerprint (§7.3); part of the lookup key
	Wait         time.Duration
	JSON         bool
	Backend      Backend
	PollInterval time.Duration // <= 0 → defaultPollInterval (test seam)
	Getenv       getenv
}

// RunVerify implements the fail-open verify gate (§3.5): it exits 0 only on
// a verified, signature-valid, non-expired claim hit for the lookup key, and
// ExitMiss (1) on any miss — pending timeout, unreachable store, invalid
// signature, or store error — with the reason printed to stderr.
// TESTPROOF_BYPASS=1 forces a clean miss regardless of store state (§7.5).
func RunVerify(ctx context.Context, w io.Writer, errW io.Writer, opts VerifyOptions) int {
	getenv := envGetter(opts.Getenv)
	repo := firstNonEmpty(opts.Repo, getenv("GITHUB_REPOSITORY"))
	// Normalize the lookup key the way the server trims its query params so
	// flag values with stray whitespace (e.g. --tree "abc ") do not match
	// server-side rows but silently fail client-side equality forever.
	gitTree := strings.TrimSpace(opts.GitTree)
	kind := strings.TrimSpace(opts.Kind)
	toolchain := strings.TrimSpace(opts.Toolchain)
	commandHash := CommandHash(opts.Command)

	miss := func(format string, args ...any) int {
		reason := fmt.Sprintf(format, args...)
		finish(opts, errW, w, VerifyResult{
			Result: "miss", Reason: reason,
			Repo: repo, GitTree: gitTree, Kind: kind,
			CommandHash: commandHash, Toolchain: toolchain,
		})
		return ExitMiss
	}

	switch {
	case opts.Backend == nil:
		return miss("no proof-store backend configured")
	case strings.TrimSpace(repo) == "":
		return miss("repo is required (pass --repo or set $GITHUB_REPOSITORY)")
	case gitTree == "":
		return miss("--tree is required")
	case kind == "":
		return miss("--kind is required")
	case strings.TrimSpace(opts.Command) == "":
		return miss("--cmd is required")
	}

	// §7.5: manual bypass always forces a fresh run, never touching the store.
	if getenv("TESTPROOF_BYPASS") == "1" {
		return miss("TESTPROOF_BYPASS=1 set; forcing a fresh run (§7.5)")
	}

	query := Query{
		Repo:        repo,
		GitTree:     gitTree,
		Kind:        kind,
		CommandHash: commandHash,
		Toolchain:   toolchain,
	}
	pollInterval := opts.PollInterval
	if pollInterval <= 0 {
		pollInterval = defaultPollInterval
	}
	deadline := time.Now().Add(opts.Wait)

	for {
		candidates, pending, err := lookupCandidates(ctx, opts.Backend, query)
		if err != nil {
			return miss("proof store unreachable or errored (fail open, running tests): %v", err)
		}
		for i := range candidates {
			payload := &candidates[i]
			if !matchesKey(payload, query) {
				continue
			}
			if !payload.ExpiresAt.IsZero() && !payload.ExpiresAt.After(time.Now()) {
				continue // TTL expired: reads as a miss (§2).
			}
			if payload.Claim.Egress != "blocked" {
				// §7.4: only deterministic egress-blocked checks may skip CI;
				// a missing or other egress tag never counts as a hit.
				continue
			}
			if payload.Claim.ExitCode != 0 {
				// A claim recording a failed run is never evidence the suite
				// passed (defensive: the notary write path already rejects
				// exit_code != 0, but pre-signed and foreign producers may not).
				continue
			}
			reason := "verified proof hit"
			if runURL := strings.TrimSpace(payload.Issuer.RunURL); runURL != "" {
				reason += " (run_url=" + runURL + ")"
			}
			finish(opts, errW, w, VerifyResult{
				Result: "hit", Reason: reason,
				Repo: repo, GitTree: gitTree, Kind: kind,
				CommandHash: commandHash, Toolchain: toolchain,
				RunURL: payload.Issuer.RunURL, Issuer: payload.Issuer.WorkflowRef,
			})
			return ExitHit
		}

		// No verified claim: a live pending lease (or an in-flight Check Run,
		// §4 backend mapping) means verification is in flight. Poll it only
		// when --wait allows.
		if len(pending) > 0 {
			if opts.Wait <= 0 {
				lease := pending[0]
				reason := "verification in progress"
				if u := strings.TrimSpace(lease.RunURL); u != "" {
					reason += " (run_url=" + u + ")"
				}
				if !lease.LeaseExpiresAt.IsZero() {
					reason += fmt.Sprintf(", lease_expires_at=%s", lease.LeaseExpiresAt.UTC().Format(time.RFC3339))
				}
				return miss("%s; re-run with --wait to poll", reason)
			}
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return miss("pending lease did not resolve within --wait %s (fail open, running tests)", opts.Wait)
			}
			delay := min(pollInterval, remaining)
			select {
			case <-ctx.Done():
				return miss("interrupted while waiting for pending lease: %v", ctx.Err())
			case <-time.After(delay):
			}
			continue
		}
		return miss("no verified claim for (%s, %s, kind=%s, command_hash=%s, toolchain=%q)",
			repo, gitTree, kind, commandHash, toolchain)
	}
}

// trustedKeys resolves the verify trust set from a backend that publishes one
// (KeyRing); backends without a key set yield an empty map, which rejects
// every candidate claim (fail-closed verification, fail-open CI).
func trustedKeys(ctx context.Context, backend Backend) (map[string]ed25519.PublicKey, error) {
	ring, ok := backend.(KeyRing)
	if !ok {
		return map[string]ed25519.PublicKey{}, nil
	}
	return ring.TrustedKeys(ctx)
}

// lookupCandidates fetches the candidate payloads and pending leases for a
// lookup key. PayloadSource backends (the github backend) return decoded
// payloads that passed the backend's own cryptographic Sigstore bundle
// verification — with no BundleVerifier configured the backend drops every
// candidate (fail closed); every other backend's DSSE envelopes must verify
// against the published trusted-key set before they can be candidates
// (design note §3 invariant 4): invalid signatures and untrusted keyids are
// dropped, never trusted.
func lookupCandidates(ctx context.Context, backend Backend, q Query) ([]claims.ClaimPayload, []PendingLease, error) {
	if ps, ok := backend.(PayloadSource); ok {
		return ps.LookupPayloads(ctx, q)
	}
	keys, err := trustedKeys(ctx, backend)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to fetch trusted keys: %w", err)
	}
	res, err := backend.Lookup(ctx, q)
	if err != nil {
		return nil, nil, err
	}
	var payloads []claims.ClaimPayload
	for _, env := range res.Claims {
		payload, err := claims.Verify(env, func(keyID string) (ed25519.PublicKey, bool) {
			pub, ok := keys[keyID]
			return pub, ok
		})
		if err != nil {
			// Invalid signature / untrusted keyid: never trust the row, but
			// keep looking at the other candidates (§3 invariant 4).
			continue
		}
		payloads = append(payloads, *payload)
	}
	return payloads, res.Pending, nil
}

// matchesKey enforces full lookup-key equality client-side (§2): the server
// treats empty filters as wildcards, so the toolchain and command hash must
// be checked by the consumer.
func matchesKey(payload *claims.ClaimPayload, q Query) bool {
	return payload.Subject.Repo == q.Repo &&
		payload.Subject.GitTree == q.GitTree &&
		payload.Claim.Kind == q.Kind &&
		payload.Claim.CommandHash == q.CommandHash &&
		payload.Claim.Toolchain == q.Toolchain
}

func finish(opts VerifyOptions, errW, w io.Writer, res VerifyResult) {
	fmt.Fprintf(errW, "testproof: %s\n", res.Reason)
	if opts.JSON {
		enc := json.NewEncoder(w)
		if err := enc.Encode(res); err != nil {
			fmt.Fprintf(errW, "testproof: failed to write JSON result: %v\n", err)
		}
	}
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

// ---------- attest ----------

// AttestOptions configures RunAttest. Empty fields fall back to GitHub
// Actions environment variables (see RunAttest).
type AttestOptions struct {
	// The server URL is resolved by the caller into Backend (see
	// resolveBackend in cmd/testproof); there is no separate Server field.
	Repo        string // defaults to $GITHUB_REPOSITORY
	GitTree     string // --tree, required (git tree SHA; claims are tree-keyed)
	Kind        string // --kind, required
	Command     string // --cmd, required
	Toolchain   string // optional toolchain fingerprint (§7.3)
	Egress      string // "blocked" (default) or "allowed" (§7.4)
	ExitCode    int    // --exit-code of the verified command
	SummaryJSON string // --summary-json: claims.Summary JSON
	Token       string // explicit bearer (local runs); else ambient OIDC exchange
	Audience    string // OIDC audience; defaults to oidc.DefaultAudience
	Backend     Attester
	Getenv      getenv
}

// RunAttest assembles a ClaimPayload from flags plus GitHub Actions env
// (§5) and submits it to the notary endpoint with the ambient OIDC bearer
// token (§3.3), printing the returned envelope and claim id. Attest is the
// agent-free job's command: it must only ever run in a job that executes no
// PR code and holds id-token: write (§3.1/§3.2).
func RunAttest(ctx context.Context, w io.Writer, errW io.Writer, opts AttestOptions) int {
	getenv := envGetter(opts.Getenv)
	repo := firstNonEmpty(opts.Repo, getenv("GITHUB_REPOSITORY"))
	gitTree := strings.TrimSpace(opts.GitTree)
	commit := getenv("GITHUB_SHA")
	runID := getenv("GITHUB_RUN_ID")
	workflowRef := getenv("GITHUB_WORKFLOW_REF")

	fail := func(format string, args ...any) int {
		fmt.Fprintf(errW, "testproof: attest failed: "+format+"\n", args...)
		return 1
	}

	if opts.Backend == nil {
		return fail("no proof-store backend configured")
	}
	if repo == "" {
		return fail("repo is required (pass --repo or set $GITHUB_REPOSITORY)")
	}
	if gitTree == "" {
		// Claims are keyed by the tree SHA (git rev-parse HEAD^{tree}); a
		// commit-SHA fallback would mint claims no tree-keyed verify matches.
		return fail("--tree is required (git tree SHA from git rev-parse HEAD^{tree})")
	}
	if strings.TrimSpace(opts.Kind) == "" {
		return fail("--kind is required")
	}
	if strings.TrimSpace(opts.Command) == "" {
		return fail("--cmd is required")
	}
	switch egress := firstNonEmpty(opts.Egress, "blocked"); egress {
	case "blocked", "allowed":
	default:
		return fail("--egress must be \"blocked\" or \"allowed\", got %q", opts.Egress)
	}
	var summary claims.Summary
	if raw := strings.TrimSpace(opts.SummaryJSON); raw != "" {
		if err := json.Unmarshal([]byte(raw), &summary); err != nil {
			return fail("--summary-json is not a valid Summary: %v", err)
		}
	}

	// $TESTPROOF_TOKEN keeps the bearer off argv (/proc/*/cmdline, shell
	// history) for local runs; --token still wins when both are set.
	token := firstNonEmpty(opts.Token, getenv("TESTPROOF_TOKEN"))
	if token == "" {
		resolved, err := ambientOIDCToken(ctx, getenv, opts.Audience)
		if err != nil {
			return fail("%v", err)
		}
		token = resolved
	}

	base := strings.TrimSpace(getenv("GITHUB_SERVER_URL"))
	if base == "" {
		base = defaultGitHubServerURL
	}
	runURL := ""
	if runID != "" {
		runURL = fmt.Sprintf("%s/%s/actions/runs/%s", strings.TrimRight(base, "/"), repo, runID)
	}

	payload := claims.ClaimPayload{
		Subject: claims.Subject{Repo: repo, GitTree: gitTree, Commit: commit},
		Claim: claims.Claim{
			// Trim on store so attest→verify matching is symmetric:
			// RunVerify/RunPending trim their lookup keys.
			Kind:        strings.TrimSpace(opts.Kind),
			Command:     opts.Command,
			CommandHash: CommandHash(opts.Command),
			Toolchain:   strings.TrimSpace(opts.Toolchain),
			Egress:      firstNonEmpty(opts.Egress, "blocked"),
			ExitCode:    opts.ExitCode,
			Summary:     summary,
		},
		Issuer:   claims.Issuer{WorkflowRef: workflowRef, RunID: runID, RunURL: runURL},
		IssuedAt: time.Now().UTC(),
	}
	if err := payload.Validate(); err != nil {
		return fail("assembled payload is invalid: %v", err)
	}

	result, err := opts.Backend.Attest(ctx, token, payload)
	if err != nil {
		return fail("%v", err)
	}
	if result.LeaseStatus == "failed" || (result.ID == 0 && result.Envelope == nil) {
		// The server recorded the submission as a failed-lease transition
		// (exit_code != 0) instead of storing a verified claim (§4).
		return fail("claim not stored: the notary recorded a %q lease transition (exit_code=%d)",
			result.LeaseStatus, opts.ExitCode)
	}

	envJSON, err := json.MarshalIndent(result.Envelope, "", "  ")
	if err != nil {
		return fail("marshal returned envelope: %v", err)
	}
	if result.SubjectDigest != "" {
		// github backend: the proof rides in an artifact attestation keyed on
		// the subject digest, not in the notary's claim table.
		if _, err := fmt.Fprintf(w, "attested subject=%s (GitHub artifact attestations)\n", result.SubjectDigest); err != nil {
			return fail("%v", err)
		}
	} else {
		if _, err := fmt.Fprintf(w, "attested claim id=%d lease_status=%s\n", result.ID, result.LeaseStatus); err != nil {
			return fail("%v", err)
		}
	}
	if _, err := fmt.Fprintln(w, string(envJSON)); err != nil {
		return fail("%v", err)
	}
	return 0
}

// ambientOIDCToken exchanges the runner's id-token request credentials for a
// signed OIDC JWT, per the GitHub Actions contract: GET
// $ACTIONS_ID_TOKEN_REQUEST_URL with Authorization: Bearer
// $ACTIONS_ID_TOKEN_REQUEST_TOKEN and the requested audience.
func ambientOIDCToken(ctx context.Context, getenv getenv, audience string) (string, error) {
	requestURL := strings.TrimSpace(getenv("ACTIONS_ID_TOKEN_REQUEST_URL"))
	requestToken := strings.TrimSpace(getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN"))
	if requestURL == "" || requestToken == "" {
		return "", errors.New("no ambient OIDC token: run inside GitHub Actions with id-token: write, or pass --token / set $TESTPROOF_TOKEN for local runs")
	}
	if strings.TrimSpace(audience) == "" {
		audience = oidc.DefaultAudience
	}
	if !strings.Contains(requestURL, "audience=") {
		sep := "?"
		if strings.Contains(requestURL, "?") {
			sep = "&"
		}
		requestURL += sep + "audience=" + url.QueryEscape(audience)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		return "", fmt.Errorf("build id-token request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+requestToken)
	req.Header.Set("Accept", "application/json")
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return "", fmt.Errorf("request ambient OIDC token: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return "", fmt.Errorf("read id-token response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("id-token request failed with status %d: %s", resp.StatusCode, excerpt(body))
	}
	var parsed struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", fmt.Errorf("id-token response is not valid JSON: %w", err)
	}
	if strings.TrimSpace(parsed.Value) == "" {
		return "", errors.New("id-token response carried no token value")
	}
	return parsed.Value, nil
}

// ---------- pending ----------

// PendingOptions configures RunPending.
type PendingOptions struct {
	// The server URL is resolved by the caller into Backend (see
	// resolveBackend in cmd/testproof); there is no separate Server field.
	Repo      string // defaults to $GITHUB_REPOSITORY
	GitTree   string // --tree, required
	Kind      string // optional filter
	Toolchain string // optional filter
	JSON      bool
	Backend   Backend
	Getenv    getenv
}

// RunPending prints the active single-flight leases (§4) for a tree — state,
// run_url, and lease_expires_at — from GET /v1/claims. Exit 0 on success
// (including an empty list) and 1 on any store error.
func RunPending(ctx context.Context, w io.Writer, errW io.Writer, opts PendingOptions) int {
	getenv := envGetter(opts.Getenv)
	repo := firstNonEmpty(opts.Repo, getenv("GITHUB_REPOSITORY"))
	// Trim lookup-key values the way the server trims its query params.
	gitTree := strings.TrimSpace(opts.GitTree)
	kind := strings.TrimSpace(opts.Kind)
	toolchain := strings.TrimSpace(opts.Toolchain)

	fail := func(format string, args ...any) int {
		fmt.Fprintf(errW, "testproof: pending failed: "+format+"\n", args...)
		return 1
	}

	if opts.Backend == nil {
		return fail("no proof-store backend configured")
	}
	if repo == "" {
		return fail("repo is required (pass --repo or set $GITHUB_REPOSITORY)")
	}
	if gitTree == "" {
		return fail("--tree is required")
	}

	res, err := opts.Backend.Lookup(ctx, Query{
		Repo:      repo,
		GitTree:   gitTree,
		Kind:      kind,
		Toolchain: toolchain,
	})
	if err != nil {
		return fail("%v", err)
	}

	if opts.JSON {
		enc := json.NewEncoder(w)
		if len(res.Pending) == 0 {
			enc.Encode(map[string]any{"pending": []PendingLease{}}) //nolint:errcheck
			return 0
		}
		if err := enc.Encode(map[string]any{"pending": res.Pending}); err != nil {
			return fail("write JSON: %v", err)
		}
		return 0
	}

	if len(res.Pending) == 0 {
		fmt.Fprintf(w, "no pending leases for tree %s\n", gitTree)
		return 0
	}
	for _, lease := range res.Pending {
		// Check-Run-derived leases (github backend §4 mapping) carry no
		// kind/command_hash and no lease expiry, so zero fields are omitted
		// instead of printing zero values (lease_expires_at=0001-...).
		fields := []string{lease.Status}
		if lease.Kind != "" {
			fields = append(fields, "kind="+lease.Kind)
		}
		if lease.CommandHash != "" {
			fields = append(fields, "command_hash="+lease.CommandHash)
		}
		fields = append(fields, "toolchain="+orDash(lease.Toolchain))
		fields = append(fields, "run_url="+orDash(lease.RunURL))
		if lease.LeaseExpiresAt.IsZero() {
			fields = append(fields, "lease_expires_at=-")
		} else {
			fields = append(fields, "lease_expires_at="+lease.LeaseExpiresAt.UTC().Format(time.RFC3339))
		}
		fmt.Fprintln(w, strings.Join(fields, "\t"))
	}
	return 0
}
