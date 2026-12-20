package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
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
)

// The `github` backend (design note §5/§7.8) is the zero-infra path for
// standalone users and public repos / GitHub Enterprise Cloud: proofs live in
// GitHub Artifact Attestations (minted through the attestations API with the
// ambient GitHub Actions OIDC identity, verifiable downstream with
// `gh attestation verify` against GitHub's trusted Sigstore roots), and
// in-flight single-flight detection (§4) rides the Check Runs API instead of
// the notary's lease table.

const (
	// defaultGitHubAPIURL is the GitHub REST API base; GitHub Enterprise
	// overrides it with $GITHUB_API_URL.
	defaultGitHubAPIURL = "https://api.github.com"
	// defaultCheckFilter is the default check-run name filter: only check
	// runs whose name contains this substring (case-insensitive) count as
	// attestation runs for single-flight purposes, so unrelated CI checks
	// never masquerade as in-flight proofs.
	defaultCheckFilter = "testproof"
	// subjectNamespace namespaces the attestation subject digest so a
	// test-proof subject can never collide with an artifact digest minted
	// by some other tool for the same content.
	subjectNamespace = "agentrunner-testproof:v1:"
	// defaultGitHubClaimTTL is the default claim lifetime stamped onto
	// github-backend attestations (§2: a short TTL bounds staleness from
	// rolling runner images / toolchains). GitHub attestations have no
	// notary assigning a server-side TTL the way the http backend does, so
	// the backend stamps expires_at = issued_at + this TTL at mint time
	// (override with --expires-in / $TESTPROOF_GITHUB_CLAIM_TTL).
	defaultGitHubClaimTTL = 24 * time.Hour
)

// SubjectDigest returns the canonical "sha256:<hex>" attestation subject
// digest for a git tree: sha256("agentrunner-testproof:v1:" + tree SHA). The
// namespace keeps test-proof subjects from colliding with digests minted by
// other attestation producers for the same content.
func SubjectDigest(gitTree string) string {
	sum := sha256.Sum256([]byte(subjectNamespace + strings.TrimSpace(gitTree)))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// subjectDigestHex returns the bare hex digest used in the REST API path.
func subjectDigestHex(gitTree string) string {
	return strings.TrimPrefix(SubjectDigest(gitTree), "sha256:")
}

// GitHubOptions configures NewGitHubBackend.
type GitHubOptions struct {
	// Repo is "owner/name" (e.g. from $GITHUB_REPOSITORY or --repo).
	Repo string
	// Token authenticates Check Run reads and attestation listings
	// ($GITHUB_TOKEN / $GH_TOKEN). Attestations are keyed on the ambient
	// OIDC identity passed per-call to Attest.
	Token string
	// APIURL overrides the REST API base ($GITHUB_API_URL for GHEC;
	// defaults to https://api.github.com).
	APIURL string
	// Ref is the commit SHA queried for in-flight Check Runs
	// ($GITHUB_SHA); empty disables the Check Run single-flight probe.
	Ref string
	// CheckFilters restricts Check Runs to those whose name contains one of
	// these substrings (case-insensitive); empty defaults to ["testproof"].
	CheckFilters []string
	// BundleVerifier cryptographically verifies Sigstore bundles before
	// their predicate payloads are trusted; nil (the default) fails closed
	// — every attestation candidate is treated as unverified until
	// verification is implemented (see BundleVerifier).
	BundleVerifier BundleVerifier
	// ExpiresIn overrides the github-backend claim TTL stamped onto
	// expires_at at mint time; values <= 0 use defaultGitHubClaimTTL.
	ExpiresIn time.Duration
	// Client is the HTTP client; nil uses a default with per-request timeout.
	Client *http.Client
}

// GitHubBackend talks to the GitHub REST API: Artifact Attestations for
// proofs, Check Runs for in-flight detection (§4 backend mapping).
type GitHubBackend struct {
	baseURL      string
	owner, repo  string
	token        string
	ref          string
	checkFilters []string
	client       *http.Client
	// bundleVerifier verifies Sigstore bundles before their predicates are
	// trusted; nil means no verifier is configured (fail closed).
	bundleVerifier BundleVerifier
	// expiresIn is the github-backend claim TTL stamped onto expires_at at
	// mint time (always > 0).
	expiresIn time.Duration
}

// NewGitHubBackend validates options and applies defaults, writing the
// plaintext-HTTP security warning (if any) to os.Stderr (see
// NewGitHubBackendWithWarn).
func NewGitHubBackend(opts GitHubOptions) (*GitHubBackend, error) {
	return NewGitHubBackendWithWarn(opts, os.Stderr)
}

// NewGitHubBackendWithWarn behaves like NewGitHubBackend, writing the
// plaintext-HTTP warning to warn instead of os.Stderr (a nil warn suppresses
// it). Attestation listings and Check Run state ride the same unauthenticated
// channel as $GITHUB_API_URL, so over plain http to a non-loopback host an
// on-path attacker can forge attestation candidates and arbitrary in-flight
// Check Run leases and steer verify (§3 invariant 4). Loopback http (local
// dev, GHE on localhost) is not warned about.
func NewGitHubBackendWithWarn(opts GitHubOptions, warn io.Writer) (*GitHubBackend, error) {
	opts.Repo = strings.TrimSpace(opts.Repo)
	owner, name, ok := strings.Cut(opts.Repo, "/")
	if !ok || owner == "" || name == "" || strings.Contains(name, "/") {
		return nil, fmt.Errorf("repo %q must be \"owner/name\" (pass --repo or set $GITHUB_REPOSITORY)", opts.Repo)
	}
	apiURL := strings.TrimSpace(opts.APIURL)
	if apiURL == "" {
		apiURL = defaultGitHubAPIURL
	}
	u, err := url.Parse(apiURL)
	if err != nil {
		return nil, fmt.Errorf("parse GitHub API URL %q: %w", apiURL, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("GitHub API URL %q must be an absolute http(s) URL", apiURL)
	}
	if warn != nil && u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
		fmt.Fprintf(warn, "testproof: WARNING: GitHub API URL %q is plain http:// on a non-loopback host: attestation listings and Check Run state ride this same unauthenticated channel, so an on-path attacker can forge attestation candidates and arbitrary in-flight leases and steer verify (§3 invariant 4). Use https:// — plain http is only safe on loopback or a fully trusted network.\n", apiURL)
	}
	filters := make([]string, 0, len(opts.CheckFilters))
	for _, f := range opts.CheckFilters {
		if s := strings.TrimSpace(f); s != "" {
			filters = append(filters, s)
		}
	}
	if len(filters) == 0 {
		filters = []string{defaultCheckFilter}
	}
	if opts.Client == nil {
		opts.Client = &http.Client{Timeout: 15 * time.Second}
	}
	expiresIn := opts.ExpiresIn
	if expiresIn <= 0 {
		expiresIn = defaultGitHubClaimTTL
	}
	return &GitHubBackend{
		baseURL:        strings.TrimRight(apiURL, "/"),
		owner:          owner,
		repo:           name,
		token:          strings.TrimSpace(opts.Token),
		ref:            strings.TrimSpace(opts.Ref),
		checkFilters:   filters,
		client:         opts.Client,
		bundleVerifier: opts.BundleVerifier,
		expiresIn:      expiresIn,
	}, nil
}

// NewGitHubBackendFromEnv builds the github backend from ambient environment
// variables: repo comes from the caller (already resolved from --repo /
// $GITHUB_REPOSITORY), and $GITHUB_TOKEN / $GH_TOKEN, $GITHUB_API_URL, and
// $GITHUB_SHA fill in the rest. expiresIn overrides the default claim TTL
// when positive. A nil getenv uses os.Getenv.
func NewGitHubBackendFromEnv(repo string, expiresIn time.Duration, getenv func(string) string) (*GitHubBackend, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	token := firstNonEmpty(getenv("GITHUB_TOKEN"), getenv("GH_TOKEN"))
	return NewGitHubBackend(GitHubOptions{
		Repo:      repo,
		Token:     token,
		APIURL:    getenv("GITHUB_API_URL"),
		Ref:       getenv("GITHUB_SHA"),
		ExpiresIn: expiresIn,
	})
}

// BundleVerifier cryptographically verifies a base64 Sigstore bundle returned
// by the attestations API before its predicate payload is trusted (design
// note §3 invariant 4 / §7.8): the implementation must validate the DSSE
// signature, the Fulcio certificate identity/issuer (which workflow/job
// minted the attestation), and the Rekor tlog entry against GitHub's trusted
// Sigstore roots. VerifyBundle must return nil only after a real
// cryptographic check — a no-op verifier would re-open the forgery hole this
// gate exists to close.
type BundleVerifier interface {
	VerifyBundle(ctx context.Context, bundleB64 string) error
}

// PayloadSource is a Backend whose LookupPayloads returns decoded candidate
// payloads plus in-flight Check Runs mapped to pending leases (§7.8). The
// github backend establishes provenance itself: candidates ride inside
// attestations minted through the authenticated attestations API, and
// LookupPayloads only returns payloads whose Sigstore bundles passed
// cryptographic verification by the backend's configured BundleVerifier —
// with no verifier configured, every candidate is unverified and dropped
// (fail closed), so exit 0 (skip CI) can never rest on unauthenticated
// attestations-listing JSON.
type PayloadSource interface {
	Backend
	// LookupPayloads returns decoded candidate payloads for the key plus any
	// in-flight Check Runs mapped to pending leases (§4).
	LookupPayloads(ctx context.Context, q Query) ([]claims.ClaimPayload, []PendingLease, error)
}

func (b *GitHubBackend) repoPath() string {
	return b.baseURL + "/repos/" + b.owner + "/" + b.repo
}

func (b *GitHubBackend) do(ctx context.Context, method, endpoint string, body []byte, bearer string) ([]byte, int, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, rdr)
	if err != nil {
		return nil, 0, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if bearer == "" {
		bearer = b.token
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("%s %s: %w", method, endpoint, err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("%s %s: read response: %w", method, endpoint, err)
	}
	return respBody, resp.StatusCode, nil
}

// attestationsEndpoint is the artifact-attestation collection for the
// subject digest (§5 github backend): POST mints, GET lists.
func (b *GitHubBackend) attestationsEndpoint(gitTree string) string {
	return b.repoPath() + "/attestations/" + subjectDigestHex(gitTree)
}

// ---------- attest ----------

// attestRequest is the attestations API create body: the §2 ClaimPayload
// rides verbatim as the predicate, so DSSE-style verification via
// `gh attestation verify` works against GitHub's trusted Sigstore roots.
type attestRequest struct {
	PredicateType string `json:"predicate_type"`
	Predicate     string `json:"predicate"` // base64(ClaimPayload JSON)
}

// Attest mints the proof through GitHub's attestations path
// (POST /repos/{owner}/{repo}/attestations/{sha256_subject}) with the token
// supplied by RunAttest (the ambient GitHub Actions OIDC bearer), and returns
// the stored attestation's DSSE envelope (extracted from the returned
// Sigstore bundle when present) for display.
func (b *GitHubBackend) Attest(ctx context.Context, token string, payload claims.ClaimPayload) (*AttestResult, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, errors.New("attest requires an ambient GitHub Actions OIDC token (id-token: write), $TESTPROOF_TOKEN, or --token")
	}
	// GitHub attestations have no notary assigning a server-side TTL the way
	// the http backend does, so a zero expires_at would keep the proof valid
	// forever — silently dropping the §2 short-TTL bound on runner-image /
	// toolchain drift. Stamp issued_at + the configured claim TTL at mint
	// time so RunVerify's TTL gate can never be bypassed by a zero value.
	if payload.ExpiresAt.IsZero() {
		issuedAt := payload.IssuedAt
		if issuedAt.IsZero() {
			issuedAt = time.Now().UTC()
		}
		payload.ExpiresAt = issuedAt.Add(b.expiresIn)
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal claim payload: %w", err)
	}
	reqBody, err := json.Marshal(attestRequest{
		PredicateType: claims.PayloadType,
		Predicate:     base64.StdEncoding.EncodeToString(body),
	})
	if err != nil {
		return nil, fmt.Errorf("marshal attestation request: %w", err)
	}
	// The bearer is the ambient OIDC identity supplied by RunAttest, not the
	// backend's read token.
	endpoint := b.attestationsEndpoint(payload.Subject.GitTree)
	respBody, status, err := b.do(ctx, http.MethodPost, endpoint, reqBody, token)
	if err != nil {
		return nil, err
	}
	if status != http.StatusCreated && status != http.StatusOK {
		return nil, fmt.Errorf("POST %s: unexpected status %d: %s", endpoint, status, excerpt(respBody))
	}
	var resp struct {
		Bundle string `json:"bundle"`
	}
	_ = json.Unmarshal(respBody, &resp) // best-effort; tolerate a missing bundle
	env := claims.Envelope{
		PayloadType: claims.PayloadType,
		Payload:     base64.StdEncoding.EncodeToString(body),
	}
	if _, perr := predicateFromBundle(resp.Bundle); perr == nil {
		// Prefer the envelope GitHub actually sealed into the bundle.
		env = envelopeFromBundle(resp.Bundle)
	}
	return &AttestResult{
		Envelope:      &env,
		SubjectDigest: SubjectDigest(payload.Subject.GitTree),
	}, nil
}

// ---------- lookup ----------

// Lookup implements the Backend contract for the github backend: claim
// payloads come from LookupPayloads (verify path); the Claims field is left
// empty here and Pending carries the in-flight Check Runs (§4 mapping) used
// by `testproof pending` and the verify wait loop.
func (b *GitHubBackend) Lookup(ctx context.Context, q Query) (LookupResult, error) {
	pending, err := b.pendingCheckRuns(ctx)
	if err != nil {
		return LookupResult{}, err
	}
	return LookupResult{Pending: pending}, nil
}

// LookupPayloads implements the PayloadSource contract: candidate payloads
// are decoded from the attestations minted for the lookup key's subject
// digest — but only after each Sigstore bundle passes cryptographic
// verification by the configured BundleVerifier (fail closed without one) —
// and in-flight Check Runs map to pending leases.
func (b *GitHubBackend) LookupPayloads(ctx context.Context, q Query) ([]claims.ClaimPayload, []PendingLease, error) {
	payloads, err := b.verifiedAttestationPayloads(ctx, q.GitTree)
	if err != nil {
		return nil, nil, err
	}
	// Check Runs are a best-effort single-flight hint: a failed probe must
	// not discard attestations that were fetched successfully (fail open).
	pending, err := b.pendingCheckRuns(ctx)
	if err != nil {
		pending = nil
	}
	return payloads, pending, nil
}

// verifiedAttestationPayloads lists attestations for the subject digest and
// returns the predicate payloads of every bundle that passes cryptographic
// verification. Attestation rows are untrusted storage (design note §3
// invariant 4): an entry is dropped — never trusted — unless its Sigstore
// bundle verifies via the configured BundleVerifier, and entries carrying no
// bundle at all are unverifiable. With no verifier configured every
// candidate is unverified (fail closed), so verify reads as a clean miss
// until bundle verification lands. A 404 (no attestations yet) is a clean
// empty result, not an error.
func (b *GitHubBackend) verifiedAttestationPayloads(ctx context.Context, gitTree string) ([]claims.ClaimPayload, error) {
	endpoint := b.attestationsEndpoint(gitTree)
	respBody, status, err := b.do(ctx, http.MethodGet, endpoint, nil, "")
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound {
		return nil, nil
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("GET %s: unexpected status %d: %s", endpoint, status, excerpt(respBody))
	}
	var items []struct {
		Bundle    string `json:"bundle"`
		Predicate string `json:"predicate"`
	}
	if err := json.Unmarshal(respBody, &items); err != nil {
		return nil, fmt.Errorf("GET %s: response is not valid JSON: %w", endpoint, err)
	}
	var out []claims.ClaimPayload
	for _, item := range items {
		bundle := strings.TrimSpace(item.Bundle)
		if bundle == "" {
			// Listing rows without a Sigstore bundle carry nothing to verify:
			// skip, never trust.
			continue
		}
		if err := b.verifyBundle(ctx, bundle); err != nil {
			continue // unverified bundle: skip, never trust
		}
		payloads, err := predicateFromBundle(bundle)
		if err != nil {
			continue // undecodable attestation entry: skip, never trust
		}
		out = append(out, payloads...)
	}
	return out, nil
}

// verifyBundle cryptographically verifies one Sigstore bundle against the
// configured BundleVerifier. Full Sigstore verification against GitHub's
// trusted roots (go-sigstore, or `gh attestation verify` with the expected
// certificate identity / job_workflow_ref) is not wired in yet, so no
// production verifier ships with the backend: with none configured every
// candidate fails closed here rather than being trusted on unauthenticated
// attestations-listing JSON.
func (b *GitHubBackend) verifyBundle(ctx context.Context, bundleB64 string) error {
	if b.bundleVerifier == nil {
		return errors.New("no Sigstore bundle verifier configured: github-backend attestation candidates are unverified (fail closed) until bundle verification is implemented")
	}
	return b.bundleVerifier.VerifyBundle(ctx, bundleB64)
}

// bundleEnvelope mirrors the DSSE envelope shape carried inside a Sigstore
// bundle (top-level `dsseEnvelope` or per transparency-log entry).
type bundleEnvelope struct {
	PayloadType string             `json:"payloadType"`
	Payload     string             `json:"payload"`
	Signatures  []claims.Signature `json:"signatures"`
}

type sigstoreBundle struct {
	DsseEnvelope *bundleEnvelope `json:"dsseEnvelope"`
	TlogEntries  []struct {
		DsseEnvelope *bundleEnvelope `json:"dsseEnvelope"`
	} `json:"tlogEntries"`
}

// bundleEnvelopes returns every DSSE envelope carried in a base64 Sigstore
// bundle, in verification order.
func bundleEnvelopes(bundleB64 string) ([]bundleEnvelope, error) {
	raw, err := base64.StdEncoding.DecodeString(bundleB64)
	if err != nil {
		return nil, fmt.Errorf("bundle is not valid base64: %w", err)
	}
	var b sigstoreBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, fmt.Errorf("bundle is not valid JSON: %w", err)
	}
	var out []bundleEnvelope
	if b.DsseEnvelope != nil {
		out = append(out, *b.DsseEnvelope)
	}
	for _, e := range b.TlogEntries {
		if e.DsseEnvelope != nil {
			out = append(out, *e.DsseEnvelope)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("bundle carries no DSSE envelope")
	}
	return out, nil
}

// unwrapPredicate decodes one DSSE envelope payload, unwrapping an in-toto
// statement's `predicate` field when present so both the statement form and
// the bare ClaimPayload form decode.
func unwrapPredicate(payloadB64 string) (claims.ClaimPayload, bool) {
	raw, err := base64.StdEncoding.DecodeString(payloadB64)
	if err != nil {
		return claims.ClaimPayload{}, false
	}
	var wrapped struct {
		Predicate json.RawMessage `json:"predicate"`
	}
	if err := json.Unmarshal(raw, &wrapped); err == nil && len(wrapped.Predicate) > 0 {
		raw = wrapped.Predicate
	}
	var p claims.ClaimPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return claims.ClaimPayload{}, false
	}
	if p.Validate() != nil {
		return claims.ClaimPayload{}, false
	}
	return p, true
}

// predicateFromBundle extracts every valid ClaimPayload predicate carried in
// a Sigstore bundle.
func predicateFromBundle(bundleB64 string) ([]claims.ClaimPayload, error) {
	envs, err := bundleEnvelopes(bundleB64)
	if err != nil {
		return nil, err
	}
	var out []claims.ClaimPayload
	for _, env := range envs {
		if p, ok := unwrapPredicate(env.Payload); ok {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("bundle carries no decodable claim predicate")
	}
	return out, nil
}

// envelopeFromBundle returns the first DSSE envelope of the bundle (used for
// attestation display), falling back to a predicate-only envelope.
func envelopeFromBundle(bundleB64 string) claims.Envelope {
	envs, err := bundleEnvelopes(bundleB64)
	if err != nil || len(envs) == 0 {
		return claims.Envelope{PayloadType: claims.PayloadType}
	}
	first := envs[0]
	return claims.Envelope{
		PayloadType: first.PayloadType,
		Payload:     first.Payload,
		Signatures:  first.Signatures,
	}
}

// ---------- in-flight detection via Check Runs (§4 backend mapping) ----------

// checkRun is the subset of the Check Runs API response the single-flight
// probe consumes.
type checkRun struct {
	Name       string `json:"name"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
	HTMLURL    string `json:"html_url"`
}

// pendingCheckRuns maps queued/in_progress Check Runs of the attesting
// workflow to pending leases (§4): a live run means verification is in
// flight, so consumers poll (--wait) instead of duplicating the suite.
func (b *GitHubBackend) pendingCheckRuns(ctx context.Context) ([]PendingLease, error) {
	if b.ref == "" {
		return nil, nil
	}
	endpoint := fmt.Sprintf("%s/commits/%s/check-runs", b.repoPath(), url.PathEscape(b.ref))
	respBody, status, err := b.do(ctx, http.MethodGet, endpoint, nil, "")
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound {
		return nil, nil
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("GET %s: unexpected status %d: %s", endpoint, status, excerpt(respBody))
	}
	var parsed struct {
		CheckRuns []checkRun `json:"check_runs"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return nil, fmt.Errorf("GET %s: response is not valid JSON: %w", endpoint, err)
	}
	var pending []PendingLease
	for _, cr := range parsed.CheckRuns {
		if !b.matchesCheckFilter(cr.Name) {
			continue
		}
		switch cr.Status {
		case "queued", "in_progress", "waiting":
			pending = append(pending, PendingLease{
				Repo:   b.owner + "/" + b.repo,
				Status: "pending",
				RunURL: cr.HTMLURL,
			})
		}
	}
	return pending, nil
}

// matchesCheckFilter reports whether a check-run name belongs to the
// attesting workflow (case-insensitive substring match against the
// configured filters).
func (b *GitHubBackend) matchesCheckFilter(name string) bool {
	lower := strings.ToLower(name)
	for _, f := range b.checkFilters {
		if strings.Contains(lower, strings.ToLower(f)) {
			return true
		}
	}
	return false
}
