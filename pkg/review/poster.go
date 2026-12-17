package review

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"strconv"
	"strings"
	"time"
)

const (
	OutputStdout           = "stdout"
	OutputPRReview         = "pr-review"
	OutputComment          = "comment"
	OutputIssueComment     = "issue-comment"
	OutputReleaseDraft     = "release-draft"
	OutputDeploymentStatus = "deployment-status"
	OutputBranchCommit     = "branch-commit"
	OutputRevertPR         = "revert-pr"
	OutputSuggest          = "suggest"
)

// ErrOutputNotImplemented marks planned output publishers that are not yet implemented.
var ErrOutputNotImplemented = errors.New("output mode not yet implemented")

// ErrBlocked marks a write-branch run refused by a safety guardrail (forbidden
// path, protected target branch, pre-run dirty-worktree guard, force-with-lease
// without baseRef, NOOP reported with a dirty worktree). The runner classifies
// write-run failures wrapping ErrBlocked as the BLOCKED run status; every other
// write-run failure is FAILED.
var ErrBlocked = errors.New("run blocked by safety guardrail")

// reviewPostMaxAttempts is the total number of attempts (including the first)
// for the broker-mode PR review POST: a transient upstream 5xx
// (BrokerError.Retryable) is retried so a blip in gh-broker/api.github.com
// never discards a completed review at the last step (issue #406). Mirrors
// the defaultMaxTransportRetries convention: package-level, not config
// surface.
const reviewPostMaxAttempts = 3

// reviewPostRetryBackoff is the base backoff between review-POST retry
// attempts (linear: attempt N waits N × backoff). Mirrors defaultRetryBackoff;
// a package-level var (not config surface) so tests can shorten it.
var reviewPostRetryBackoff = defaultRetryBackoff

// reviewPostProbeMaxPages bounds how many full review-page reads the de-dup
// probe follows before concluding a review did not land: the reviews list is
// oldest-first, so a just-landed review (the newest) sits on the last page,
// and following page= until a short/empty page is the only complete fix
// short of a GraphQL probe. 10 pages × reviewPageCommentSize (100) covers
// 1,000 prior reviews; beyond that the probe fails open (logs a warning and
// lets the retry proceed).
const reviewPostProbeMaxPages = 10

// CheckOutputSupport validates whether req.Output is currently implemented.
// Planned future outputs wrap ErrOutputNotImplemented so callers can surface HTTP 501.
func CheckOutputSupport(output string) error {
	switch output {
	case "", OutputStdout, OutputPRReview, OutputComment, OutputIssueComment, OutputReleaseDraft, OutputSuggest, OutputBranchCommit, OutputRevertPR:
		return nil
	case OutputDeploymentStatus:
		return fmt.Errorf("%w: %q", ErrOutputNotImplemented, output)
	default:
		return fmt.Errorf("unsupported output mode %q", output)
	}
}

// IsWriteOutput reports whether output mutates branches or opens PRs/reverts.
func IsWriteOutput(output string) bool {
	return output == OutputBranchCommit || output == OutputRevertPR
}

// Poster publishes a completed review back to GitHub.
type Poster interface {
	PostReview(ctx context.Context, req Request, res *Result) error
}

// GhPoster posts PR/issue reviews or comments via the `gh` CLI using the token
// minted by the github-auth sidecar.
type GhPoster struct {
	TokenFile string
	GHBin     string
	// Broker is the EGR-15b (issue #352) in-pod gh-broker client. When set,
	// agentrunnerd talks to the broker over plain-HTTP loopback instead of
	// the gh CLI + token file: TokenFile is unused (the agent container has
	// no gh-token mount in broker-on renders), and every posting path rides
	// the broker's allowlisted endpoints. Nil = legacy broker-off behavior.
	Broker *GHBrokerClient
	// Redactor scrubs configured secret values and common secret formats from
	// every GitHub-posted body. Immutable after construction (agentrunnerd
	// shares one poster across concurrent requests); nil falls back to
	// pattern-only redaction.
	Redactor *SecretRedactor
	// ProtectedBranches overrides DefaultProtectedBranches (main, master, HEAD) when non-nil;
	// an explicit empty slice disables the local branch-name denylist while keeping ref-syntax validation.
	ProtectedBranches []string
}

// redactBody applies the poster's secret redactor to a final outbound body.
// Nil-safe: a poster without a configured redactor still gets pattern-only
// redaction (fail open, never fails the run).
func (p *GhPoster) redactBody(body string) string {
	if p == nil {
		return body
	}
	return p.Redactor.Redact(body)
}

// PostReview submits the structured Result to GitHub as a PR review or comment.
func (p *GhPoster) PostReview(ctx context.Context, req Request, res *Result) error {
	if req.Output == "" || req.Output == OutputStdout {
		return nil
	}
	if err := CheckOutputSupport(req.Output); err != nil {
		return err
	}
	// Fail-only posting: suppress publishing for clean APPROVE verdicts (no
	// comments meeting req.FailOn) so an audit-style caller never posts an
	// approval review (which would re-trigger automerge). If a caller sets
	// PostOnFail and an APPROVE verdict still carries failing comments, coerce
	// the posted verdict to REQUEST_CHANGES/COMMENT so an audit veto never posts
	// event=APPROVE. Write outputs (branch-commit, revert-pr) are exempt: they
	// mutate branches, so an approved run must still commit and push.
	if req.PostOnFail && !IsWriteOutput(req.Output) && res != nil && strings.EqualFold(strings.TrimSpace(res.Verdict), "APPROVE") {
		if !res.ShouldFail(req.FailOn) {
			return nil
		}
		coerced := *res
		if res.ShouldFail("error") {
			coerced.Verdict = "REQUEST_CHANGES"
		} else {
			coerced.Verdict = "COMMENT"
		}
		res = &coerced
	}
	if req.Repo == "" {
		return fmt.Errorf("repo is required to post output %q", req.Output)
	}

	ghBin := p.GHBin
	if ghBin == "" {
		ghBin = "gh"
	}

	// EGR-15b: broker mode carries no client-side token — the broker reads
	// the minted token inside github-auth and injects it upstream-only.
	var token string
	if !p.brokerEnabled() {
		tok, err := p.readToken()
		if err != nil {
			return err
		}
		token = tok
	}

	switch req.Output {
	case OutputBranchCommit, OutputRevertPR:
		return p.postBranchCommit(ctx, ghBin, token, req, res)
	case OutputReleaseDraft:
		return p.postReleaseDraft(ctx, ghBin, token, req, res)
	case OutputIssueComment:
		issueNum := req.IssueNumber
		if issueNum <= 0 {
			issueNum = req.PRNumber
		}
		if issueNum <= 0 {
			return fmt.Errorf("issueNumber is required to post output %q", req.Output)
		}
		issueBody := appendSessionFooter(p.redactBody(SanitizeOutboundMarkdown(formatReviewMarkdown(res))), req.SessionID)
		if p.brokerEnabled() {
			payload, merr := json.Marshal(map[string]any{"body": issueBody})
			if merr != nil {
				return merr
			}
			_, err := p.Broker.REST(ctx, "POST", fmt.Sprintf("repos/%s/issues/%d/comments", req.Repo, issueNum), payload)
			return err
		}
		args := []string{"issue", "comment", strconv.Itoa(issueNum), "--repo", req.Repo, "--body", issueBody}
		_, err := runGH(ctx, ghBin, token, args, nil)
		return err
	case OutputComment:
		if req.PRNumber <= 0 {
			return fmt.Errorf("repo and prNumber are required to post output %q", req.Output)
		}
		commentBody := appendSessionFooter(p.redactBody(SanitizeOutboundMarkdown(formatReviewMarkdown(res))), req.SessionID)
		if p.brokerEnabled() {
			payload, merr := json.Marshal(map[string]any{"body": commentBody})
			if merr != nil {
				return merr
			}
			_, err := p.Broker.REST(ctx, "POST", fmt.Sprintf("repos/%s/issues/%d/comments", req.Repo, req.PRNumber), payload)
			return err
		}
		args := []string{"pr", "comment", strconv.Itoa(req.PRNumber), "--repo", req.Repo, "--body", commentBody}
		_, err := runGH(ctx, ghBin, token, args, nil)
		return err
	case OutputPRReview, OutputSuggest:
		if req.PRNumber <= 0 {
			return fmt.Errorf("repo and prNumber are required to post output %q", req.Output)
		}
		validLines := loadPRDiffLines(ctx, req.Workspace, req.BaseRef)
		inline, offDiff := partitionComments(res.Comments, validLines)
		inlineGH := toGitHubComments(inline, p.Redactor)

		payload, err := json.Marshal(map[string]any{
			"event":    mapEvent(res.Verdict),
			"body":     appendSessionFooter(p.redactBody(SanitizeOutboundMarkdown(formatPRReviewBody(res, inline, offDiff))), req.SessionID),
			"comments": inlineGH,
		})
		if err != nil {
			return err
		}

		if p.brokerEnabled() {
			reviewsPath := fmt.Sprintf("repos/%s/pulls/%d/reviews", req.Repo, req.PRNumber)
			logOut := req.LogOut
			if logOut == nil {
				logOut = os.Stderr
			}
			// Issue #406: retry transient 5xx so a completed review is not
			// discarded on a broker/api.github.com blip.
			out, err := postBrokerReviewsWithRetry(ctx, p.Broker, reviewsPath, payload, req.SessionID, logOut)
			// Classify the 422 via the typed BrokerError.StatusCode rather than
			// substring-matching the error text (issue #410; see
			// isBrokerHTTP422).
			if err != nil && len(inlineGH) > 0 && isBrokerHTTP422(err, out) {
				fallbackPayload, merr := json.Marshal(map[string]any{
					"event":    mapEvent(res.Verdict),
					"body":     appendSessionFooter(p.redactBody(SanitizeOutboundMarkdown(formatReviewMarkdown(res))), req.SessionID),
					"comments": []map[string]any{},
				})
				if merr != nil {
					return merr
				}
				_, err = postBrokerReviewsWithRetry(ctx, p.Broker, reviewsPath, fallbackPayload, req.SessionID, logOut)
			}
			if err != nil {
				return err
			}
			p.resolvePriorThreads(ctx, p.Broker, req, res)
			return nil
		}

		args := []string{
			"api",
			fmt.Sprintf("repos/%s/pulls/%d/reviews", req.Repo, req.PRNumber),
			"--method", "POST",
			"--input", "-",
		}
		out, err := runGH(ctx, ghBin, token, args, payload)
		if err != nil && len(inlineGH) > 0 && isHTTP422(out) {
			fallbackPayload, merr := json.Marshal(map[string]any{
				"event":    mapEvent(res.Verdict),
				"body":     appendSessionFooter(p.redactBody(SanitizeOutboundMarkdown(formatReviewMarkdown(res))), req.SessionID),
				"comments": []map[string]any{},
			})
			if merr != nil {
				return merr
			}
			_, err = runGH(ctx, ghBin, token, args, fallbackPayload)
		}
		if err != nil {
			return err
		}
		p.resolvePriorThreads(ctx, ghCLIAPI{ghBin: ghBin, token: token}, req, res)
		return nil
	default:
		return fmt.Errorf("unsupported output mode %q", req.Output)
	}
}

// postBrokerReviewsWithRetry POSTs a PR review payload via the broker, retrying
// transient upstream 5xx failures (HTTP 500/502/503, classified via
// BrokerError.StatusCode rather than string matching) up to
// reviewPostMaxAttempts total attempts with linear backoff off
// reviewPostRetryBackoff, so a broker/api.github.com blip never discards a
// completed review at the last step (issue #406). Because a 5xx can follow a
// write that actually landed upstream, the probe runs before each retry and
// also before the final failure return: each probe GETs the reviews list for
// the run's session footer (reviewPostAlreadyLanded) and returns success
// instead of the error if the review is already there. 4xx errors
// (including the 422 the caller handles via its inline-comment-drop fallback)
// and transport-level failures are never retried by status: they are returned
// as-is, exactly as a single REST call would.
func postBrokerReviewsWithRetry(ctx context.Context, c *GHBrokerClient, reviewsPath string, payload []byte, sessionID string, logOut io.Writer) ([]byte, error) {
	var lastOut []byte
	var lastErr error
	for attempt := 1; attempt <= reviewPostMaxAttempts; attempt++ {
		out, err := c.REST(ctx, "POST", reviewsPath, payload)
		if err == nil {
			return out, nil
		}
		lastOut, lastErr = out, err
		var be *BrokerError
		if !errors.As(err, &be) || !be.Retryable() {
			return out, err
		}
		// Probe before each retry and before the final failure return (issue
		// #409): the last POST may still have landed upstream despite the 5xx,
		// so a footer hit there is success, not an error. Fail-open: no session
		// ID or a failed probe returns false and the original error surfaces.
		if reviewPostAlreadyLanded(ctx, c, reviewsPath, sessionID, logOut) {
			return nil, nil
		}
		if attempt == reviewPostMaxAttempts {
			return out, err
		}
		delay := reviewPostRetryBackoff * time.Duration(attempt)
		_, _ = fmt.Fprintf(logOut, "transient gh-broker error posting review (%v); retrying (%d/%d) after %s...\n", err, attempt, reviewPostMaxAttempts, delay)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return lastOut, lastErr
		case <-timer.C:
		}
	}
	return lastOut, lastErr
}

// reviewPostAlreadyLanded is the retry de-duplication probe for the broker
// review POST (issue #406): a 5xx can follow a write that actually landed
// upstream, so before re-posting, GET the reviews list over the broker and
// look for this run's session footer ("<!-- agentrunner-session: <id> -->",
// appended by appendSessionFooter). If found, the POST is treated as already
// succeeded. Because GitHub serves the reviews list oldest-first and ignores
// direction=desc, a just-landed review (the newest) only appears on page 1
// when the PR has fewer than reviewPageCommentSize prior reviews; the probe
// therefore paginates (page=1, 2, ... with per_page=reviewPageCommentSize)
// until the footer is found or a short/empty page proves the review is
// absent, bounded by reviewPostProbeMaxPages. Fail-open: an empty session ID
// skips the probe, and a failed probe, unparsable response, or the page bound
// logs a warning and returns false so the caller retries (or surfaces the
// original error on the final attempt).
func reviewPostAlreadyLanded(ctx context.Context, c *GHBrokerClient, reviewsPath, sessionID string, logOut io.Writer) bool {
	id := strings.TrimSpace(sessionID)
	if id == "" {
		return false
	}
	footer := "<!-- agentrunner-session: " + id + " -->"
	for page := 1; page <= reviewPostProbeMaxPages; page++ {
		out, err := c.REST(ctx, "GET", fmt.Sprintf("%s?per_page=%d&page=%d", reviewsPath, reviewPageCommentSize, page), nil)
		if err != nil {
			_, _ = fmt.Fprintf(logOut, "agentrunner: warning: review de-duplication probe failed (%v); retrying the review POST\n", err)
			return false
		}
		// Decode the JSON rather than substring-matching the raw bytes so the
		// footer match is robust to HTML-unsafe escaping (e.g. \u003c) applied by
		// the upstream JSON encoder.
		var reviews []struct {
			Body string `json:"body"`
		}
		if err := json.Unmarshal(out, &reviews); err != nil {
			_, _ = fmt.Fprintf(logOut, "agentrunner: warning: could not parse review de-duplication probe response (%v); retrying the review POST\n", err)
			return false
		}
		for _, rv := range reviews {
			if strings.Contains(rv.Body, footer) {
				_, _ = fmt.Fprintf(logOut, "agentrunner: review POST already landed upstream (session footer found); not re-posting\n")
				return true
			}
		}
		// A short page is the end of the list: the footer is absent.
		if len(reviews) < reviewPageCommentSize {
			return false
		}
	}
	_, _ = fmt.Fprintf(logOut, "agentrunner: warning: review de-duplication probe exceeded %d pages of %d reviews; retrying the review POST\n", reviewPostProbeMaxPages, reviewPageCommentSize)
	return false
}

// isResolveForbiddenError reports whether err is a GitHub permission failure
// for a resolveReviewThread call ("FORBIDDEN: Resource not accessible by
// integration" or similar). Such a failure is not transient: every subsequent
// allowlisted thread would fail the same way, so callers can short-circuit.
func isResolveForbiddenError(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToUpper(err.Error())
	return strings.Contains(s, "FORBIDDEN") || strings.Contains(s, "RESOURCE NOT ACCESSIBLE BY INTEGRATION")
}

// resolvePriorThreads resolves the pre-fetched bot review threads whose IDs
// the reviewer confirmed as resolved in res.ResolvedThreadIds. Only IDs in
// the pre-fetched allowlist are resolved; unknown or human thread IDs are
// ignored, and per-thread failures are logged as warnings and swallowed
// (fail-open) so the review result is never lost. Allowlisted IDs whose
// in-pod resolution fails are recorded in res.PendingResolvedThreadIds so an
// isolated post-review job can retry them.
//
// When a resolveReviewThread call fails with a forbidden error (the token
// lacks permission for resolveReviewThread), the loop short-circuits: a single
// fail-open warning notes that the remaining allowlisted threads are deferred
// to downstream resolution, no further resolveReviewThread calls are made,
// and every remaining allowlisted, deduplicated thread ID is still appended
// to res.PendingResolvedThreadIds in order. Non-forbidden errors (e.g.
// transient network/HTTP errors) do not short-circuit: subsequent threads are
// still attempted and only failed allowlisted IDs are recorded.
func (p *GhPoster) resolvePriorThreads(ctx context.Context, api ghAPI, req Request, res *Result) {
	if req.Output != OutputPRReview && req.Output != OutputSuggest {
		return
	}
	if res == nil || len(res.ResolvedThreadIds) == 0 || len(req.PriorBotThreads) == 0 {
		return
	}
	allow := make(map[string]bool, len(req.PriorBotThreads))
	for _, t := range req.PriorBotThreads {
		if id := strings.TrimSpace(t.ID); id != "" {
			allow[id] = true
		}
	}
	seen := make(map[string]bool, len(res.ResolvedThreadIds))
	logOut := req.LogOut
	if logOut == nil {
		logOut = os.Stderr
	}
	for _, rawID := range res.ResolvedThreadIds {
		id := strings.TrimSpace(rawID)
		if id == "" || !allow[id] || seen[id] {
			continue
		}
		seen[id] = true
		if err := resolveReviewThread(ctx, api, id); err != nil {
			if isResolveForbiddenError(err) {
				_, _ = fmt.Fprintf(logOut, "agentrunner: warning: could not resolve review thread %s: %v (remaining allowlisted threads deferred to downstream resolution)\n", id, err)
				res.PendingResolvedThreadIds = append(res.PendingResolvedThreadIds, id)
				for _, restID := range res.ResolvedThreadIds {
					rest := strings.TrimSpace(restID)
					if rest == "" || !allow[rest] || seen[rest] {
						continue
					}
					seen[rest] = true
					res.PendingResolvedThreadIds = append(res.PendingResolvedThreadIds, rest)
				}
				return
			}
			_, _ = fmt.Fprintf(logOut, "agentrunner: warning: could not resolve review thread %s: %v\n", id, err)
			res.PendingResolvedThreadIds = append(res.PendingResolvedThreadIds, id)
		}
	}
}

// postFixRoundFeedback posts the PR-facing feedback for a successful
// branch-commit fix round: one general PR comment summarizing the pushed
// changes plus allowlist-validated replies to the inline review comments
// from the run's triggering review. It is COMPLETED-only: NOOP/BLOCKED/FAILED
// rounds post nothing (the isolated report job's sticky status_end comment
// already covers those outcomes, and double-reporting is avoided). It is
// also skipped for conflict-fix (forceWithLease) rounds: those rounds post
// no bot PR comments at all — the workflow's sticky status_end row (e.g.
// "Rebased and pushed conflict resolution to …") already covers them, and a
// rebase is not a response to review feedback, so thread replies would be
// wrong even if the general comment were not double-reported. Every
// call is fail-open: failures are logged to req.LogOut as warnings and never
// fail the run or the push. Replies go through the REST endpoint
// POST /repos/{repo}/pulls/{n}/comments/{id}/replies, which requires only the
// author App's existing pull_requests:write permission; no GraphQL mutation
// and no contents:write is used.
func (p *GhPoster) postFixRoundFeedback(ctx context.Context, ghBin, token string, req Request, res *Result) {
	// This OutputBranchCommit gate is the single source of truth: comment-ID
	// pre-fetch (prefetchPriorReviewCommentIDs) and prompt rendering
	// (BuildUserPrompt's inline review comments section) are branch-commit-only
	// to match.
	if req.Output != OutputBranchCommit || res == nil {
		return
	}
	// Conflict-fix (force-with-lease) rounds are rebase/sync rounds, not
	// responses to review feedback: the workflow's status_end covers them and
	// posting here would double-report (and mis-reply to review threads).
	if req.ForceWithLease {
		return
	}
	if normalizeWriterStatus(res.Status) != RunStatusCompleted {
		return
	}
	if req.PRNumber <= 0 || strings.TrimSpace(req.Repo) == "" {
		return
	}
	logOut := req.LogOut
	if logOut == nil {
		logOut = os.Stderr
	}
	commentBody := appendSessionFooter(p.redactBody(SanitizeOutboundMarkdown(formatFixRoundComment(res))), req.SessionID)
	args := []string{"pr", "comment", strconv.Itoa(req.PRNumber), "--repo", req.Repo, "--body", commentBody}
	if _, err := runGH(ctx, ghBin, token, args, nil); err != nil {
		_, _ = fmt.Fprintf(logOut, "agentrunner: warning: could not post fix-round comment to PR #%d: %v\n", req.PRNumber, err)
	}
	p.postThreadReplies(ctx, ghBin, token, req, res, logOut)
}

// postThreadReplies posts replies to the inline review comments referenced by
// res.ThreadReplies via REST. Each CommentID is validated against the
// runner's pre-fetched allowlist (req.PriorReviewCommentIDs): unknown, blank,
// or duplicate IDs are dropped with a warning to logOut and never reach
// GitHub, mirroring resolvePriorThreads' drop/warn behavior. Fail-open: each
// posting failure is logged as a warning and swallowed.
func (p *GhPoster) postThreadReplies(ctx context.Context, ghBin, token string, req Request, res *Result, logOut io.Writer) {
	if len(res.ThreadReplies) == 0 || len(req.PriorReviewCommentIDs) == 0 {
		return
	}
	allow := make(map[string]bool, len(req.PriorReviewCommentIDs))
	for _, rawID := range req.PriorReviewCommentIDs {
		if id := strings.TrimSpace(rawID); id != "" {
			allow[id] = true
		}
	}
	seen := make(map[string]bool, len(res.ThreadReplies))
	for _, reply := range res.ThreadReplies {
		id := strings.TrimSpace(reply.CommentID)
		body := p.redactBody(SanitizeOutboundMarkdown(strings.TrimSpace(reply.Body)))
		switch {
		case id == "":
			_, _ = fmt.Fprintf(logOut, "agentrunner: warning: dropping thread reply with blank comment ID\n")
			continue
		case !allow[id]:
			_, _ = fmt.Fprintf(logOut, "agentrunner: warning: dropping thread reply to comment %s: not in the pre-fetched review-comment allowlist\n", id)
			continue
		case seen[id]:
			_, _ = fmt.Fprintf(logOut, "agentrunner: warning: dropping duplicate thread reply to comment %s\n", id)
			continue
		}
		seen[id] = true
		if body == "" {
			_, _ = fmt.Fprintf(logOut, "agentrunner: warning: dropping empty thread reply to comment %s\n", id)
			continue
		}
		apiPath := fmt.Sprintf("repos/%s/pulls/%d/comments/%s/replies", req.Repo, req.PRNumber, id)
		if p.brokerEnabled() {
			payload, merr := json.Marshal(map[string]any{"body": body})
			if merr != nil {
				_, _ = fmt.Fprintf(logOut, "agentrunner: warning: could not encode thread reply to comment %s: %v\n", id, merr)
				continue
			}
			if _, err := p.Broker.REST(ctx, "POST", apiPath, payload); err != nil {
				_, _ = fmt.Fprintf(logOut, "agentrunner: warning: could not post thread reply to comment %s: %v\n", id, err)
			}
			continue
		}
		if _, err := runGH(ctx, ghBin, token, []string{"api", apiPath, "--method", "POST", "-f", "body=" + body}, nil); err != nil {
			_, _ = fmt.Fprintf(logOut, "agentrunner: warning: could not post thread reply to comment %s: %v\n", id, err)
		}
	}
}

// formatFixRoundComment composes the general fix-round PR comment body. The
// body is exactly the commit-body template — Result.Title/Result.Summary,
// matching the commit message built by commitAndPush — preceded by the run
// status header; no other model-emitted text is inserted. The caller
// appends the session footer via appendSessionFooter.
func formatFixRoundComment(res *Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "**Status:** `%s`\n\n", normalizeWriterStatus(res.Status))
	title := strings.TrimSpace(res.Title)
	summary := strings.TrimSpace(res.Summary)
	if title != "" {
		fmt.Fprintf(&b, "%s\n\n", title)
	}
	if summary != "" && summary != title {
		fmt.Fprintf(&b, "%s\n", summary)
	}
	return b.String()
}

func validateReleaseTag(tag string) (string, error) {
	trimmed := strings.TrimSpace(tag)
	if trimmed == "" {
		return "", fmt.Errorf("tag is required to post output %q", OutputReleaseDraft)
	}
	if strings.HasPrefix(trimmed, "-") || strings.ContainsAny(trimmed, " \t\n\r") {
		return "", fmt.Errorf("invalid release tag %q", tag)
	}
	return trimmed, nil
}

func (p *GhPoster) postReleaseDraft(ctx context.Context, ghBin, token string, req Request, res *Result) error {
	tag, err := validateReleaseTag(req.Tag)
	if err != nil {
		return err
	}
	title := strings.TrimSpace(res.Title)
	if title == "" {
		title = tag
	}
	// The title is agent-derived (or the tag); redact it like the notes so a
	// secret cannot ship verbatim to the GitHub release via --title.
	title = p.redactBody(title)
	notes := strings.TrimSpace(res.Body)
	if notes == "" {
		notes = strings.TrimSpace(res.Summary)
	}
	if notes == "" {
		notes = formatReviewMarkdown(res)
	}
	notes = p.redactBody(SanitizeOutboundMarkdown(notes))

	if p.brokerEnabled() {
		return p.postReleaseDraftBroker(ctx, req, tag, title, notes)
	}

	viewArgs := []string{"release", "view", tag, "--repo", req.Repo, "--json", "isDraft"}
	if out, err := runGH(ctx, ghBin, token, viewArgs, nil); err == nil {
		var info struct {
			IsDraft bool `json:"isDraft"`
		}
		if jerr := json.Unmarshal(out, &info); jerr != nil {
			return fmt.Errorf("parsing release view response for %q: %w", tag, jerr)
		}
		if !info.IsDraft {
			return fmt.Errorf("refusing to overwrite published release %q", tag)
		}
		editArgs := []string{"release", "edit", tag, "--repo", req.Repo, "--draft", "--title", title, "--notes-file", "-"}
		_, err = runGH(ctx, ghBin, token, editArgs, []byte(notes+"\n"))
		return err
	}

	createArgs := []string{"release", "create", tag, "--repo", req.Repo, "--draft", "--verify-tag", "--title", title, "--notes-file", "-"}
	_, err = runGH(ctx, ghBin, token, createArgs, []byte(notes+"\n"))
	return err
}

// postReleaseDraftBroker is the EGR-15b broker-mode release-draft flow:
// view the tag's release over the broker (GET is repo-scoped in every
// mode), refuse to touch published releases, PATCH an existing draft, or
// POST a new draft release (the broker's release policy requires draft:
// true and never allows republishing).
func (p *GhPoster) postReleaseDraftBroker(ctx context.Context, req Request, tag, title, notes string) error {
	out, err := p.Broker.REST(ctx, "GET", fmt.Sprintf("repos/%s/releases/tags/%s", req.Repo, tag), nil)
	if err == nil {
		var rel struct {
			ID    int64 `json:"id"`
			Draft bool  `json:"draft"`
		}
		if jerr := json.Unmarshal(out, &rel); jerr != nil {
			return fmt.Errorf("parsing release view response for %q: %w", tag, jerr)
		}
		if !rel.Draft {
			return fmt.Errorf("refusing to overwrite published release %q", tag)
		}
		payload, merr := json.Marshal(map[string]any{"draft": true, "title": title, "body": notes + "\n"})
		if merr != nil {
			return merr
		}
		_, err = p.Broker.REST(ctx, "PATCH", fmt.Sprintf("repos/%s/releases/%d", req.Repo, rel.ID), payload)
		return err
	}
	payload, merr := json.Marshal(map[string]any{"tag_name": tag, "draft": true, "name": title, "body": notes + "\n"})
	if merr != nil {
		return merr
	}
	_, err = p.Broker.REST(ctx, "POST", fmt.Sprintf("repos/%s/releases", req.Repo), payload)
	return err
}

func runGH(ctx context.Context, ghBin, token string, args []string, stdin []byte) ([]byte, error) {
	cmd := exec.CommandContext(ctx, ghBin, args...)
	if len(stdin) > 0 {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	if token != "" {
		cmd.Env = append(os.Environ(), "GH_TOKEN="+token)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("gh %s failed: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

func isHTTP422(out []byte) bool {
	s := strings.ToLower(string(out))
	return strings.Contains(s, "422") || strings.Contains(s, "unprocessable")
}

// isBrokerHTTP422 classifies a failed broker PR-review POST as a GitHub 422
// rejection — the case the inline-comment-drop fallback exists for (issue
// #410). When the error is a typed *BrokerError, classification goes through
// StatusCode alone: its Error() string embeds the status line plus up to
// brokerResponseErrorPrefix bytes of the response body, so substring-matching
// the text would let a non-422 error whose body happens to contain "422" or
// "unprocessable" (e.g. a numeric ID) fire the fallback and post a second,
// inline-comment-dropped review. The body check remains only for errors that
// carry no typed status (e.g. transport failures wrapped by the broker
// client), where the status is unknowable and the raw response is the only
// signal; a GitHub 422 body ("Validation Failed") need not contain either
// substring, which is why the typed arm — not the body check — is primary.
func isBrokerHTTP422(err error, out []byte) bool {
	var be *BrokerError
	if errors.As(err, &be) {
		return be.StatusCode == http.StatusUnprocessableEntity
	}
	return isHTTP422(out)
}

func (p *GhPoster) readToken() (string, error) {
	if p.TokenFile == "" {
		return os.Getenv("GH_TOKEN"), nil
	}
	raw, err := os.ReadFile(p.TokenFile)
	if err != nil {
		return "", fmt.Errorf("reading github token file %s: %w", p.TokenFile, err)
	}
	return strings.TrimSpace(string(raw)), nil
}

func mapEvent(verdict string) string {
	switch strings.ToUpper(strings.TrimSpace(verdict)) {
	case "APPROVE":
		return "APPROVE"
	case "REQUEST_CHANGES":
		return "REQUEST_CHANGES"
	default:
		return "COMMENT"
	}
}

// normalizeWriterStatus normalizes a model-reported writer status (trim +
// uppercase) and returns it when it is part of the writer vocabulary
// (COMPLETED | NOOP). Anything else — including a legacy verdict-only payload
// with no status — normalizes to "" so callers can fail closed.
func normalizeWriterStatus(status string) string {
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case RunStatusCompleted:
		return RunStatusCompleted
	case RunStatusNOOP:
		return RunStatusNOOP
	default:
		return ""
	}
}

// formatWriteRunMarkdown renders the body of a writer-opened PR. Writer runs
// report a run status instead of a reviewer verdict; PRs are only opened after
// a successful push, so only COMPLETED reaches a PR body today, but the
// renderer stays status-aware for the future.
func formatWriteRunMarkdown(res *Result) string {
	status := normalizeWriterStatus(res.Status)
	if status == "" {
		status = RunStatusCompleted
	}
	var b strings.Builder
	fmt.Fprintf(&b, "**Status:** `%s`\n\n%s\n", status, strings.TrimSpace(res.Summary))
	appendCommentSection(&b, "Findings", res.Comments)
	return b.String()
}

func appendSessionFooter(body, sessionID string) string {
	id := strings.TrimSpace(sessionID)
	if id == "" {
		return body
	}
	return strings.TrimRight(body, "\n") + "\n\n<!-- agentrunner-session: " + id + " -->\n"
}

func formatReviewMarkdown(res *Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "**Verdict:** `%s`\n\n%s\n", res.Verdict, strings.TrimSpace(res.Summary))
	appendCommentSection(&b, "Findings", res.Comments)
	return b.String()
}

func formatPRReviewBody(res *Result, inline, offDiff []Comment) string {
	var b strings.Builder
	fmt.Fprintf(&b, "**Verdict:** `%s`\n\n%s\n", res.Verdict, strings.TrimSpace(res.Summary))
	appendCommentSection(&b, "Findings", inline)
	appendCommentSection(&b, "Notes outside the diff", offDiff)
	return b.String()
}

func appendCommentSection(b *strings.Builder, heading string, comments []Comment) {
	if len(comments) == 0 {
		return
	}
	fmt.Fprintf(b, "\n### %s\n", heading)
	for _, c := range comments {
		loc := "(general)"
		if c.Path != "" && c.Line > 0 {
			if c.StartLine > 0 && c.StartLine < c.Line {
				loc = fmt.Sprintf("%s:%d-%d", c.Path, c.StartLine, c.Line)
			} else {
				loc = fmt.Sprintf("%s:%d", c.Path, c.Line)
			}
		} else if c.Path != "" {
			loc = c.Path
		}
		fmt.Fprintf(b, "- `[%s]` `%s`: %s\n", strings.ToUpper(c.Severity), loc, c.Body)
		if c.Suggestion != "" {
			for _, line := range strings.Split(fenceCodeBlock("", c.Suggestion), "\n") {
				fmt.Fprintf(b, "  %s\n", line)
			}
		}
	}
}

func normalizeCommentPath(p string) string {
	p = strings.TrimSpace(p)
	p = strings.ReplaceAll(p, "\\", "/")
	for strings.HasPrefix(p, "./") || strings.HasPrefix(p, "/") {
		p = strings.TrimPrefix(p, "./")
		p = strings.TrimPrefix(p, "/")
	}
	if p == "" {
		return ""
	}
	cleaned := path.Clean(p)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return ""
	}
	return cleaned
}

func loadPRDiffLines(ctx context.Context, workspace, baseRef string) map[string]map[int]int {
	if strings.TrimSpace(workspace) == "" || strings.TrimSpace(baseRef) == "" {
		return nil
	}
	for _, ref := range []string{"origin/" + baseRef + "...HEAD", baseRef + "...HEAD"} {
		cmd := exec.CommandContext(ctx, "git", buildGitArgs(workspace, []string{"diff", "--no-color", "-U3", ref})...)
		cmd.Env = hardenedGitEnv("GIT_OPTIONAL_LOCKS=0")
		if out, err := cmd.Output(); err == nil {
			return parseDiffLines(string(out))
		}
	}
	return nil
}

func parseDiffLines(diffText string) map[string]map[int]int {
	result := map[string]map[int]int{}
	var currentFile string
	newLine := 0
	hunkID := 0
	inHunk := false

	for _, line := range strings.Split(diffText, "\n") {
		switch {
		case strings.HasPrefix(line, "diff --git "):
			currentFile = ""
			inHunk = false
		case !inHunk && line == "+++ /dev/null":
			currentFile = ""
		case !inHunk && strings.HasPrefix(line, "+++ b/"):
			currentFile = normalizeCommentPath(strings.TrimPrefix(line, "+++ b/"))
			if currentFile != "" && result[currentFile] == nil {
				result[currentFile] = map[int]int{}
			}
		case strings.HasPrefix(line, "@@ "):
			if start, ok := parseHunkNewStart(line); ok {
				newLine = start
				hunkID++
				inHunk = true
			}
		case inHunk && currentFile != "":
			if line == "" {
				continue
			}
			switch line[0] {
			case ' ', '+':
				result[currentFile][newLine] = hunkID
				newLine++
			case '-', '\\':
			default:
				inHunk = false
			}
		}
	}
	return result
}

func parseHunkNewStart(line string) (int, bool) {
	idx := strings.Index(line, " +")
	if idx < 0 {
		return 0, false
	}
	rest := line[idx+2:]
	end := strings.IndexAny(rest, ", ")
	if end < 0 {
		return 0, false
	}
	n, err := strconv.Atoi(rest[:end])
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

func partitionComments(comments []Comment, validLines map[string]map[int]int) (inline []Comment, offDiff []Comment) {
	for _, c := range comments {
		norm := normalizeCommentPath(c.Path)
		c.Path = norm
		if norm == "" || c.Line <= 0 {
			c.StartLine = 0
			offDiff = append(offDiff, c)
			continue
		}
		if c.StartLine == c.Line {
			c.StartLine = 0
		} else if c.StartLine > c.Line || c.StartLine < 0 {
			if c.Suggestion != "" {
				offDiff = append(offDiff, c)
				continue
			}
			c.StartLine = 0
		}
		if validLines != nil {
			lines, ok := validLines[norm]
			if !ok {
				offDiff = append(offDiff, c)
				continue
			}
			endHunk, ok := lines[c.Line]
			if !ok {
				offDiff = append(offDiff, c)
				continue
			}
			if c.StartLine > 0 {
				if startHunk, ok := lines[c.StartLine]; !ok || startHunk != endHunk {
					if c.Suggestion != "" {
						// Multi-line suggestions must stay within one diff hunk and remain intact.
						offDiff = append(offDiff, c)
						continue
					}
					c.StartLine = 0
				}
			}
		}
		inline = append(inline, c)
	}
	return inline, offDiff
}

func fenceSuggestion(code string) string {
	return fenceCodeBlock("suggestion", code)
}

func fenceCodeBlock(lang, code string) string {
	code = strings.TrimRight(code, "\r\n")
	maxRun := 0
	cur := 0
	for _, r := range code {
		if r == '`' {
			cur++
			if cur > maxRun {
				maxRun = cur
			}
		} else {
			cur = 0
		}
	}
	fenceLen := 3
	if maxRun >= 3 {
		fenceLen = maxRun + 1
	}
	fence := strings.Repeat("`", fenceLen)
	return fence + lang + "\n" + code + "\n" + fence
}

func toGitHubComments(comments []Comment, red *SecretRedactor) []map[string]any {
	out := make([]map[string]any, 0, len(comments))
	for _, c := range comments {
		if c.Path == "" || c.Line <= 0 {
			continue
		}
		body := red.Redact(SanitizeOutboundMarkdown(fmt.Sprintf("[%s] %s", strings.ToUpper(c.Severity), c.Body)))
		if c.Suggestion != "" {
			// The suggested replacement is agent-authored text that may quote
			// content read from the workspace (e.g. a hardcoded credential), so
			// it must be redacted like the comment body before fencing. nil
			// *SecretRedactor.Redact is safe (pattern-only redaction).
			body += "\n\n" + fenceSuggestion(red.Redact(c.Suggestion))
		}
		entry := map[string]any{
			"path": c.Path,
			"line": c.Line,
			"side": "RIGHT",
			"body": body,
		}
		if c.StartLine > 0 && c.StartLine < c.Line {
			entry["start_line"] = c.StartLine
			entry["start_side"] = "RIGHT"
		}
		out = append(out, entry)
	}
	return out
}
