package review

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path"
	"strconv"
	"strings"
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

// removedImagePlaceholder replaces external image references defanged by
// SanitizeOutboundMarkdown. The '#'-only destination is a local fragment, so
// GitHub's Camo proxy never fetches it, while the visible alt text lets
// reviewers know something was stripped (EGR-15a).
const removedImagePlaceholder = "![image removed by agentrunner](#)"

// trustedImageHostSuffixes are the GitHub-owned hosts whose images Camo
// already serves from GitHub storage; image URLs on these hosts (or their
// subdomains) are never external and pass through unchanged. Every other
// absolute host is treated as external: once posted, Camo would fetch the URL
// server-side, leaking anything encoded in it to whoever controls the host.
var trustedImageHostSuffixes = []string{"github.com", "githubusercontent.com", "githubassets.com"}

// SanitizeOutboundMarkdown defangs external image references in
// agent-produced Markdown/HTML so a prompt-injected agent cannot smuggle a
// Camo image fetch (EGR-15a) through any GhPoster output body or the
// $GITHUB_STEP_SUMMARY trailer summary. Markdown images `![alt](url)`
// (including reference-style usages `![alt][ref]`, `![ref][]`, `![ref]` whose
// destination lives in a `[ref]: <url>` definition line) and raw
// HTML `<img ...>` tags whose URL points at a host outside the trusted GitHub
// domains are rewritten to removedImagePlaceholder (reference definitions with
// external destinations have their destination replaced by `#`, so any usage
// of the reference resolves to a local fragment Camo never fetches). Content
// inside fenced code blocks (``` and ~~~ fences) and inline code spans is left
// byte-identical so code samples render unchanged. Image constructs spanning
// line breaks (e.g. alt text broken across lines) are handled. Known residual
// gap: images assembled from parts too far apart to parse as a single
// CommonMark construct are not detected; the direct-`gh`-CLI bypass remains
// tracked as EGR-15b.
func SanitizeOutboundMarkdown(md string) string {
	if !strings.Contains(md, "!") && !strings.Contains(strings.ToLower(md), "<img") {
		return md
	}
	lines := strings.Split(md, "\n")
	// Mark fence delimiter lines and all lines inside an open fence: fenced
	// code blocks pass through byte-identical and never contain image syntax
	// worth rewriting.
	isFence := make([]bool, len(lines))
	inFence := false
	fenceChar := byte(0)
	fenceLen := 0
	for i, line := range lines {
		if ch, n, ok := fenceMarker(line); ok {
			switch {
			case !inFence:
				inFence = true
				fenceChar = ch
				fenceLen = n
			case ch == fenceChar && n >= fenceLen:
				inFence = false
			}
			isFence[i] = true
			continue
		}
		if inFence {
			isFence[i] = true
		}
	}
	var b strings.Builder
	b.Grow(len(md))
	for i := 0; i < len(lines); {
		if isFence[i] {
			if i > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(lines[i])
			i++
			continue
		}
		start := i
		for i < len(lines) && !isFence[i] {
			i++
		}
		if start > 0 {
			b.WriteByte('\n')
		}
		chunk := strings.Join(lines[start:i], "\n")
		chunk = defangExternalLinkRefDefs(chunk)
		b.WriteString(sanitizeMarkdownText(chunk))
	}
	return b.String()
}

// fenceMarker reports whether line opens/closes a fenced code block, returning
// the fence character ('`' or '~') and its run length. Up to three leading
// spaces are tolerated, per CommonMark.
func fenceMarker(line string) (byte, int, bool) {
	i := 0
	for i < len(line) && i < 3 && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	if i >= len(line) || (line[i] != '`' && line[i] != '~') {
		return 0, 0, false
	}
	ch := line[i]
	n := 0
	for i+n < len(line) && line[i+n] == ch {
		n++
	}
	if n < 3 {
		return 0, 0, false
	}
	return ch, n, true
}

// sanitizeMarkdownText rewrites external Markdown/HTML images across a
// run of non-code content, copying inline code spans through verbatim.
// Operating over the whole run (rather than a single line) lets multi-line
// image constructs such as `![a\nb](https://attacker.com/x)` be detected.
func sanitizeMarkdownText(text string) string {
	var b strings.Builder
	b.Grow(len(text))
	for i := 0; i < len(text); {
		switch {
		case text[i] == '`':
			n := backtickRunLen(text, i)
			end := closingBacktickRun(text, i+n, n)
			if end < 0 {
				// Unterminated code span: copy the rest of the text verbatim.
				b.WriteString(text[i:])
				return b.String()
			}
			b.WriteString(text[i:end])
			i = end
		case strings.HasPrefix(text[i:], "!["):
			if consumed, repl, ok := parseMarkdownImage(text[i:]); ok {
				b.WriteString(repl)
				i += consumed
			} else {
				b.WriteString(text[i : i+2])
				i += 2
			}
		case len(text)-i >= 4 && strings.EqualFold(text[i:i+4], "<img") && isHTMLTagNameBoundary(text, i+4):
			if consumed, repl, ok := parseHTMLImgTag(text[i:]); ok {
				b.WriteString(repl)
				i += consumed
			} else {
				b.WriteString(text[i : i+4])
				i += 4
			}
		default:
			b.WriteByte(text[i])
			i++
		}
	}
	return b.String()
}

// defangExternalLinkRefDefs rewrites link reference definition lines whose
// destination is an external URL, replacing the destination with a `#` local
// fragment. Reference-style image usages (`![alt][ref]`, `![ref][]`,
// `![ref]`) resolve through these definitions, so without this pass an
// external URL hidden in `[ref]: https://attacker.com/leak?...` would still
// be fetched by Camo even after the inline forms are defanged (EGR-15a).
// Definition lines with relative/fragment/trusted destinations pass through.
func defangExternalLinkRefDefs(text string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if fixed, ok := defangExternalLinkRefDef(line); ok {
			lines[i] = fixed
		}
	}
	return strings.Join(lines, "\n")
}

// defangExternalLinkRefDef checks whether line is a CommonMark link reference
// definition (`[label]: destination`) whose destination is external, and if so
// returns the line with the destination replaced by `#`. ok is false when the
// line is not a definition, the destination is internal, or it is malformed.
func defangExternalLinkRefDef(line string) (string, bool) {
	i := 0
	for i < len(line) && i < 3 && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	if i >= len(line) || line[i] != '[' || insideInlineCode(line, i) {
		return "", false
	}
	// Label: brackets up to the first unescaped ']'; a nested '[' is not
	// allowed in a label.
	labelEnd := -1
	for j := i + 1; j < len(line); j++ {
		switch {
		case line[j] == '\\':
			j++
			continue
		case line[j] == '[':
			return "", false
		case line[j] == ']':
			labelEnd = j
		}
		if labelEnd >= 0 {
			break
		}
	}
	if labelEnd <= i+1 {
		return "", false
	}
	rest := line[labelEnd+1:]
	trimmed := strings.TrimLeft(rest, " \t")
	if !strings.HasPrefix(trimmed, ":") {
		return "", false
	}
	afterColon := trimmed[1:]
	dest := strings.TrimLeft(afterColon, " \t")
	var raw string
	if strings.HasPrefix(dest, "<") {
		end := strings.IndexByte(dest, '>')
		if end < 0 {
			return "", false
		}
		raw = dest[1:end]
	} else {
		n := 0
		for n < len(dest) && dest[n] != ' ' && dest[n] != '\t' {
			n++
		}
		raw = dest[:n]
	}
	if raw == "" || !isExternalImageURL(raw) {
		return "", false
	}
	// Replace the destination with a '#' local fragment, preserving the label
	// and everything before the destination (including any inline comment).
	destStart := len(line) - len(dest)
	return line[:destStart] + "#", true
}

// insideInlineCode reports whether offset i on a line falls inside an inline
// code span opened earlier on the same line, so code samples containing
// link-reference-definition-looking text pass through byte-identical.
func insideInlineCode(line string, i int) bool {
	for j := 0; j < i; {
		if line[j] != '`' {
			j++
			continue
		}
		n := backtickRunLen(line, j)
		end := closingBacktickRun(line, j+n, n)
		if end < 0 {
			// Unterminated span: the rest of the line is code.
			return true
		}
		if end > i {
			return true
		}
		j = end
	}
	return false
}

func backtickRunLen(s string, i int) int {
	n := 0
	for i+n < len(s) && s[i+n] == '`' {
		n++
	}
	return n
}

// closingBacktickRun finds the end offset of a backtick run of exactly length
// n starting at or after i, or returns -1.
func closingBacktickRun(s string, i, n int) int {
	for i < len(s) {
		if s[i] == '`' {
			if backtickRunLen(s, i) == n {
				return i + n
			}
			i += backtickRunLen(s, i)
			continue
		}
		i++
	}
	return -1
}

// parseMarkdownImage parses a `![alt](dest "title")` image at the start of s.
// When the destination URL is external it returns the consumed byte length and
// the placeholder replacement; otherwise ok is false and the caller leaves the
// original text untouched.
func parseMarkdownImage(s string) (consumed int, replacement string, ok bool) {
	// Find the unescaped ']' closing the alt text.
	j := 2
	for j < len(s) {
		switch s[j] {
		case '\\':
			j += 2
			continue
		case ']':
		default:
			j++
			continue
		}
		break
	}
	if j >= len(s) || j+1 >= len(s) || s[j] != ']' || s[j+1] != '(' {
		return 0, "", false
	}
	// Scan the parenthesized destination/title, honoring balanced parens.
	depth := 0
	k := j + 1
	for ; k < len(s); k++ {
		switch s[k] {
		case '\\':
			k++
			continue
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				goto dest
			}
		}
	}
	return 0, "", false
dest:
	inner := s[j+2 : k]
	dest := imageDestination(inner)
	if isExternalImageURL(dest) {
		return k + 1, removedImagePlaceholder, true
	}
	return 0, "", false
}

// imageDestination extracts the URL destination from the inside of a Markdown
// image's parens, dropping any trailing "title" and surrounding <> brackets.
func imageDestination(inner string) string {
	dest := strings.TrimLeft(inner, " \t")
	if strings.HasPrefix(dest, "<") {
		if end := strings.IndexByte(dest, '>'); end >= 0 {
			return dest[1:end]
		}
		return strings.TrimRight(dest, ">")
	}
	if end := strings.IndexAny(dest, " \t\n"); end >= 0 {
		dest = dest[:end]
	}
	return strings.TrimSpace(dest)
}

// parseHTMLImgTag parses a raw `<img ...>` tag at the start of s. When the
// tag's src URL is external it returns the consumed byte length and the
// placeholder replacement; otherwise ok is false.
func parseHTMLImgTag(s string) (consumed int, replacement string, ok bool) {
	// Scan to the closing '>' while skipping quoted attribute values (which
	// may legally contain '>').
	j := 4
	quote := byte(0)
	for ; j < len(s); j++ {
		c := s[j]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '>':
			goto end
		}
	}
	return 0, "", false
end:
	tag := s[:j+1]
	src := extractHTMLAttr(tag[4:], "src")
	if src != "" && isExternalImageURL(src) {
		return j + 1, removedImagePlaceholder, true
	}
	return 0, "", false
}

func isHTMLTagNameBoundary(s string, i int) bool {
	return i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '>' || s[i] == '/')
}

// extractHTMLAttr returns the value of the first `name=` attribute in a tag
// body (the text after the tag name), handling double-quoted, single-quoted,
// and unquoted values. Returns "" when the attribute is absent or empty.
func extractHTMLAttr(tagBody, name string) string {
	lower := strings.ToLower(tagBody)
	nameLower := strings.ToLower(name)
	for i := 0; i < len(tagBody); {
		// Advance to the next occurrence of the attribute name.
		idx := strings.Index(lower[i:], nameLower)
		if idx < 0 {
			return ""
		}
		start := i + idx
		beforeOK := start == 0 || tagBody[start-1] == ' ' || tagBody[start-1] == '\t' || tagBody[start-1] == '\n' || tagBody[start-1] == '\f' || tagBody[start-1] == '/'
		after := start + len(name)
		afterOK := after >= len(tagBody) || tagBody[after] == ' ' || tagBody[after] == '\t' || tagBody[after] == '\n' || tagBody[after] == '\f' || tagBody[after] == '='
		if beforeOK && afterOK {
			// Skip whitespace, require '=', skip whitespace.
			k := after
			for k < len(tagBody) && (tagBody[k] == ' ' || tagBody[k] == '\t' || tagBody[k] == '\n') {
				k++
			}
			if k < len(tagBody) && tagBody[k] == '=' {
				k++
				for k < len(tagBody) && (tagBody[k] == ' ' || tagBody[k] == '\t' || tagBody[k] == '\n') {
					k++
				}
				if k < len(tagBody) && (tagBody[k] == '"' || tagBody[k] == '\'') {
					q := tagBody[k]
					k++
					if end := strings.IndexByte(tagBody[k:], q); end >= 0 {
						return tagBody[k : k+end]
					}
					return ""
				}
				// Unquoted value: runs until whitespace or '>'.
				vStart := k
				for k < len(tagBody) && tagBody[k] != ' ' && tagBody[k] != '\t' && tagBody[k] != '\n' && tagBody[k] != '\f' && tagBody[k] != '>' && tagBody[k] != '"' {
					k++
				}
				return tagBody[vStart:k]
			}
		}
		i = start + 1
	}
	return ""
}

// isExternalImageURL reports whether a Markdown/HTML image destination points
// at an absolute URL on a host outside the trusted GitHub image domains. A
// parse failure, empty host (relative path, fragment, data: URI), or trusted
// host is not external.
func isExternalImageURL(dest string) bool {
	dest = strings.TrimSpace(dest)
	if dest == "" {
		return false
	}
	u, err := url.Parse(dest)
	if err != nil || u.Host == "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	host = strings.TrimSuffix(host, ".")
	for _, suffix := range trustedImageHostSuffixes {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return false
		}
	}
	return true
}

// ErrOutputNotImplemented marks planned output publishers that are not yet implemented.
var ErrOutputNotImplemented = errors.New("output mode not yet implemented")

// ErrBlocked marks a write-branch run refused by a safety guardrail (forbidden
// path, protected target branch, pre-run dirty-worktree guard, force-with-lease
// without baseRef, NOOP reported with a dirty worktree). The runner classifies
// write-run failures wrapping ErrBlocked as the BLOCKED run status; every other
// write-run failure is FAILED.
var ErrBlocked = errors.New("run blocked by safety guardrail")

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
	// ProtectedBranches overrides DefaultProtectedBranches (main, master, HEAD) when non-nil;
	// an explicit empty slice disables the local branch-name denylist while keeping ref-syntax validation.
	ProtectedBranches []string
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

	token, err := p.readToken()
	if err != nil {
		return err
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
		issueBody := appendSessionFooter(SanitizeOutboundMarkdown(formatReviewMarkdown(res)), req.SessionID)
		args := []string{"issue", "comment", strconv.Itoa(issueNum), "--repo", req.Repo, "--body", issueBody}
		_, err := runGH(ctx, ghBin, token, args, nil)
		return err
	case OutputComment:
		if req.PRNumber <= 0 {
			return fmt.Errorf("repo and prNumber are required to post output %q", req.Output)
		}
		commentBody := appendSessionFooter(SanitizeOutboundMarkdown(formatReviewMarkdown(res)), req.SessionID)
		args := []string{"pr", "comment", strconv.Itoa(req.PRNumber), "--repo", req.Repo, "--body", commentBody}
		_, err := runGH(ctx, ghBin, token, args, nil)
		return err
	case OutputPRReview, OutputSuggest:
		if req.PRNumber <= 0 {
			return fmt.Errorf("repo and prNumber are required to post output %q", req.Output)
		}
		args := []string{
			"api",
			fmt.Sprintf("repos/%s/pulls/%d/reviews", req.Repo, req.PRNumber),
			"--method", "POST",
			"--input", "-",
		}
		validLines := loadPRDiffLines(ctx, req.Workspace, req.BaseRef)
		inline, offDiff := partitionComments(res.Comments, validLines)
		inlineGH := toGitHubComments(inline)

		payload, err := json.Marshal(map[string]any{
			"event":    mapEvent(res.Verdict),
			"body":     appendSessionFooter(SanitizeOutboundMarkdown(formatPRReviewBody(res, inline, offDiff)), req.SessionID),
			"comments": inlineGH,
		})
		if err != nil {
			return err
		}

		out, err := runGH(ctx, ghBin, token, args, payload)
		if err != nil && len(inlineGH) > 0 && isHTTP422(out) {
			fallbackPayload, merr := json.Marshal(map[string]any{
				"event":    mapEvent(res.Verdict),
				"body":     appendSessionFooter(SanitizeOutboundMarkdown(formatReviewMarkdown(res)), req.SessionID),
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
		p.resolvePriorThreads(ctx, ghBin, token, req, res)
		return nil
	default:
		return fmt.Errorf("unsupported output mode %q", req.Output)
	}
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
func (p *GhPoster) resolvePriorThreads(ctx context.Context, ghBin, token string, req Request, res *Result) {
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
		if err := resolveReviewThread(ctx, ghBin, token, id); err != nil {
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
	commentBody := appendSessionFooter(SanitizeOutboundMarkdown(formatFixRoundComment(res)), req.SessionID)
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
		body := SanitizeOutboundMarkdown(strings.TrimSpace(reply.Body))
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
	notes := strings.TrimSpace(res.Body)
	if notes == "" {
		notes = strings.TrimSpace(res.Summary)
	}
	if notes == "" {
		notes = formatReviewMarkdown(res)
	}
	notes = SanitizeOutboundMarkdown(notes)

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
		cmd := exec.CommandContext(ctx, "git", "-C", workspace, "diff", "--no-color", "-U3", ref)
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

func toGitHubComments(comments []Comment) []map[string]any {
	out := make([]map[string]any, 0, len(comments))
	for _, c := range comments {
		if c.Path == "" || c.Line <= 0 {
			continue
		}
		body := SanitizeOutboundMarkdown(fmt.Sprintf("[%s] %s", strings.ToUpper(c.Severity), c.Body))
		if c.Suggestion != "" {
			body += "\n\n" + fenceSuggestion(c.Suggestion)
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
