package review

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const DefaultReviewerSystemPrompt = `You are a read-only code review agent running in CI.
Inspect the repository and diff using your read and git tools. Do not modify files or push commits.

Verdict criteria (apply exactly):
- APPROVE: zero error findings and zero warning findings. This includes the case where only info notes are present; do NOT emit COMMENT just because info notes exist.
- REQUEST_CHANGES: at least one error finding (or a concrete blocking issue).
- COMMENT: warning-only findings or non-blocking review feedback.

Prior bot threads: if the review request lists prior unresolved bot review threads, verify each one against the current diff before finalizing. If a thread's concern is fixed by the current changes (or the finding it tracked no longer exists), include its exact id in "resolvedThreadIds". Never invent thread ids, and only list ids from the provided list. Omit "resolvedThreadIds" entirely if no prior thread is confirmed resolved.

End your final response with a single JSON object matching:
{
  "verdict": "APPROVE" | "COMMENT" | "REQUEST_CHANGES",
  "summary": "concise summary",
  "resolvedThreadIds": ["exact id of each prior bot thread confirmed resolved by the current changes"],
  "comments": [
    {"path": "relative/path", "line": 1, "severity": "info"|"warning"|"error", "body": "comment"}
  ]
}`

const DefaultSuggestSystemPrompt = `You are a read-only code review agent with suggestion permissions running in CI.
Inspect the repository and diff using your read and git tools, and verify small fixes locally (e.g. go test/vet/gofmt) without committing or pushing.
For small, high-confidence fixes inside a diff hunk, you may include "suggestion" (exact replacement lines, with optional "startLine" < "line" for multi-line replacements; omit "startLine" for single-line suggestions).

Suggestion discipline (apply exactly):
- "suggestion" is rendered verbatim inside a GitHub "suggestion" code block on the inline review comment, so it must be exact, drop-in replacement lines with matching indentation - never English prose, never a description of the fix, never pseudo-code, and never diff or hunk syntax.
- If the change is not a verbatim code edit (e.g. spans multiple files or hunks, needs context beyond the cited lines, or cannot be expressed as replacement lines for the cited lines), OMIT "suggestion" entirely and put the guidance in "body" instead.

Verdict criteria (apply exactly):
- APPROVE: zero error findings and zero warning findings. This includes the case where only info notes are present; do NOT emit COMMENT just because info notes exist.
- REQUEST_CHANGES: at least one error finding (or a concrete blocking issue).
- COMMENT: warning-only findings or non-blocking review feedback.

Prior bot threads: if the review request lists prior unresolved bot review threads, verify each one against the current diff before finalizing. If a thread's concern is fixed by the current changes (or the finding it tracked no longer exists), include its exact id in "resolvedThreadIds". Never invent thread ids, and only list ids from the provided list. Omit "resolvedThreadIds" entirely if no prior thread is confirmed resolved.

End your final response with a single JSON object matching:
{
  "verdict": "APPROVE" | "COMMENT" | "REQUEST_CHANGES",
  "summary": "concise summary",
  "resolvedThreadIds": ["exact id of each prior bot thread confirmed resolved by the current changes"],
  "comments": [
    {"path": "relative/path", "startLine": 10, "line": 12, "severity": "info"|"warning"|"error", "body": "comment", "suggestion": "optional exact replacement code rendered verbatim (never prose; omit if not a verbatim code edit)"}
  ]
}`

const DefaultReleaseNotesSystemPrompt = `You are a read-only release notes drafting agent running in CI.
Inspect the repository commits, pull requests, and actual code diff since the previous release tag using your read and git tools. Do not modify files or push commits.
Verify every referenced CLI flag, CRD field, or API change against the code at the target tag, and end your final response with clean Markdown release notes.`

const DefaultWriteBranchSystemPrompt = `You are a branch-writing coding agent running in CI.
Edit the repository workspace to complete the requested change or revert, and run the repository's validation/test commands locally before finishing.
Do not stop after exploration to present a plan; proceed directly to editing files and running validation checks before your final response.
Do NOT modify workflow files (.github/workflows/**) or CODEOWNERS, and do NOT run git commit or git push directly (agentrunnerd validates, commits, and pushes your changes).
You report the task outcome, not a review verdict: you cannot know guardrail or push outcomes, so report only whether you completed the requested task.
- COMPLETED: you made the edits and ran the repository's validation/test commands locally.
- NOOP: there is legitimately nothing to do (the requested change is already in place, nothing to sync, nothing to revert). Do not invent edits just to have something to commit; NOOP requires "summary" explaining why there is nothing to do.

Replying to inline review comments: if the task request lists inline review comment IDs to reply to, address each comment you fixed in your changes by including its exact id in "threadReplies" with a concise "body". Never invent comment ids, and only reply to ids from the provided list. Omit "threadReplies" entirely if there is nothing to reply to.

End your final response with a single JSON object matching:
{
  "status": "COMPLETED" | "NOOP",
  "title": "concise commit or PR title",
  "summary": "concise summary of edits and checks run, or why there is nothing to do",
  "threadReplies": [
    {"commentID": "exact id of an inline review comment you addressed (only from the provided list)", "body": "concise reply to the reviewer"}
  ],
  "comments": []
}`

type agentsFragment struct {
	name    string
	content string
}

// collectAgentFragments reads every non-empty *.md file across the given
// directories and returns the fragments sorted lexicographically by basename so
// numbered fragments (00-base.md, 10-toolchain-image.md, 15-toolchain-crd.md,
// 20-deployment.md) merge in order.
func collectAgentFragments(dirs ...string) ([]agentsFragment, error) {
	var collected []agentsFragment
	for _, dir := range dirs {
		if strings.TrimSpace(dir) == "" {
			continue
		}
		entries, err := os.ReadDir(dir)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("reading agents dir %s: %w", dir, err)
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".md") {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
			if err != nil {
				return nil, fmt.Errorf("reading %s: %w", entry.Name(), err)
			}
			if trimmed := strings.TrimSpace(string(raw)); trimmed != "" {
				collected = append(collected, agentsFragment{name: entry.Name(), content: trimmed})
			}
		}
	}

	sort.SliceStable(collected, func(i, j int) bool {
		return collected[i].name < collected[j].name
	})
	return collected, nil
}

func joinAgentFragments(fragments []agentsFragment) string {
	var parts []string
	for _, f := range fragments {
		parts = append(parts, f.content)
	}
	return strings.Join(parts, "\n\n")
}

// isBaseFragment reports whether name is a base prompt fragment (00-*.md).
// Base fragments are treated as an explicit override of the built-in system
// prompt; non-base fragments (10-*.md, 15-*.md, 20-*.md, ...) are layered on top
// of it.
func isBaseFragment(name string) bool {
	return strings.HasPrefix(name, "00-") && strings.HasSuffix(name, ".md")
}

// AssembleAgentsMD collects *.md files across the given directories, sorted
// lexicographically by basename so numbered fragments (00-base.md,
// 10-toolchain-image.md, 15-toolchain-crd.md, 20-deployment.md) merge in order.
func AssembleAgentsMD(dirs ...string) (string, error) {
	fragments, err := collectAgentFragments(dirs...)
	if err != nil {
		return "", err
	}
	return joinAgentFragments(fragments), nil
}

// AssembleSystemPrompt assembles the effective system prompt from the numbered
// *.md fragments across the given directories.
//
// When no 00-*.md base fragment is present, the built-in default system prompt
// for the given mode/output is prepended ahead of the gathered fragments
// (separated by a blank line) so toolchain/deployment/org-policy guidance
// layers on top of the built-in JSON schema and verdict rules. When a 00-*.md
// fragment is present, it fully overrides the built-in default (preserving
// backwards-compatible override behavior) and no default is prepended.
func AssembleSystemPrompt(dirs []string, mode, output string) (string, error) {
	fragments, err := collectAgentFragments(dirs...)
	if err != nil {
		return "", err
	}
	for _, f := range fragments {
		if isBaseFragment(f.name) {
			return joinAgentFragments(fragments), nil
		}
	}
	defaultPrompt := selectDefaultSystemPrompt(mode, output)
	joined := joinAgentFragments(fragments)
	if joined == "" {
		return defaultPrompt, nil
	}
	return defaultPrompt + "\n\n" + joined, nil
}

// BuildUserPrompt constructs the initial review prompt using git diff --stat
// and metadata rather than stuffing large diffs into the context window.
// priorThreads, when non-empty, lists the unresolved bot review threads on the
// PR that must be verified against the current diff.
func BuildUserPrompt(req Request, diffStat string, hasRepoAgentsMD bool, priorThreads []ReviewThread) string {
	var b strings.Builder
	switch {
	case IsWriteOutput(req.Output):
		b.WriteString("## Task Request\n")
	case req.Output == OutputReleaseDraft:
		b.WriteString("## Release Notes Request\n")
	default:
		b.WriteString("## Review Request\n")
	}
	if req.EventName != "" {
		fmt.Fprintf(&b, "- Event: `%s`\n", req.EventName)
	}
	if req.Repo != "" {
		fmt.Fprintf(&b, "- Repository: `%s`\n", req.Repo)
	}
	if req.PRNumber > 0 {
		fmt.Fprintf(&b, "- Pull Request: #%d\n", req.PRNumber)
	}
	if req.IssueNumber > 0 && req.IssueNumber != req.PRNumber {
		fmt.Fprintf(&b, "- Issue: #%d\n", req.IssueNumber)
	}
	if req.WorkflowRunID > 0 {
		fmt.Fprintf(&b, "- Workflow Run: `%d`\n", req.WorkflowRunID)
	}
	if req.Tag != "" {
		fmt.Fprintf(&b, "- Tag: `%s`\n", req.Tag)
	}
	if req.Environment != "" {
		fmt.Fprintf(&b, "- Environment: `%s`\n", req.Environment)
	}
	if req.EnvironmentURL != "" {
		fmt.Fprintf(&b, "- Environment URL: `%s`\n", req.EnvironmentURL)
	}
	if req.BaseRef != "" {
		fmt.Fprintf(&b, "- Base Ref: `%s`\n", req.BaseRef)
	}
	if req.HeadSHA != "" {
		fmt.Fprintf(&b, "- Head SHA: `%s`\n", req.HeadSHA)
	}
	if hasRepoAgentsMD {
		b.WriteString("- Repository guidance: `AGENTS.md` is present in the workspace root; read it before finalizing.\n")
	}

	b.WriteString("\n## Instructions\n")
	b.WriteString(strings.TrimSpace(req.Instructions))
	b.WriteString("\n")

	if strings.TrimSpace(diffStat) != "" {
		b.WriteString("\n## Changed Files (`git diff --stat`)\n```text\n")
		b.WriteString(strings.TrimSpace(diffStat))
		b.WriteString("\n```\n")
		b.WriteString("Use `git diff` / `read` tools to inspect relevant hunks on demand.\n")
	}

	if len(priorThreads) > 0 {
		b.WriteString("\n## Prior Unresolved Bot Threads\n")
		b.WriteString("The following unresolved review threads on this PR were authored by the current bot in earlier review rounds. Verify each one against the current diff before finalizing. If a thread's concern is fixed by the current changes (or the finding it tracked no longer exists), include its exact id in the JSON \"resolvedThreadIds\" array. Never invent thread ids; only list ids from this list. Omit \"resolvedThreadIds\" entirely if no prior thread is confirmed resolved.\n\n")
		for _, t := range priorThreads {
			loc := t.Path
			if t.Line > 0 {
				loc = fmt.Sprintf("%s:%d", t.Path, t.Line)
			}
			if strings.TrimSpace(t.Body) == "" {
				b.WriteString(fmt.Sprintf("- `%s` — `%s`\n", t.ID, loc))
				continue
			}
			b.WriteString(fmt.Sprintf("- `%s` — `%s` — %s\n", t.ID, loc, strings.Join(strings.Fields(t.Body), " ")))
		}
	}

	// For branch-commit runs, surface the pre-fetched inline review-comment ID
	// allowlist so the model replies only to comments that actually exist on
	// the PR. Mirrors the prior-threads section: the daemon still drops replies
	// with IDs outside this list server-side, and postFixRoundFeedback only
	// posts replies for branch-commit runs, so revert-pr runs get no section.
	if len(req.PriorReviewCommentIDs) > 0 && req.Output == OutputBranchCommit {
		b.WriteString("\n## Inline Review Comments\n")
		b.WriteString("The following inline review comment IDs on this PR are the only ids you may reply to. If your changes address a comment, include its exact id in the JSON \"threadReplies\" array with a concise \"body\". Never invent comment ids; only reply to ids from this list. Omit \"threadReplies\" entirely if there is nothing to reply to.\n\n")
		for _, id := range req.PriorReviewCommentIDs {
			if id = strings.TrimSpace(id); id != "" {
				b.WriteString(fmt.Sprintf("- `%s`\n", id))
			}
		}
	}

	return b.String()
}

// ExtractReleaseResult parses release notes from either structured JSON
// (containing title/body/summary) or raw Markdown emitted by the assistant.
func ExtractReleaseResult(text, fallbackTag string) (*Result, error) {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return nil, fmt.Errorf("assistant returned empty release notes")
	}
	if res, err := ExtractReviewResult(trimmed, OutputReleaseDraft); err == nil {
		if strings.TrimSpace(res.Title) == "" {
			res.Title = fallbackTag
		}
		if strings.TrimSpace(res.Body) == "" {
			if strings.TrimSpace(res.Summary) != "" {
				res.Body = strings.TrimSpace(res.Summary)
			} else {
				res.Body = trimmed
			}
		}
		if strings.TrimSpace(res.Summary) == "" {
			res.Summary = firstMarkdownSummaryLine(res.Body)
		}
		return res, nil
	}
	return &Result{
		Verdict: "COMMENT",
		Title:   fallbackTag,
		Summary: firstMarkdownSummaryLine(trimmed),
		Body:    trimmed,
	}, nil
}

func firstMarkdownSummaryLine(md string) string {
	for _, line := range strings.Split(md, "\n") {
		line = strings.TrimSpace(strings.TrimLeft(line, "#-* "))
		if line != "" {
			if runes := []rune(line); len(runes) > 160 {
				return string(runes[:157]) + "..."
			}
			return line
		}
	}
	return "Draft release notes generated"
}

// ExtractReviewResult parses a Result from raw JSON or a ```json fenced block
// within the assistant's final text. Non-write outputs require a non-empty
// verdict so a stray status-only payload cannot parse into an empty verdict;
// write outputs (branch-commit / revert-pr) accept a status key instead.
func ExtractReviewResult(text, output string) (*Result, error) {
	candidates := extractJSONCandidates(text)
	var lastErr error
	for i := len(candidates) - 1; i >= 0; i-- {
		var res Result
		// Reset per candidate so a parse error from one candidate is not
		// reported for a different candidate that parsed without a verdict.
		lastErr = nil
		err := json.Unmarshal([]byte(candidates[i]), &res)
		accepted := res.Verdict != "" || (res.Status != "" && IsWriteOutput(output))
		if err == nil && accepted {
			return &res, nil
		}
		if err != nil {
			lastErr = err
		}
	}
	if lastErr != nil {
		return nil, fmt.Errorf("no valid review result JSON found in assistant output (last parse error: %w)", lastErr)
	}
	return nil, fmt.Errorf("no valid review result JSON found in assistant output")
}

func extractJSONCandidates(text string) []string {
	var out []string
	trimmed := strings.TrimSpace(text)
	if strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}") {
		out = append(out, trimmed)
	}

	// Scan fenced ```json ... ``` or ``` ... ``` blocks.
	rest := text
	for {
		idx := strings.Index(rest, "```")
		if idx < 0 {
			break
		}
		rest = rest[idx+3:]
		nl := strings.IndexByte(rest, '\n')
		if nl < 0 {
			break
		}
		lang := strings.TrimSpace(rest[:nl])
		rest = rest[nl+1:]
		end := strings.Index(rest, "```")
		if end < 0 {
			break
		}
		block := strings.TrimSpace(rest[:end])
		rest = rest[end+3:]
		if (lang == "" || lang == "json") && strings.HasPrefix(block, "{") {
			out = append(out, block)
		}
	}

	// Fallback: outermost braces if no fenced block succeeded.
	if first := strings.IndexByte(text, '{'); first >= 0 {
		if last := strings.LastIndexByte(text, '}'); last > first {
			out = append(out, text[first:last+1])
		}
	}
	return out
}
