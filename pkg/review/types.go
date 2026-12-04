// Package review implements headless PR review orchestration on top of `pi --mode rpc`.
package review

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
)

// Request defines the inputs passed from the GitHub Action step to agentrunnerd.
type Request struct {
	Workspace     string `json:"workspace"`
	EventPath     string `json:"eventPath,omitempty"`
	EventName     string `json:"eventName,omitempty"`
	Instructions  string `json:"instructions"`
	FailOn        string `json:"failOn,omitempty"` // none | warning | error
	Output        string `json:"output,omitempty"` // pr-review | suggest | comment | issue-comment | release-draft | branch-commit | revert-pr | stdout
	Repo          string `json:"repo,omitempty"`
	RunID         string `json:"runId,omitempty"`
	PRNumber      int    `json:"prNumber,omitempty"`
	IssueNumber   int    `json:"issueNumber,omitempty"`
	WorkflowRunID int64  `json:"workflowRunId,omitempty"`
	BaseRef       string `json:"baseRef,omitempty"`
	HeadRef       string `json:"headRef,omitempty"`
	HeadSHA       string `json:"headSha,omitempty"`
	TargetBranch  string `json:"targetBranch,omitempty"`
	OpenPR        bool   `json:"openPr,omitempty"`
	// AllowDirty opts in to accepting pre-existing uncommitted changes in the
	// workspace before a write-branch run (e.g. a WIP patch restored from a
	// resumed run). Default false preserves the strict pre-run dirty guard.
	AllowDirty bool `json:"allowDirty,omitempty"`
	// ForceWithLease opts the post-run push into a `--force-with-lease` push.
	// It is required after a `git rebase origin/<base_ref>` (used to resolve
	// merge conflicts against the base branch), since rebased history cannot be
	// reached by a plain fast-forward push. Default false preserves the
	// non-force push and the dirty-worktree requirement.
	// When true, BaseRef must be set: the rebased commits are validated
	// against `<baseRef>...HEAD`, and an empty or unresolvable base fails
	// closed rather than pushing unvalidated rebased commits.
	ForceWithLease bool   `json:"forceWithLease,omitempty"`
	Tag            string `json:"tag,omitempty"`
	Environment    string `json:"environment,omitempty"`
	EnvironmentURL string `json:"environmentUrl,omitempty"`
	// Model is an optional per-run model override. When set and different from
	// the deployment's configured model, the runner must reject it unless it is
	// an exact match in the configured allowedModels allowlist.
	Model     string `json:"model,omitempty"`
	SessionID string `json:"sessionId,omitempty"`
	// PriorBotThreads carries the pre-fetched unresolved bot review threads for
	// this run. It is populated by the runner before the prompt is built and is
	// never deserialized from the wire body.
	PriorBotThreads []ReviewThread `json:"-"`
	// PostOnFail suppresses posting entirely when the verdict is APPROVE.
	// It applies only to non-write outputs (e.g. pr-review, comment); write
	// outputs (branch-commit, revert-pr) always post so approved runs still
	// commit and push. When false (default), the result is always posted
	// (for non-stdout outputs).
	PostOnFail bool `json:"postOnFail,omitempty"`
	// LogOut is the run's streamed log writer, populated by the runner before
	// PostReview is called. It receives fail-open warnings (e.g. thread
	// resolution failures) and is never deserialized from the wire body.
	LogOut io.Writer `json:"-"`
}

// Comment represents an inline review finding returned by pi.
type Comment struct {
	Path       string `json:"path"`
	StartLine  int    `json:"startLine,omitempty"`
	Line       int    `json:"line"`
	Severity   string `json:"severity"` // info | warning | error
	Body       string `json:"body"`
	Suggestion string `json:"suggestion,omitempty"`
}

// UnmarshalJSON accepts either a JSON object with the standard Comment fields
// or a plain string, which decodes as an info comment whose body is the string.
func (c *Comment) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		c.Severity = "info"
		c.Body = s
		return nil
	}
	type alias Comment
	var a alias
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	*c = Comment(a)
	return nil
}

// Result is the structured JSON payload emitted by pi at the end of a run.
type Result struct {
	Verdict        string    `json:"verdict"` // APPROVE | COMMENT | REQUEST_CHANGES
	Title          string    `json:"title,omitempty"`
	Summary        string    `json:"summary"`
	Body           string    `json:"body,omitempty"`
	Comments       []Comment `json:"comments"`
	OpenedPRNumber int       `json:"-"`
	// ResolvedThreadIds lists the IDs of prior bot review threads the reviewer
	// confirmed as resolved against the current diff. Each ID is validated
	// against the pre-fetched allowlist before resolution is attempted.
	ResolvedThreadIds []string `json:"resolvedThreadIds,omitempty"`
	// PendingResolvedThreadIds lists the allowlisted IDs from ResolvedThreadIds
	// that could not be resolved in-pod (e.g. the token lacks contents:write).
	// It is set by the poster and never emitted by pi.
	PendingResolvedThreadIds []string `json:"-"`
}

// Outcome summarizes a completed review step for the caller.
type Outcome struct {
	SessionID string  `json:"sessionId,omitempty"`
	PRNumber  int     `json:"prNumber,omitempty"`
	Result    *Result `json:"result"`
	ExitCode  int     `json:"exitCode"`
	Turns     int     `json:"turns"`
	// PendingResolvedThreadIds carries the allowlisted thread IDs that could not
	// be resolved in-pod, so an isolated post-review job can resolve them.
	PendingResolvedThreadIds []string `json:"pendingResolvedThreadIds,omitempty"`
}

// ShouldFail reports whether any comment meets the configured fail-on threshold.
func (r *Result) ShouldFail(failOn string) bool {
	if r == nil {
		return false
	}
	threshold := severityRank(failOn)
	if threshold == 0 {
		return false
	}
	for _, c := range r.Comments {
		if severityRank(c.Severity) >= threshold {
			return true
		}
	}
	return false
}

func severityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "none", "":
		return 0
	case "info":
		return 1
	case "warning", "warn":
		return 2
	case "error":
		return 3
	default:
		return 3
	}
}
