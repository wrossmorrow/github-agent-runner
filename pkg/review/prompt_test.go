package review

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wrossmorrow/github-agent-runner/api/v1alpha1"
)

func TestDefaultReviewerSystemPromptVerdictRules(t *testing.T) {
	for _, want := range []string{
		"APPROVE",
		"REQUEST_CHANGES",
		"COMMENT",
		"zero error findings and zero warning findings",
		"only info notes",
		"at least one error finding",
		"warning-only findings",
	} {
		if !strings.Contains(DefaultReviewerSystemPrompt, want) {
			t.Errorf("DefaultReviewerSystemPrompt missing verdict rule %q:\n%s", want, DefaultReviewerSystemPrompt)
		}
	}
}

func TestDefaultSuggestSystemPromptVerdictRules(t *testing.T) {
	for _, want := range []string{
		"APPROVE",
		"REQUEST_CHANGES",
		"COMMENT",
		"zero error findings and zero warning findings",
		"only info notes",
		"at least one error finding",
		"warning-only findings",
	} {
		if !strings.Contains(DefaultSuggestSystemPrompt, want) {
			t.Errorf("DefaultSuggestSystemPrompt missing verdict rule %q:\n%s", want, DefaultSuggestSystemPrompt)
		}
	}
}

func TestDefaultSuggestSystemPromptSuggestionDiscipline(t *testing.T) {
	for _, want := range []string{
		"rendered verbatim inside a GitHub \"suggestion\" code block",
		"exact, drop-in replacement lines with matching indentation",
		"never English prose",
		"OMIT \"suggestion\" entirely",
		"not a verbatim code edit",
		`"suggestion": "optional exact replacement code rendered verbatim (never prose; omit if not a verbatim code edit)"`,
	} {
		if !strings.Contains(DefaultSuggestSystemPrompt, want) {
			t.Errorf("DefaultSuggestSystemPrompt missing suggestion discipline %q:\n%s", want, DefaultSuggestSystemPrompt)
		}
	}
}

func TestFormatSuggestNudgePromptSuggestionDiscipline(t *testing.T) {
	for _, want := range []string{
		"rendered verbatim inside a GitHub \"suggestion\" code block",
		"exact, drop-in replacement lines with matching indentation",
		"never English prose",
		"omit \"suggestion\" entirely",
		"not a verbatim code edit",
		"optional exact replacement code rendered verbatim",
	} {
		if !strings.Contains(formatSuggestNudgePrompt, want) {
			t.Errorf("formatSuggestNudgePrompt missing suggestion discipline %q:\n%s", want, formatSuggestNudgePrompt)
		}
	}
	// The non-suggest nudge prompt must not carry the suggest-only discipline.
	if strings.Contains(formatNudgePrompt, "drop-in replacement lines") {
		t.Errorf("formatNudgePrompt should not enforce suggestion discipline:\n%s", formatNudgePrompt)
	}
}

func TestDefaultWriteBranchSystemPromptStatusContract(t *testing.T) {
	for _, want := range []string{
		"COMPLETED",
		"NOOP",
		`"status": "COMPLETED" | "NOOP"`,
		"there is legitimately nothing to do",
		"Do not invent edits",
		"NOOP requires \"summary\" explaining why there is nothing to do",
	} {
		if !strings.Contains(DefaultWriteBranchSystemPrompt, want) {
			t.Errorf("DefaultWriteBranchSystemPrompt missing status contract %q:\n%s", want, DefaultWriteBranchSystemPrompt)
		}
	}
	// Writer prompts must not ask for a reviewer verdict JSON key.
	for _, forbidden := range []string{`"verdict"`} {
		if strings.Contains(DefaultWriteBranchSystemPrompt, forbidden) {
			t.Errorf("DefaultWriteBranchSystemPrompt must not carry the %s key:\n%s", forbidden, DefaultWriteBranchSystemPrompt)
		}
	}
}

func TestExtractReviewResultWriterStatus(t *testing.T) {
	text := "Done.\n```json\n{\"status\":\"NOOP\",\"title\":\"chore: sync\",\"summary\":\"Already up to date\",\"comments\":[]}\n```"
	res, err := ExtractReviewResult(text, OutputBranchCommit)
	if err != nil {
		t.Fatalf("ExtractReviewResult: %v", err)
	}
	if res.Status != "NOOP" {
		t.Fatalf("status = %q, want NOOP", res.Status)
	}
	if res.Verdict != "" {
		t.Fatalf("verdict = %q, want empty for writer status payload", res.Verdict)
	}
}

// A status-only payload must not satisfy the reviewer contract: non-write
// outputs require a verdict so a stray "status" key cannot parse into an
// empty verdict that would post a COMMENT with no content.
func TestExtractReviewResultStatusOnlyRejectedForReviewerOutput(t *testing.T) {
	text := `{"status":"NOOP","summary":"stray status key","comments":[]}`
	for _, output := range []string{OutputPRReview, OutputSuggest, OutputStdout, OutputComment} {
		if _, err := ExtractReviewResult(text, output); err == nil {
			t.Fatalf("ExtractReviewResult(%q) accepted a status-only payload for output %q", text, output)
		}
	}
}

func TestFormatNudgePromptsVerdictRules(t *testing.T) {
	for name, prompt := range map[string]string{
		"formatNudgePrompt":        formatNudgePrompt,
		"formatSuggestNudgePrompt": formatSuggestNudgePrompt,
	} {
		for _, want := range []string{
			"APPROVE",
			"REQUEST_CHANGES",
			"COMMENT",
			"zero error and zero warning findings",
			"info-only",
			"at least one error finding",
			"warning-only",
		} {
			if !strings.Contains(prompt, want) {
				t.Errorf("%s missing verdict rule %q:\n%s", name, want, prompt)
			}
		}
	}
}

func TestMapEventApprove(t *testing.T) {
	cases := map[string]string{
		"APPROVE":         "APPROVE",
		"approve":         "APPROVE",
		"  APPROVE  ":     "APPROVE",
		"REQUEST_CHANGES": "REQUEST_CHANGES",
		"request_changes": "REQUEST_CHANGES",
		"COMMENT":         "COMMENT",
		"":                "COMMENT",
		"not-a-verdict":   "COMMENT",
	}
	for verdict, want := range cases {
		if got := mapEvent(verdict); got != want {
			t.Errorf("mapEvent(%q) = %q, want %q", verdict, got, want)
		}
	}
}

func TestExtractReviewResultApprove(t *testing.T) {
	text := "Some preamble\n```json\n{\"verdict\":\"APPROVE\",\"summary\":\"Clean\",\"comments\":[{\"path\":\"a.go\",\"line\":3,\"severity\":\"info\",\"body\":\"nit\"}]}\n```"
	res, err := ExtractReviewResult(text, OutputPRReview)
	if err != nil {
		t.Fatalf("ExtractReviewResult: %v", err)
	}
	if res.Verdict != "APPROVE" {
		t.Fatalf("verdict = %q, want APPROVE", res.Verdict)
	}
	if len(res.Comments) != 1 || res.Comments[0].Severity != "info" {
		t.Fatalf("comments = %+v, want single info comment", res.Comments)
	}
	if got := mapEvent(res.Verdict); got != "APPROVE" {
		t.Fatalf("mapEvent(extracted verdict) = %q, want APPROVE", got)
	}
}

func TestCommentUnmarshalJSON(t *testing.T) {
	// Plain string entries decode as info comments.
	var c Comment
	if err := json.Unmarshal([]byte(`"note 1"`), &c); err != nil {
		t.Fatalf("json.Unmarshal(string): %v", err)
	}
	if c.Severity != "info" || c.Body != "note 1" {
		t.Fatalf("plain string decoded as %+v, want Severity=info Body=note 1", c)
	}

	// JSON objects decode identically to the existing struct.
	var o Comment
	if err := json.Unmarshal([]byte(`{"path":"a.go","line":3,"severity":"warning","body":"looks off","suggestion":"fix it"}`), &o); err != nil {
		t.Fatalf("json.Unmarshal(object): %v", err)
	}
	if o.Path != "a.go" || o.Line != 3 || o.Severity != "warning" || o.Body != "looks off" || o.Suggestion != "fix it" {
		t.Fatalf("object decoded as %+v, want full struct", o)
	}
}

func TestExtractReviewResultPlainStringComments(t *testing.T) {
	text := `{"verdict":"COMMENT","summary":"noted","comments":["note 1","note 2",{"path":"pkg/a.go","line":12,"severity":"warning","body":"tighten this"}]}`
	res, err := ExtractReviewResult(text, OutputPRReview)
	if err != nil {
		t.Fatalf("ExtractReviewResult: %v", err)
	}
	if len(res.Comments) != 3 {
		t.Fatalf("len(comments) = %d, want 3: %+v", len(res.Comments), res.Comments)
	}
	if res.Comments[0].Severity != "info" || res.Comments[0].Body != "note 1" {
		t.Fatalf("comments[0] = %+v, want info/note 1", res.Comments[0])
	}
	if res.Comments[1].Severity != "info" || res.Comments[1].Body != "note 2" {
		t.Fatalf("comments[1] = %+v, want info/note 2", res.Comments[1])
	}
	if res.Comments[2].Severity != "warning" || res.Comments[2].Body != "tighten this" || res.Comments[2].Path != "pkg/a.go" || res.Comments[2].Line != 12 {
		t.Fatalf("comments[2] = %+v, want standard comment object", res.Comments[2])
	}
}

func TestExtractReviewResultSurfacesParseError(t *testing.T) {
	// Unescaped quotes inside "summary" produce a concrete json.Unmarshal error.
	text := `{"verdict":"APPROVE","summary":"status:"active","comments":[]}`
	_, err := ExtractReviewResult(text, OutputPRReview)
	if err == nil {
		t.Fatal("expected error for malformed JSON")
	}
	if !strings.Contains(err.Error(), "no valid review result JSON") {
		t.Fatalf("error = %q, want it to contain the invalid-output marker", err.Error())
	}
	if !strings.Contains(err.Error(), "invalid character") {
		t.Fatalf("error = %q, want it to contain the concrete JSON parse error", err.Error())
	}
}

func TestExtractReviewResultIgnoresStaleFallbackParseError(t *testing.T) {
	// The outermost-brace fallback candidate fails to parse, but the primary
	// fenced candidate parses cleanly with an empty verdict. The stale
	// fallback error must not be reported as the "last parse error".
	text := "prefix ```json\n{\"summary\":\"x\"}\n``` suffix }"
	_, err := ExtractReviewResult(text, OutputPRReview)
	if err == nil {
		t.Fatal("expected error for missing verdict")
	}
	if !strings.Contains(err.Error(), "no valid review result JSON found") {
		t.Fatalf("error = %q, want invalid-output marker", err.Error())
	}
	if strings.Contains(err.Error(), "last parse error") {
		t.Fatalf("error = %q, want no stale last parse error from the fallback candidate", err.Error())
	}
}

func writeAgentFragment(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAssembleSystemPromptNoFragmentsUsesDefault(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	cases := []struct {
		name   string
		mode   string
		output string
		want   string
	}{
		{"reviewer", v1alpha1.AgentModeReadOnly, OutputPRReview, DefaultReviewerSystemPrompt},
		{"suggest", v1alpha1.AgentModeSuggest, OutputPRReview, DefaultSuggestSystemPrompt},
		{"write-branch", v1alpha1.AgentModeWriteBranch, OutputBranchCommit, DefaultWriteBranchSystemPrompt},
		{"release draft", v1alpha1.AgentModeReadOnly, OutputReleaseDraft, DefaultReleaseNotesSystemPrompt},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := AssembleSystemPrompt([]string{missing, ""}, tc.mode, tc.output)
			if err != nil {
				t.Fatalf("AssembleSystemPrompt: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want built-in default %q", got, tc.want)
			}
		})
	}
}

func TestAssembleSystemPromptPrependsDefaultBeforeNonBaseFragments(t *testing.T) {
	d1 := t.TempDir()
	d2 := t.TempDir()
	writeAgentFragment(t, d1, "15-toolchain-crd.md", "toolchain hints")
	writeAgentFragment(t, d2, "10-org-policy.md", "org policy")

	got, err := AssembleSystemPrompt([]string{d1, d2}, v1alpha1.AgentModeReadOnly, OutputPRReview)
	if err != nil {
		t.Fatalf("AssembleSystemPrompt: %v", err)
	}
	want := DefaultReviewerSystemPrompt + "\n\norg policy\n\ntoolchain hints"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestAssembleSystemPromptBaseFragmentOverridesDefault(t *testing.T) {
	d1 := t.TempDir()
	d2 := t.TempDir()
	writeAgentFragment(t, d1, "15-toolchain-crd.md", "toolchain hints")
	writeAgentFragment(t, d2, "00-base.md", "base override")

	got, err := AssembleSystemPrompt([]string{d1, d2}, v1alpha1.AgentModeReadOnly, OutputPRReview)
	if err != nil {
		t.Fatalf("AssembleSystemPrompt: %v", err)
	}
	want := "base override\n\ntoolchain hints"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if strings.Contains(got, "zero error findings and zero warning findings") {
		t.Fatalf("base fragment should not duplicate the built-in default verdict rules:\n%s", got)
	}
}

func TestAssembleSystemPromptBaseFragmentOverridesDefaultAllModes(t *testing.T) {
	dir := t.TempDir()
	writeAgentFragment(t, dir, "00-base.md", "custom base prompt")

	got, err := AssembleSystemPrompt([]string{dir}, v1alpha1.AgentModeWriteBranch, OutputBranchCommit)
	if err != nil {
		t.Fatalf("AssembleSystemPrompt: %v", err)
	}
	if got != "custom base prompt" {
		t.Fatalf("got %q, want %q", got, "custom base prompt")
	}
}

func TestAssembleSystemPromptEmptyFragmentsSkipped(t *testing.T) {
	dir := t.TempDir()
	writeAgentFragment(t, dir, "15-toolchain-crd.md", "   \n\t  ")
	writeAgentFragment(t, dir, "20-deployment.md", "deployment hints")

	got, err := AssembleSystemPrompt([]string{dir}, v1alpha1.AgentModeReadOnly, OutputPRReview)
	if err != nil {
		t.Fatalf("AssembleSystemPrompt: %v", err)
	}
	want := DefaultReviewerSystemPrompt + "\n\ndeployment hints"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestBuildUserPromptPriorBotThreads(t *testing.T) {
	threads := []ReviewThread{
		{ID: "thread-1", Path: "pkg/a.go", Line: 42, Body: "fix the thing\nhere"},
		{ID: "thread-2", Path: "pkg/b.go", Line: 0, Body: "check this"},
	}
	prompt := BuildUserPrompt(Request{
		Instructions: "Verify.",
		PRNumber:     7,
	}, "", false, threads)

	for _, want := range []string{
		"## Prior Unresolved Bot Threads",
		"`thread-1`",
		"`pkg/a.go:42`",
		"fix the thing here",
		"`thread-2`",
		"`pkg/b.go`",
		`"resolvedThreadIds"`,
	} {
		if !strings.Contains(prompt, want) {
			t.Fatalf("prompt missing %q:\n%s", want, prompt)
		}
	}
	if strings.Contains(prompt, "pkg/b.go:0") {
		t.Fatalf("line-less thread must not render ':0':\n%s", prompt)
	}
}

func TestBuildUserPromptWithoutThreadsOmitsSection(t *testing.T) {
	prompt := BuildUserPrompt(Request{
		Instructions: "Verify.",
	}, "", false, nil)
	if strings.Contains(prompt, "Prior Unresolved Bot Threads") {
		t.Fatalf("prompt should not list prior threads:\n%s", prompt)
	}
}

func TestSystemPromptsMentionResolvedThreadIds(t *testing.T) {
	for _, name := range []string{"reviewer", "suggest"} {
		var prompt string
		if name == "reviewer" {
			prompt = DefaultReviewerSystemPrompt
		} else {
			prompt = DefaultSuggestSystemPrompt
		}
		if !strings.Contains(prompt, "resolvedThreadIds") {
			t.Errorf("%s system prompt missing resolvedThreadIds guidance:\n%s", name, prompt)
		}
		if !strings.Contains(prompt, "prior unresolved bot review threads") {
			t.Errorf("%s system prompt missing prior-thread wording:\n%s", name, prompt)
		}
	}
}

func TestBuildUserPromptHeadingByOutput(t *testing.T) {
	cases := []struct {
		output string
		want   string
	}{
		{OutputBranchCommit, "## Task Request\n"},
		{OutputRevertPR, "## Task Request\n"},
		{OutputReleaseDraft, "## Release Notes Request\n"},
		{OutputPRReview, "## Review Request\n"},
		{OutputSuggest, "## Review Request\n"},
		{"", "## Review Request\n"},
	}
	for _, tc := range cases {
		got := BuildUserPrompt(Request{
			Output:       tc.output,
			Instructions: "Do work.",
		}, "", false, nil)
		if !strings.HasPrefix(got, tc.want) {
			t.Errorf("BuildUserPrompt(output=%q) started with %q, want prefix %q", tc.output, got, tc.want)
		}
	}
}

func TestDefaultWriteBranchSystemPromptThreadRepliesGuidance(t *testing.T) {
	for _, want := range []string{
		"threadReplies",
		"Never invent comment ids",
		"only reply to ids from the provided list",
		`Omit "threadReplies" entirely if there is nothing to reply to`,
		`{"commentID":`,
		`"body":`,
	} {
		if !strings.Contains(DefaultWriteBranchSystemPrompt, want) {
			t.Errorf("DefaultWriteBranchSystemPrompt missing thread-reply guidance %q:\n%s", want, DefaultWriteBranchSystemPrompt)
		}
	}
}

// The writer schema example in the prompt must parse and match the Result
// shape: the threadReplies example entry carries the exact {commentID, body}
// wire keys decoded by Result.ThreadReplies.
func TestDefaultWriteBranchSystemPromptSchemaExampleMatchesResultShape(t *testing.T) {
	idx := strings.Index(DefaultWriteBranchSystemPrompt, "{")
	if idx < 0 {
		t.Fatalf("writer prompt has no JSON schema example:\n%s", DefaultWriteBranchSystemPrompt)
	}
	example := strings.TrimSpace(DefaultWriteBranchSystemPrompt[idx:])
	// Normalize the status union literal ("COMPLETED" | "NOOP") to a single
	// value so the documented example parses as JSON.
	example = strings.ReplaceAll(example, `"COMPLETED" | "NOOP"`, `"COMPLETED"`)

	var keys map[string]json.RawMessage
	if err := json.Unmarshal([]byte(example), &keys); err != nil {
		t.Fatalf("writer prompt schema example does not parse as JSON: %v\n%s", err, example)
	}
	for _, key := range []string{"status", "title", "summary", "threadReplies", "comments"} {
		if _, ok := keys[key]; !ok {
			t.Errorf("writer prompt schema example missing key %q:\n%s", key, example)
		}
	}
	var replies []ThreadReply
	if err := json.Unmarshal(keys["threadReplies"], &replies); err != nil {
		t.Fatalf("threadReplies example does not decode into []ThreadReply: %v\n%s", err, example)
	}
	if len(replies) != 1 || strings.TrimSpace(replies[0].CommentID) == "" || strings.TrimSpace(replies[0].Body) == "" {
		t.Fatalf("threadReplies example = %+v, want one entry with commentID and body", replies)
	}
}

// Reviewer prompts must stay untouched: thread-reply guidance only exists on
// the writer prompt surface.
func TestReviewerPromptsDoNotMentionThreadReplies(t *testing.T) {
	for name, prompt := range map[string]string{
		"reviewer": DefaultReviewerSystemPrompt,
		"suggest":  DefaultSuggestSystemPrompt,
	} {
		if strings.Contains(prompt, "threadReplies") {
			t.Errorf("%s system prompt must not mention threadReplies:\n%s", name, prompt)
		}
		if strings.Contains(prompt, "Never invent comment ids") {
			t.Errorf("%s system prompt must not carry writer thread-reply wording:\n%s", name, prompt)
		}
	}
}

func TestBuildUserPromptWriterThreadRepliesAllowlist(t *testing.T) {
	prompt := BuildUserPrompt(Request{
		Output:                OutputBranchCommit,
		Instructions:          "Fix the review feedback.",
		PriorReviewCommentIDs: []string{"101", "102"},
	}, "", false, nil)

	for _, want := range []string{
		"## Inline Review Comments",
		"`101`",
		"`102`",
		`"threadReplies"`,
		"Never invent comment ids",
	} {
		if !strings.Contains(prompt, want) {
			t.Fatalf("writer prompt missing %q:\n%s", want, prompt)
		}
	}

	// Empty allowlist omits the section entirely.
	empty := BuildUserPrompt(Request{
		Output:       OutputBranchCommit,
		Instructions: "Fix the review feedback.",
	}, "", false, nil)
	if strings.Contains(empty, "Inline Review Comments") {
		t.Fatalf("prompt should not list comment IDs when the allowlist is empty:\n%s", empty)
	}

	// Reviewer outputs must not render the writer allowlist section even when
	// the field is populated.
	reviewer := BuildUserPrompt(Request{
		Output:                OutputPRReview,
		Instructions:          "Review.",
		PriorReviewCommentIDs: []string{"101"},
	}, "", false, nil)
	if strings.Contains(reviewer, "Inline Review Comments") {
		t.Fatalf("reviewer prompt must not list comment IDs:\n%s", reviewer)
	}

	// revert-pr opens a fresh PR and never posts replies, so it must not get
	// the allowlist section even when the field is populated.
	revert := BuildUserPrompt(Request{
		Output:                OutputRevertPR,
		Instructions:          "Revert the merged PR.",
		PRNumber:              42,
		PriorReviewCommentIDs: []string{"101"},
	}, "", false, nil)
	if strings.Contains(revert, "Inline Review Comments") {
		t.Fatalf("revert-pr prompt must not list comment IDs:\n%s", revert)
	}
	if strings.Contains(revert, "threadReplies") {
		t.Fatalf("revert-pr prompt must not offer threadReplies:\n%s", revert)
	}
}
