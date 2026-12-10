package review

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNormalizeCommentPath(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"./pkg/a.go", "pkg/a.go"},
		{"/pkg/a.go", "pkg/a.go"},
		{"pkg/./a.go", "pkg/a.go"},
		{`.\pkg\a.go`, "pkg/a.go"},
		{"../escape.go", ""},
		{"", ""},
		{".", ""},
	}
	for _, tc := range cases {
		if got := normalizeCommentPath(tc.in); got != tc.want {
			t.Errorf("normalizeCommentPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestParseDiffLines(t *testing.T) {
	diff := `diff --git a/pkg/a.go b/pkg/a.go
index 1111111..2222222 100644
--- a/pkg/a.go
+++ b/pkg/a.go
@@ -10,4 +10,5 @@ func hello() {
 	line10()
-	removed()
+	added11()
+	added12()
 	line13()
diff --git a/deleted.go b/deleted.go
deleted file mode 100644
index 1111111..0000000
--- a/deleted.go
+++ /dev/null
@@ -1,2 +0,0 @@
-package deleted
-var x = 1
`
	valid := parseDiffLines(diff)
	lines, ok := valid["pkg/a.go"]
	if !ok {
		t.Fatalf("expected pkg/a.go in parsed diff, got %#v", valid)
	}
	for _, want := range []int{10, 11, 12, 13} {
		if _, ok := lines[want]; !ok {
			t.Errorf("expected line %d to be valid in pkg/a.go, got %#v", want, lines)
		}
	}
	if _, ok := lines[14]; ok {
		t.Errorf("did not expect line 14 in pkg/a.go")
	}
	if _, ok := valid["deleted.go"]; ok {
		t.Errorf("did not expect deleted.go (/dev/null) in valid diff lines")
	}
}

func TestPartitionCommentsAndBodyFormatting(t *testing.T) {
	validLines := map[string]map[int]int{
		"pkg/a.go": {12: 1},
	}
	comments := []Comment{
		{Path: "./pkg/a.go", Line: 12, Severity: "error", Body: "Inline normalized path"},
		{Path: "pkg/a.go", Line: 99, Severity: "warning", Body: "Line outside hunk"},
		{Path: "unchanged.go", Line: 5, Severity: "info", Body: "Unchanged file"},
		{Path: "pkg/a.go", Line: 0, Severity: "info", Body: "File-level note"},
	}

	inline, offDiff := partitionComments(comments, validLines)
	if len(inline) != 1 || inline[0].Path != "pkg/a.go" || inline[0].Line != 12 {
		t.Fatalf("unexpected inline comments: %+v", inline)
	}
	if len(offDiff) != 3 {
		t.Fatalf("expected 3 offDiff comments, got %d: %+v", len(offDiff), offDiff)
	}

	res := &Result{
		Verdict:  "REQUEST_CHANGES",
		Summary:  "Found issues.",
		Comments: comments,
	}
	body := formatPRReviewBody(res, inline, offDiff)
	if !strings.Contains(body, "### Findings") || !strings.Contains(body, "Inline normalized path") {
		t.Fatalf("missing Findings section in body:\n%s", body)
	}
	if !strings.Contains(body, "### Notes outside the diff") ||
		!strings.Contains(body, "`pkg/a.go:99`") ||
		!strings.Contains(body, "`unchanged.go:5`") ||
		!strings.Contains(body, "`pkg/a.go`") {
		t.Fatalf("missing Notes outside the diff entries in body:\n%s", body)
	}
}

func TestFormatWriteRunMarkdown(t *testing.T) {
	md := formatWriteRunMarkdown(&Result{
		Status:  RunStatusCompleted,
		Summary: "Fixed the thing",
		Comments: []Comment{
			{Path: "a.go", Line: 3, Severity: "info", Body: "note"},
		},
	})
	if !strings.Contains(md, "**Status:** `COMPLETED`") {
		t.Fatalf("missing status header:\n%s", md)
	}
	if strings.Contains(md, "Verdict") {
		t.Fatalf("write-run markdown must not carry a verdict:\n%s", md)
	}
	if !strings.Contains(md, "Fixed the thing") || !strings.Contains(md, "a.go") {
		t.Fatalf("missing summary/comments:\n%s", md)
	}

	// Empty status defaults to COMPLETED; NOOP renders as-is.
	if md := formatWriteRunMarkdown(&Result{Summary: "done"}); !strings.Contains(md, "**Status:** `COMPLETED`") {
		t.Fatalf("empty status should default to COMPLETED:\n%s", md)
	}
	if md := formatWriteRunMarkdown(&Result{Status: "noop", Summary: "nothing"}); !strings.Contains(md, "**Status:** `NOOP`") {
		t.Fatalf("lowercase noop should normalize to NOOP:\n%s", md)
	}
}

func TestNormalizeWriterStatus(t *testing.T) {
	cases := map[string]string{
		"COMPLETED": RunStatusCompleted,
		"completed": RunStatusCompleted,
		"  NOOP\n":  RunStatusNOOP,
		"":          "",
		"APPROVE":   "",
		"BLOCKED":   "",
		"GARBAGE":   "",
	}
	for in, want := range cases {
		if got := normalizeWriterStatus(in); got != want {
			t.Errorf("normalizeWriterStatus(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestGhPoster422Fallback(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("ghs_test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	captureFile := filepath.Join(dir, "requests.jsonl")
	ghScript := filepath.Join(dir, "fake-gh.sh")
	script := `#!/bin/sh
payload="$(cat)"
printf '%s\n' "$payload" >> "` + captureFile + `"
if printf '%s' "$payload" | grep -q '"line":99'; then
  echo "gh: Unprocessable Entity (HTTP 422)" >&2
  exit 1
fi
exit 0
`
	if err := os.WriteFile(ghScript, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	poster := &GhPoster{TokenFile: tokenFile, GHBin: ghScript}
	err := poster.PostReview(context.Background(), Request{
		Repo:      "org/repo",
		PRNumber:  7,
		Output:    "pr-review",
		SessionID: "sess-abc-123",
	}, &Result{
		Verdict: "REQUEST_CHANGES",
		Summary: "Needs changes",
		Comments: []Comment{
			{Path: "./pkg/a.go", Line: 99, Severity: "error", Body: "Outside hunk"},
		},
	})
	if err != nil {
		t.Fatalf("expected 422 fallback to succeed, got %v", err)
	}

	raw, err := os.ReadFile(captureFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 gh invocations (initial + 422 fallback), got %d:\n%s", len(lines), string(raw))
	}

	var retry map[string]any
	if err := json.Unmarshal([]byte(lines[1]), &retry); err != nil {
		t.Fatalf("unmarshal retry payload: %v", err)
	}
	comments, _ := retry["comments"].([]any)
	if len(comments) != 0 {
		t.Fatalf("expected fallback retry to send empty comments[], got %#v", retry["comments"])
	}
	body, _ := retry["body"].(string)
	if !strings.Contains(body, "Outside hunk") || !strings.Contains(body, "<!-- agentrunner-session: sess-abc-123 -->") {
		t.Fatalf("expected fallback body to preserve findings and session footer, got:\n%s", body)
	}
}

func TestCheckOutputSupport(t *testing.T) {
	for _, okOut := range []string{"", OutputStdout, OutputPRReview, OutputComment, OutputIssueComment, OutputReleaseDraft, OutputSuggest, OutputBranchCommit, OutputRevertPR} {
		if err := CheckOutputSupport(okOut); err != nil {
			t.Errorf("CheckOutputSupport(%q) unexpected error: %v", okOut, err)
		}
	}
	for _, futureOut := range []string{OutputDeploymentStatus} {
		err := CheckOutputSupport(futureOut)
		if !errors.Is(err, ErrOutputNotImplemented) {
			t.Errorf("CheckOutputSupport(%q) = %v, want ErrOutputNotImplemented", futureOut, err)
		}
	}
	unknownErr := CheckOutputSupport("unknown-target")
	if unknownErr == nil || errors.Is(unknownErr, ErrOutputNotImplemented) {
		t.Errorf("expected plain error for unknown output, got %v", unknownErr)
	}
}

func TestGhPosterIssueComment(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("ghs_test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	argsFile := filepath.Join(dir, "args.txt")
	ghScript := filepath.Join(dir, "fake-gh.sh")
	script := `#!/bin/sh
printf '%s\n' "$*" > "` + argsFile + `"
`
	if err := os.WriteFile(ghScript, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	poster := &GhPoster{TokenFile: tokenFile, GHBin: ghScript}
	cases := []struct {
		name string
		req  Request
		want string
	}{
		{
			name: "explicit IssueNumber",
			req: Request{
				Repo:        "org/repo",
				IssueNumber: 88,
				Output:      OutputIssueComment,
			},
			want: "issue comment 88 --repo org/repo",
		},
		{
			name: "PRNumber fallback when IssueNumber unset",
			req: Request{
				Repo:     "org/repo",
				PRNumber: 42,
				Output:   OutputIssueComment,
			},
			want: "issue comment 42 --repo org/repo",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := poster.PostReview(context.Background(), tc.req, &Result{
				Verdict: "COMMENT",
				Summary: "Reproduced bug locally.",
			})
			if err != nil {
				t.Fatalf("PostReview issue-comment failed: %v", err)
			}

			raw, err := os.ReadFile(argsFile)
			if err != nil {
				t.Fatal(err)
			}
			got := string(raw)
			if !strings.Contains(got, tc.want) {
				t.Fatalf("expected %q, got %q", tc.want, got)
			}
		})
	}
}

func TestGhPosterReleaseDraft(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("ghs_test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	argsLog := filepath.Join(dir, "args.log")
	notesLog := filepath.Join(dir, "notes.md")
	stateFile := filepath.Join(dir, "view_state")
	ghScript := filepath.Join(dir, "fake-gh.sh")
	script := `#!/bin/sh
printf '%s\n' "$*" >> "` + argsLog + `"
if [ "$1" = "release" ] && [ "$2" = "view" ]; then
  state="$(cat "` + stateFile + `" 2>/dev/null || echo missing)"
  if [ "$state" = "draft" ]; then
    echo '{"isDraft":true}'
    exit 0
  fi
  if [ "$state" = "published" ]; then
    echo '{"isDraft":false}'
    exit 0
  fi
  echo "release not found" >&2
  exit 1
fi
cat > "` + notesLog + `"
`
	if err := os.WriteFile(ghScript, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	poster := &GhPoster{TokenFile: tokenFile, GHBin: ghScript}
	res := &Result{
		Verdict: "COMMENT",
		Title:   "v0.1.0",
		Summary: "Initial release",
		Body:    "## Features\n- Added `release-draft`",
	}

	t.Run("creates new draft release", func(t *testing.T) {
		_ = os.Remove(argsLog)
		_ = os.WriteFile(stateFile, []byte("missing"), 0o600)
		if err := poster.PostReview(context.Background(), Request{Repo: "org/repo", Tag: "v0.1.0", Output: OutputReleaseDraft}, res); err != nil {
			t.Fatalf("PostReview create draft failed: %v", err)
		}
		argsRaw, _ := os.ReadFile(argsLog)
		if !strings.Contains(string(argsRaw), "release create v0.1.0 --repo org/repo --draft --verify-tag --title v0.1.0 --notes-file -") {
			t.Fatalf("unexpected gh create args: %q", string(argsRaw))
		}
		notesRaw, _ := os.ReadFile(notesLog)
		if !strings.Contains(string(notesRaw), "Added `release-draft`") {
			t.Fatalf("unexpected release notes stdin: %q", string(notesRaw))
		}
	})

	t.Run("edits existing draft release", func(t *testing.T) {
		_ = os.Remove(argsLog)
		_ = os.WriteFile(stateFile, []byte("draft"), 0o600)
		if err := poster.PostReview(context.Background(), Request{Repo: "org/repo", Tag: "v0.1.0", Output: OutputReleaseDraft}, res); err != nil {
			t.Fatalf("PostReview edit draft failed: %v", err)
		}
		argsRaw, _ := os.ReadFile(argsLog)
		if !strings.Contains(string(argsRaw), "release edit v0.1.0 --repo org/repo --draft --title v0.1.0 --notes-file -") {
			t.Fatalf("unexpected gh edit args: %q", string(argsRaw))
		}
	})

	t.Run("refuses to overwrite published release", func(t *testing.T) {
		_ = os.Remove(argsLog)
		_ = os.WriteFile(stateFile, []byte("published"), 0o600)
		err := poster.PostReview(context.Background(), Request{Repo: "org/repo", Tag: "v0.1.0", Output: OutputReleaseDraft}, res)
		if err == nil || !strings.Contains(err.Error(), "published release") {
			t.Fatalf("expected published release error, got %v", err)
		}
		argsRaw, _ := os.ReadFile(argsLog)
		if strings.Contains(string(argsRaw), "release edit") || strings.Contains(string(argsRaw), "release create") {
			t.Fatalf("should not call edit or create on published release: %q", string(argsRaw))
		}
	})

	t.Run("rejects leading-dash tag before invoking gh", func(t *testing.T) {
		_ = os.Remove(argsLog)
		err := poster.PostReview(context.Background(), Request{Repo: "org/repo", Tag: "--help", Output: OutputReleaseDraft}, res)
		if err == nil || !strings.Contains(err.Error(), "invalid release tag") {
			t.Fatalf("expected invalid release tag error, got %v", err)
		}
		if _, statErr := os.Stat(argsLog); !os.IsNotExist(statErr) {
			t.Fatalf("gh should not have been invoked for --help tag, stat err=%v", statErr)
		}
	})

	t.Run("redacts secret in agent-derived title", func(t *testing.T) {
		secret := "gw-" + strings.Repeat("S", 40)
		t.Setenv("AGENT_GATEWAY_TOKEN", secret)
		redPoster := &GhPoster{TokenFile: tokenFile, GHBin: ghScript, Redactor: NewSecretRedactor(Config{})}
		secretRes := &Result{
			Verdict: "COMMENT",
			Title:   "v0.1.0 ships token " + secret,
			Summary: "Initial release",
			Body:    "Release notes",
		}
		_ = os.Remove(argsLog)
		_ = os.WriteFile(stateFile, []byte("missing"), 0o600)
		if err := redPoster.PostReview(context.Background(), Request{Repo: "org/repo", Tag: "v0.1.0", Output: OutputReleaseDraft}, secretRes); err != nil {
			t.Fatalf("PostReview create draft failed: %v", err)
		}
		argsRaw, _ := os.ReadFile(argsLog)
		if strings.Contains(string(argsRaw), secret) {
			t.Fatalf("secret survived in release --title args: %q", string(argsRaw))
		}
		if !strings.Contains(string(argsRaw), "--title v0.1.0 ships token "+redactedPlaceholder+" --notes-file -") {
			t.Fatalf("expected redacted release title, got %q", string(argsRaw))
		}
	})
}

func TestToGitHubCommentsSuggestions(t *testing.T) {
	validLines := map[string]map[int]int{
		"pkg/a.go": {10: 1, 11: 1, 12: 1, 20: 2},
	}
	comments := []Comment{
		{
			Path:       "pkg/a.go",
			Line:       20,
			Severity:   "info",
			Body:       "Add doc comment",
			Suggestion: "// Foo bars.\nfunc Foo() {}",
		},
		{
			Path:       "pkg/a.go",
			StartLine:  10,
			Line:       12,
			Severity:   "warning",
			Body:       "Simplify snippet",
			Suggestion: "code := \"```go\\nhi\\n```\"",
		},
		{
			Path:       "pkg/a.go",
			StartLine:  5, // outside diff hunk
			Line:       12,
			Severity:   "warning",
			Body:       "Off-hunk start line",
			Suggestion: "fixed()",
		},
		{
			Path:       "pkg/a.go",
			StartLine:  15, // inverted range (startLine > line)
			Line:       12,
			Severity:   "warning",
			Body:       "Inverted start line",
			Suggestion: "inverted()",
		},
		{
			Path:       "pkg/a.go",
			StartLine:  12, // hunk 1
			Line:       20, // hunk 2 -> cross-hunk span rejected by GitHub API
			Severity:   "warning",
			Body:       "Cross-hunk span",
			Suggestion: "crossHunk()",
		},
	}

	inline, offDiff := partitionComments(comments, validLines)
	if len(inline) != 2 || len(offDiff) != 3 {
		t.Fatalf("expected 2 inline and 3 offDiff, got inline=%d offDiff=%d", len(inline), len(offDiff))
	}
	if offDiff[0].StartLine != 5 {
		t.Fatalf("expected off-diff multi-line suggestion preserved cleanly, got %+v", offDiff[0])
	}

	ghComments := toGitHubComments(inline, nil)
	if len(ghComments) != 2 {
		t.Fatalf("expected 2 GitHub comments, got %d", len(ghComments))
	}

	// Single-line suggestion has no start_line and uses ```suggestion fence.
	c0 := ghComments[0]
	if _, hasStart := c0["start_line"]; hasStart {
		t.Fatalf("single-line suggestion should not set start_line: %+v", c0)
	}
	body0 := c0["body"].(string)
	if !strings.Contains(body0, "```suggestion\n// Foo bars.\nfunc Foo() {}\n```") {
		t.Fatalf("unexpected single-line suggestion body:\n%s", body0)
	}

	// Multi-line suggestion with embedded triple backticks uses 4-backtick fence and start_line/start_side.
	c1 := ghComments[1]
	if c1["start_line"] != 10 || c1["start_side"] != "RIGHT" || c1["line"] != 12 || c1["side"] != "RIGHT" {
		t.Fatalf("unexpected multi-line range fields: %+v", c1)
	}
	body1 := c1["body"].(string)
	if !strings.Contains(body1, "````suggestion\n") || !strings.HasSuffix(body1, "\n````") {
		t.Fatalf("expected 4-backtick suggestion fence, got:\n%s", body1)
	}

	reviewBody := formatPRReviewBody(&Result{Verdict: "COMMENT", Summary: "S"}, inline, offDiff)
	if !strings.Contains(reviewBody, "crossHunk()") {
		t.Fatalf("expected off-diff suggestion code preserved in review body:\n%s", reviewBody)
	}
	withFooter := appendSessionFooter(reviewBody, "uuid-footer-test")
	if !strings.Contains(withFooter, "<!-- agentrunner-session: uuid-footer-test -->") {
		t.Fatalf("expected session footer in body, got:\n%s", withFooter)
	}
	if unchanged := appendSessionFooter(reviewBody, ""); unchanged != reviewBody {
		t.Fatalf("empty session ID should leave body unchanged")
	}
}

func TestToGitHubCommentsRedactsSuggestion(t *testing.T) {
	// A secret embedded in the agent-authored suggestion (e.g. a token the
	// agent copied from a file it read) must be redacted before fencing, and
	// a configured literal in the suggestion must be redacted too.
	tok := syntheticGitHubClassicToken("ghp_")
	lit := "gw-" + strings.Repeat("S", 40)
	t.Setenv("AGENT_GATEWAY_TOKEN", lit)
	red := NewSecretRedactor(Config{})

	comments := []Comment{
		{
			Path:     "pkg/a.go",
			Line:     5,
			Severity: "error",
			Body:     "Hardcoded credential",
			Suggestion: "apiKey := \"" + tok + "\"\n" +
				"gateway := \"" + lit + "\"",
		},
	}
	ghComments := toGitHubComments(comments, red)
	if len(ghComments) != 1 {
		t.Fatalf("expected 1 GitHub comment, got %d", len(ghComments))
	}
	body := ghComments[0]["body"].(string)
	for _, secret := range []string{tok, lit, "aB3", "SSSS"} {
		if strings.Contains(body, secret) {
			t.Fatalf("secret fragment %q survived suggestion redaction:\n%s", secret, body)
		}
	}
	wantFence := "```suggestion\napiKey := \"" + redactedPlaceholder + "\"\n" +
		"gateway := \"" + redactedPlaceholder + "\"\n```"
	if !strings.Contains(body, wantFence) {
		t.Fatalf("expected redacted suggestion fence %q in body:\n%s", wantFence, body)
	}
}

func TestGhPosterPostOnFailSkipsApprove(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("ghs_test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	captureFile := filepath.Join(dir, "requests.jsonl")
	ghScript := filepath.Join(dir, "fake-gh.sh")
	script := `#!/bin/sh
payload="$(cat)"
printf '%s\n' "$payload" >> "` + captureFile + `"
exit 0
`
	if err := os.WriteFile(ghScript, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	poster := &GhPoster{TokenFile: tokenFile, GHBin: ghScript}
	req := Request{
		Repo:       "org/repo",
		PRNumber:   7,
		Output:     OutputPRReview,
		PostOnFail: true,
	}

	// APPROVE: suppressed entirely (no gh invocation).
	if err := poster.PostReview(context.Background(), req, &Result{
		Verdict: "APPROVE",
		Summary: "looks good",
	}); err != nil {
		t.Fatalf("post-on-fail APPROVE should not fail, got %v", err)
	}
	if raw, _ := os.ReadFile(captureFile); len(raw) > 0 {
		t.Fatalf("expected APPROVE to be suppressed with no gh invocation, got:\n%s", string(raw))
	}

	// COMMENT / REQUEST_CHANGES: posted as usual.
	for _, verdict := range []string{"COMMENT", "REQUEST_CHANGES"} {
		if err := poster.PostReview(context.Background(), req, &Result{
			Verdict: verdict,
			Summary: "needs changes",
			Comments: []Comment{
				{Path: "pkg/a.go", Line: 1, Severity: "warning", Body: "issue"},
			},
		}); err != nil {
			t.Fatalf("post-on-fail %s should post, got %v", verdict, err)
		}
	}

	raw, err := os.ReadFile(captureFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 gh invocations for COMMENT and REQUEST_CHANGES, got %d:\n%s", len(lines), string(raw))
	}
	// Inline comments with severity markers should be forwarded.
	var payload map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	comments, _ := payload["comments"].([]any)
	if len(comments) != 1 {
		t.Fatalf("expected 1 inline comment, got %d", len(comments))
	}
	comment, _ := comments[0].(map[string]any)
	body, _ := comment["body"].(string)
	if !strings.HasPrefix(body, "[WARNING]") {
		t.Fatalf("expected severity marker in inline comment body, got: %q", body)
	}
	reviewBody, _ := payload["body"].(string)
	if !strings.Contains(reviewBody, "needs changes") {
		t.Fatalf("expected findings in posted body, got:\n%s", reviewBody)
	}
}

func TestGhPosterPostOnFailPostsApproveWhenShouldFail(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("ghs_test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	captureFile := filepath.Join(dir, "requests.jsonl")
	ghScript := filepath.Join(dir, "fake-gh.sh")
	script := `#!/bin/sh
payload="$(cat)"
printf '%s\n' "$payload" >> "` + captureFile + `"
exit 0
`
	if err := os.WriteFile(ghScript, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	poster := &GhPoster{TokenFile: tokenFile, GHBin: ghScript}

	for _, tc := range []struct {
		name      string
		failOn    string
		severity  string
		wantEvent string
	}{
		{name: "warning", failOn: "warning", severity: "warning", wantEvent: "COMMENT"},
		{name: "error", failOn: "error", severity: "error", wantEvent: "REQUEST_CHANGES"},
	} {
		_ = os.Remove(captureFile)
		origRes := &Result{
			Verdict: "APPROVE",
			Summary: tc.severity + " present despite approve verdict",
			Comments: []Comment{
				{Path: "pkg/a.go", Line: 2, Severity: tc.severity, Body: "check bounds"},
			},
		}
		err := poster.PostReview(context.Background(), Request{
			Repo:       "org/repo",
			PRNumber:   7,
			Output:     OutputPRReview,
			FailOn:     tc.failOn,
			PostOnFail: true,
		}, origRes)
		if err != nil {
			t.Fatalf("%s: post-on-fail APPROVE with failing %s comment should post, got %v", tc.name, tc.severity, err)
		}
		if origRes.Verdict != "APPROVE" {
			t.Fatalf("%s: caller Result.Verdict mutated to %q, want APPROVE", tc.name, origRes.Verdict)
		}

		raw, err := os.ReadFile(captureFile)
		if err != nil {
			t.Fatalf("%s: expected gh invocation to post failing review: %v", tc.name, err)
		}
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		if len(lines) != 1 {
			t.Fatalf("%s: expected 1 gh invocation, got %d:\n%s", tc.name, len(lines), string(raw))
		}
		var payload map[string]any
		if err := json.Unmarshal([]byte(lines[0]), &payload); err != nil {
			t.Fatalf("%s: unmarshal payload: %v", tc.name, err)
		}
		if got, _ := payload["event"].(string); got != tc.wantEvent {
			t.Fatalf("%s: payload event = %q, want %q", tc.name, got, tc.wantEvent)
		}
	}
}

// newRecordingGH writes a fake gh script that appends every invocation to
// captureFile as a single line (newlines inside arguments are replaced with
// "~" so each invocation is exactly one line).
func newRecordingGH(t *testing.T) (ghScript, captureFile string) {
	t.Helper()
	dir := t.TempDir()
	captureFile = filepath.Join(dir, "gh-calls.log")
	ghScript = filepath.Join(dir, "fake-gh.sh")
	script := "#!/bin/sh\nprintf '%s' \"$*\" | tr '\\n' '~' >> " + shellQuote(captureFile) + "\nprintf '\\n' >> " + shellQuote(captureFile) + "\nexit 0\n"
	if err := os.WriteFile(ghScript, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return ghScript, captureFile
}

// ghCalls reads the fake-gh capture file and decodes "~" back into newlines.
// It returns an empty slice when the file was never written (no invocations).
func ghCalls(t *testing.T, captureFile string) []string {
	t.Helper()
	raw, err := os.ReadFile(captureFile)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		out = append(out, strings.ReplaceAll(line, "~", "\n"))
	}
	return out
}

func TestFormatFixRoundComment(t *testing.T) {
	res := &Result{Status: RunStatusCompleted, Title: "fix: handle nil", Summary: "Guarded the nil deref."}
	body := formatFixRoundComment(res)
	want := "**Status:** `COMPLETED`\n\nfix: handle nil\n\nGuarded the nil deref.\n"
	if body != want {
		t.Fatalf("formatFixRoundComment() =\n%q\nwant\n%q", body, want)
	}
	// The composed body must equal the posted body template when the session
	// footer is appended (no extra model text sneaks in between).
	withFooter := appendSessionFooter(body, "sess-1")
	if !strings.HasSuffix(withFooter, "\n\n<!-- agentrunner-session: sess-1 -->\n") {
		t.Fatalf("expected session footer appended verbatim, got:\n%q", withFooter)
	}

	// Title equal to summary is not duplicated; a title-less result still
	// renders the summary; the status header is normalized.
	if b := formatFixRoundComment(&Result{Status: "completed", Title: "same", Summary: "same"}); b != "**Status:** `COMPLETED`\n\nsame\n\n" {
		t.Fatalf("title==summary should render once, got %q", b)
	}
	if b := formatFixRoundComment(&Result{Status: RunStatusCompleted, Summary: "only summary"}); b != "**Status:** `COMPLETED`\n\nonly summary\n" {
		t.Fatalf("title-less result mismatch, got %q", b)
	}
}

func TestPostFixRoundFeedbackCompletedOnly(t *testing.T) {
	ghScript, captureFile := newRecordingGH(t)
	poster := &GhPoster{GHBin: ghScript}
	req := Request{
		Output:   OutputBranchCommit,
		Repo:     "org/repo",
		PRNumber: 7,
		LogOut:   os.Stderr,
	}

	cases := []struct {
		name     string
		mutate   func(*Request, *Result)
		wantPost bool
	}{
		{name: "COMPLETED posts", mutate: func(*Request, *Result) {}, wantPost: true},
		{name: "NOOP posts nothing", mutate: func(_ *Request, res *Result) { res.Status = RunStatusNOOP }},
		{name: "empty status posts nothing", mutate: func(_ *Request, res *Result) { res.Status = "" }},
		{name: "BLOCKED status posts nothing", mutate: func(_ *Request, res *Result) { res.Status = RunStatusBlocked }},
		{name: "FAILED status posts nothing", mutate: func(_ *Request, res *Result) { res.Status = RunStatusFailed }},
		{name: "PRNumber 0 posts nothing", mutate: func(r *Request, _ *Result) { r.PRNumber = 0 }},
		{name: "revert-pr posts nothing", mutate: func(r *Request, _ *Result) { r.Output = OutputRevertPR }},
		{name: "forceWithLease posts nothing", mutate: func(r *Request, _ *Result) { r.ForceWithLease = true }},
	}
	for _, tc := range cases {
		reqCopy, resCopy := req, &Result{Status: RunStatusCompleted, Title: "fix: x", Summary: "did x"}
		tc.mutate(&reqCopy, resCopy)
		poster.postFixRoundFeedback(context.Background(), ghScript, "", reqCopy, resCopy)
		calls := ghCalls(t, captureFile)
		if tc.wantPost && len(calls) != 1 {
			t.Fatalf("%s: expected 1 gh invocation, got %d: %v", tc.name, len(calls), calls)
		}
		if tc.wantPost && !strings.HasPrefix(calls[0], "pr comment 7 --repo org/repo --body **Status:** `COMPLETED`\n\nfix: x\n\ndid x\n") {
			t.Fatalf("%s: unexpected general comment invocation: %q", tc.name, calls[0])
		}
		if !tc.wantPost && len(calls) != 0 {
			t.Fatalf("%s: expected 0 gh invocations, got %d: %v", tc.name, len(calls), calls)
		}
		// Reset the capture file between cases.
		if err := os.WriteFile(captureFile, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPostFixRoundFeedbackThreadRepliesAllowlist(t *testing.T) {
	ghScript, captureFile := newRecordingGH(t)
	poster := &GhPoster{GHBin: ghScript}
	var logBuf strings.Builder
	req := Request{
		Output:                OutputBranchCommit,
		Repo:                  "org/repo",
		PRNumber:              7,
		PriorReviewCommentIDs: []string{"111", " 222 ", "333"},
		LogOut:                &logBuf,
	}
	res := &Result{
		Status:  RunStatusCompleted,
		Summary: "fixed",
		ThreadReplies: []ThreadReply{
			{CommentID: "111", Body: "Fixed the typo."},
			{CommentID: "999", Body: "Not allowlisted."}, // unknown ID
			{CommentID: "111", Body: "Duplicate."},       // duplicate ID
			{CommentID: "  ", Body: "Blank ID."},         // blank ID
			{CommentID: "222", Body: "Also fixed."},      // allowlisted (padded in allowlist)
			{CommentID: "333", Body: "   "},              // allowlisted but empty body
		},
	}
	poster.postFixRoundFeedback(context.Background(), ghScript, "", req, res)

	calls := ghCalls(t, captureFile)
	// Expect: 1 general comment + replies for 111 and 222 only.
	if len(calls) != 3 {
		t.Fatalf("expected 3 gh invocations (1 comment + 2 replies), got %d: %v", len(calls), calls)
	}
	if !strings.HasPrefix(calls[0], "pr comment 7 ") {
		t.Fatalf("expected general comment first, got %q", calls[0])
	}
	wantReply111 := "api repos/org/repo/pulls/7/comments/111/replies --method POST -f body=Fixed the typo."
	if calls[1] != wantReply111 {
		t.Fatalf("reply to 111 =\n%q\nwant\n%q", calls[1], wantReply111)
	}
	wantReply222 := "api repos/org/repo/pulls/7/comments/222/replies --method POST -f body=Also fixed."
	if calls[2] != wantReply222 {
		t.Fatalf("reply to 222 =\n%q\nwant\n%q", calls[2], wantReply222)
	}
	logged := logBuf.String()
	for _, want := range []string{
		"dropping thread reply to comment 999: not in the pre-fetched review-comment allowlist",
		"dropping duplicate thread reply to comment 111",
		"dropping thread reply with blank comment ID",
		"dropping empty thread reply to comment 333",
	} {
		if !strings.Contains(logged, want) {
			t.Fatalf("expected warning %q in log, got:\n%s", want, logged)
		}
	}
}

func TestPostFixRoundFeedbackForceWithLeasePostsNothing(t *testing.T) {
	// A COMPLETED forceWithLease (conflict-fix/sync) round must post neither
	// the general comment nor any thread replies: the workflow's sticky
	// status_end covers those rounds, and a rebase is not review feedback.
	ghScript, captureFile := newRecordingGH(t)
	poster := &GhPoster{GHBin: ghScript}
	req := Request{
		Output:                OutputBranchCommit,
		Repo:                  "org/repo",
		PRNumber:              7,
		ForceWithLease:        true,
		PriorReviewCommentIDs: []string{"111"},
		LogOut:                os.Stderr,
	}
	res := &Result{
		Status:  RunStatusCompleted,
		Title:   "fix: x",
		Summary: "rebased onto main",
		ThreadReplies: []ThreadReply{
			{CommentID: "111", Body: "Fixed the typo."},
		},
	}
	poster.postFixRoundFeedback(context.Background(), ghScript, "", req, res)
	if calls := ghCalls(t, captureFile); len(calls) != 0 {
		t.Fatalf("forceWithLease round must post no gh invocations, got %d: %v", len(calls), calls)
	}
}

func TestPostFixRoundFeedbackFailOpen(t *testing.T) {
	dir := t.TempDir()
	captureFile := filepath.Join(dir, "gh-calls.log")
	ghScript := filepath.Join(dir, "failing-gh.sh")
	// Every gh call fails; posting must never surface an error.
	script := "#!/bin/sh\nprintf '%s\\n' \"$1\" >> " + shellQuote(captureFile) + "\nexit 1\n"
	if err := os.WriteFile(ghScript, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	poster := &GhPoster{GHBin: ghScript}
	var logBuf strings.Builder
	poster.postFixRoundFeedback(context.Background(), ghScript, "", Request{
		Output:                OutputBranchCommit,
		Repo:                  "org/repo",
		PRNumber:              7,
		PriorReviewCommentIDs: []string{"111"},
		LogOut:                &logBuf,
	}, &Result{
		Status:  RunStatusCompleted,
		Summary: "fixed",
		ThreadReplies: []ThreadReply{
			{CommentID: "111", Body: "Fixed."},
		},
	})
	logged := logBuf.String()
	if !strings.Contains(logged, "could not post fix-round comment to PR #7") {
		t.Fatalf("expected general-comment failure warning, got:\n%s", logged)
	}
	if !strings.Contains(logged, "could not post thread reply to comment 111") {
		t.Fatalf("expected reply failure warning, got:\n%s", logged)
	}
}
