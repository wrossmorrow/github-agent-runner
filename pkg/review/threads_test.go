package review

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFakeGHScript(t *testing.T, dir, name, script string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func jsonStringLit(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestFetchUnresolvedBotThreadsFiltersByViewer(t *testing.T) {
	dir := t.TempDir()
	captureFile := filepath.Join(dir, "args.log")
	longThreadBody := strings.Repeat("x", maxThreadBodyRunes+42)
	canned := `{
  "data": {
    "viewer": {"login": "review-bot"},
    "repository": {
      "pullRequest": {
        "reviewThreads": {
          "nodes": [
            {
              "id": "thread-bot-1",
              "isResolved": false,
              "path": "pkg/a.go",
              "line": 42,
              "comments": {"nodes": [{"author": {"login": "review-bot"}, "body": "fix this\n\nhere"}]}
            },
            {
              "id": "thread-human-1",
              "isResolved": false,
              "path": "pkg/b.go",
              "line": 7,
              "comments": {"nodes": [{"author": {"login": "mallory"}, "body": "human thread"}]}
            },
            {
              "id": "thread-bot-resolved",
              "isResolved": true,
              "path": "pkg/c.go",
              "line": 9,
              "comments": {"nodes": [{"author": {"login": "review-bot"}, "body": "already resolved"}]}
            },
            {
              "id": "thread-bot-empty",
              "isResolved": false,
              "path": "pkg/d.go",
              "line": 11,
              "comments": {"nodes": []}
            },
            {
              "id": "thread-bot-long",
              "isResolved": false,
              "path": "pkg/e.go",
              "line": null,
              "comments": {"nodes": [{"author": {"login": "review-bot"}, "body": ` + jsonStringLit(longThreadBody) + `}]}
            }
          ]
        }
      }
    }
  }
}`
	script := `#!/bin/sh
printf '%s\n' "$*" >> "` + captureFile + `"
cat <<'CANNED_EOF'
` + canned + `
CANNED_EOF
`
	ghScript := writeFakeGHScript(t, dir, "fake-gh.sh", script)

	threads, err := fetchUnresolvedBotThreads(context.Background(), ghScript, "ghs_test", "org/repo", 7)
	if err != nil {
		t.Fatalf("fetchUnresolvedBotThreads: %v", err)
	}
	if len(threads) != 2 {
		t.Fatalf("expected 2 threads (bot, unresolved, non-empty), got %d: %+v", len(threads), threads)
	}

	byID := map[string]ReviewThread{}
	for _, th := range threads {
		byID[th.ID] = th
	}

	bot1, ok := byID["thread-bot-1"]
	if !ok {
		t.Fatalf("missing thread-bot-1 in %+v", threads)
	}
	if bot1.Path != "pkg/a.go" || bot1.Line != 42 {
		t.Errorf("thread-bot-1 = %+v, want pkg/a.go:42", bot1)
	}
	if bot1.Body != "fix this here" {
		t.Errorf("thread-bot-1 body = %q, want whitespace-collapsed", bot1.Body)
	}

	botLong, ok := byID["thread-bot-long"]
	if !ok {
		t.Fatalf("missing thread-bot-long in %+v", threads)
	}
	if botLong.Line != 0 {
		t.Errorf("thread-bot-long line = %d, want 0 for null line", botLong.Line)
	}
	if len([]rune(botLong.Body)) > maxThreadBodyRunes+1 {
		t.Errorf("thread-bot-long body too long: %d runes", len([]rune(botLong.Body)))
	}
	if !strings.HasSuffix(botLong.Body, "…") {
		t.Errorf("thread-bot-long body should end with ellipsis, got %q", botLong.Body)
	}

	for _, forbidden := range []string{"thread-human-1", "thread-bot-resolved", "thread-bot-empty"} {
		if _, ok := byID[forbidden]; ok {
			t.Errorf("thread %s should not have been kept", forbidden)
		}
	}

	// The GraphQL query must reference the repo and PR number.
	raw, err := os.ReadFile(captureFile)
	if err != nil {
		t.Fatal(err)
	}
	if args := string(raw); !strings.Contains(args, "owner=org") || !strings.Contains(args, "name=repo") || !strings.Contains(args, "number=7") {
		t.Fatalf("unexpected gh args: %s", args)
	}
}

func TestFetchUnresolvedBotThreadsInvalidRepo(t *testing.T) {
	dir := t.TempDir()
	ghScript := writeFakeGHScript(t, dir, "fake-gh.sh", `#!/bin/sh
exit 1
`)
	for _, repo := range []string{"", "noslash", "a/b/c", "bad name/repo", "owner/bad name"} {
		if _, err := fetchUnresolvedBotThreads(context.Background(), ghScript, "ghs_test", repo, 7); err == nil {
			t.Errorf("expected error for repo %q", repo)
		}
	}
}

func TestFetchUnresolvedBotThreadsFailOpen(t *testing.T) {
	dir := t.TempDir()
	ghScript := writeFakeGHScript(t, dir, "fake-gh.sh", `#!/bin/sh
echo "gh: not found" >&2
exit 1
`)
	if _, err := fetchUnresolvedBotThreads(context.Background(), ghScript, "ghs_test", "org/repo", 7); err == nil {
		t.Error("expected error when gh fails")
	}
}

func TestPostReviewResolvesPriorBotThreadsAllowlist(t *testing.T) {
	dir := t.TempDir()
	captureFile := filepath.Join(dir, "resolve-calls.log")
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("ghs_test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
printf '%s\n' "$*" >> "` + captureFile + `"
case "$*" in
  *resolveReviewThread*)
    id=""
    for arg in "$@"; do
      case "$arg" in
        id=*) id="${arg#id=}" ;;
      esac
    done
    if [ "$id" = "resolve-me" ]; then
      cat <<'CANNED'
{"data":{"resolveReviewThread":{"thread":{"id":"resolve-me","isResolved":true}}}}
CANNED
      exit 0
    fi
    echo "gh: could not resolve thread" >&2
    exit 1
    ;;
  *)
    cat >/dev/null
    echo '{"id":1,"state":"submitted"}'
    ;;
esac
`
	ghScript := writeFakeGHScript(t, dir, "fake-gh.sh", script)

	poster := &GhPoster{TokenFile: tokenFile, GHBin: ghScript}

	// Capture log output to assert the fail-open warning is logged.
	var logBuf bytes.Buffer
	err := poster.PostReview(context.Background(), Request{
		Repo:      "org/repo",
		PRNumber:  7,
		Output:    OutputPRReview,
		SessionID: "sess-1",
		LogOut:    &logBuf,
		PriorBotThreads: []ReviewThread{
			{ID: "resolve-me", Path: "pkg/a.go", Line: 1, Body: "body"},
			{ID: "fail-resolve", Path: "pkg/b.go", Line: 2, Body: "body"},
		},
	}, &Result{
		Verdict: "APPROVE",
		Summary: "Clean",
		ResolvedThreadIds: []string{
			"resolve-me", "fail-resolve", "unknown-id", "resolve-me", "", "  ",
		},
	})
	if err != nil {
		t.Fatalf("PostReview should be fail-open for resolve failures, got %v", err)
	}
	logStr := logBuf.String()

	raw, err := os.ReadFile(captureFile)
	if err != nil {
		t.Fatal(err)
	}
	calls := string(raw)
	if strings.Count(calls, "resolveReviewThread") != 2 {
		t.Fatalf("expected exactly 2 resolve mutations (one per allowlisted id), got:\n%s", calls)
	}
	if !strings.Contains(calls, "id=resolve-me") {
		t.Fatalf("expected resolve call for resolve-me:\n%s", calls)
	}
	if !strings.Contains(calls, "id=fail-resolve") {
		t.Fatalf("expected resolve call for fail-resolve:\n%s", calls)
	}
	if strings.Contains(calls, "unknown-id") {
		t.Fatalf("unknown (non-allowlisted) thread id must not be resolved:\n%s", calls)
	}
	if strings.Count(calls, "id=resolve-me") != 1 {
		t.Fatalf("expected exactly one resolve call for resolve-me (no duplicates):\n%s", calls)
	}
	if strings.Count(calls, "id=fail-resolve") != 1 {
		t.Fatalf("expected exactly one resolve call for fail-resolve:\n%s", calls)
	}
	if !strings.Contains(logStr, "could not resolve") {
		t.Fatalf("expected fail-open warning in log output, got %q", logStr)
	}
	if !strings.Contains(logStr, "fail-resolve") {
		t.Fatalf("expected warning to name the failing thread, got %q", logStr)
	}
}

func TestPostReviewResolveFailureFallsBackToStderr(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("ghs_test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
case "$*" in
  *resolveReviewThread*)
    echo "gh: could not resolve thread" >&2
    exit 1
    ;;
  *)
    cat >/dev/null
    echo '{"id":1,"state":"submitted"}'
    ;;
esac
`
	ghScript := writeFakeGHScript(t, dir, "fake-gh.sh", script)

	poster := &GhPoster{TokenFile: tokenFile, GHBin: ghScript}

	// Capture stderr: with a nil LogOut the warning falls back to os.Stderr.
	old := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	err = poster.PostReview(context.Background(), Request{
		Repo:      "org/repo",
		PRNumber:  7,
		Output:    OutputPRReview,
		SessionID: "sess-1",
		PriorBotThreads: []ReviewThread{
			{ID: "thread-1", Path: "pkg/a.go", Line: 1, Body: "body"},
		},
	}, &Result{
		Verdict:           "APPROVE",
		Summary:           "Clean",
		ResolvedThreadIds: []string{"thread-1"},
	})
	_ = w.Close()
	os.Stderr = old
	if err != nil {
		t.Fatalf("PostReview should be fail-open for resolve failures, got %v", err)
	}
	stderr, _ := io.ReadAll(r)
	if !strings.Contains(string(stderr), "could not resolve") {
		t.Fatalf("expected fail-open warning on stderr, got %q", string(stderr))
	}
}

func TestPostReviewDoesNotResolveForNonReviewOutput(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("ghs_test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	captureFile := filepath.Join(dir, "args.log")
	script := `#!/bin/sh
printf '%s\n' "$*" >> "` + captureFile + `"
cat >/dev/null
echo '{"id":1}'
`
	ghScript := writeFakeGHScript(t, dir, "fake-gh.sh", script)

	poster := &GhPoster{TokenFile: tokenFile, GHBin: ghScript}
	err := poster.PostReview(context.Background(), Request{
		Repo:      "org/repo",
		PRNumber:  7,
		Output:    OutputComment,
		SessionID: "sess-1",
		PriorBotThreads: []ReviewThread{
			{ID: "thread-1", Path: "pkg/a.go", Line: 1, Body: "body"},
		},
	}, &Result{
		Verdict:           "COMMENT",
		Summary:           "Notes",
		ResolvedThreadIds: []string{"thread-1"},
	})
	if err != nil {
		t.Fatalf("PostReview: %v", err)
	}
	raw, err := os.ReadFile(captureFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "resolveReviewThread") {
		t.Fatalf("comment output must not resolve threads: %s", string(raw))
	}
}

func TestFetchUnresolvedBotThreadsNormalizesBotLogin(t *testing.T) {
	dir := t.TempDir()
	captureFile := filepath.Join(dir, "args.log")
	canned := `{
  "data": {
    "viewer": {"login": "review-bot[bot]"},
    "repository": {
      "pullRequest": {
        "reviewThreads": {
          "nodes": [
            {
              "id": "thread-bot-bare",
              "isResolved": false,
              "path": "pkg/a.go",
              "line": 1,
              "comments": {"nodes": [{"author": {"__typename": "Bot", "login": "review-bot"}, "body": "bot thread"}]}
            },
            {
              "id": "thread-user-bare",
              "isResolved": false,
              "path": "pkg/b.go",
              "line": 2,
              "comments": {"nodes": [{"author": {"__typename": "User", "login": "review-bot"}, "body": "human thread"}]}
            },
            {
              "id": "thread-bot-suffixed",
              "isResolved": false,
              "path": "pkg/c.go",
              "line": 3,
              "comments": {"nodes": [{"author": {"__typename": "Bot", "login": "review-bot[bot]"}, "body": "already suffixed"}]}
            },
            {
              "id": "thread-bot-empty",
              "isResolved": false,
              "path": "pkg/d.go",
              "line": 4,
              "comments": {"nodes": [{"author": {"__typename": "Bot", "login": ""}, "body": "empty login"}]}
            }
          ]
        }
      }
    }
  }
}`
	script := `#!/bin/sh
printf '%s\n' "$*" >> "` + captureFile + `"
cat <<'CANNED_EOF'
` + canned + `
CANNED_EOF
`
	ghScript := writeFakeGHScript(t, dir, "fake-gh.sh", script)

	threads, err := fetchUnresolvedBotThreads(context.Background(), ghScript, "ghs_test", "org/repo", 7)
	if err != nil {
		t.Fatalf("fetchUnresolvedBotThreads: %v", err)
	}

	ids := map[string]bool{}
	for _, th := range threads {
		ids[th.ID] = true
	}
	if !ids["thread-bot-bare"] {
		t.Errorf("bot author with bare login should match viewer %q: %+v", "review-bot[bot]", threads)
	}
	if !ids["thread-bot-suffixed"] {
		t.Errorf("bot author already suffixed should match viewer %q (no double-append): %+v", "review-bot[bot]", threads)
	}
	if ids["thread-user-bare"] {
		t.Errorf("user author with bare login must not match viewer %q: %+v", "review-bot[bot]", threads)
	}
	if ids["thread-bot-empty"] {
		t.Errorf("bot author with empty login must not match: %+v", threads)
	}

	// The GraphQL query must request __typename alongside login.
	raw, err := os.ReadFile(captureFile)
	if err != nil {
		t.Fatal(err)
	}
	if args := string(raw); !strings.Contains(args, "__typename") {
		t.Fatalf("query must request __typename, got args: %s", args)
	}
}

func TestPostReviewRecordsPendingResolvedThreadIds(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("ghs_test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	captureFile := filepath.Join(dir, "resolve-calls.log")
	script := `#!/bin/sh
printf '%s\n' "$*" >> "` + captureFile + `"
case "$*" in
  *resolveReviewThread*)
    id=""
    for arg in "$@"; do
      case "$arg" in
        id=*) id="${arg#id=}" ;;
      esac
    done
    if [ "$id" = "ok-1" ]; then
      cat <<'CANNED'
{"data":{"resolveReviewThread":{"thread":{"id":"ok-1","isResolved":true}}}}
CANNED
      exit 0
    fi
    echo "gh: could not resolve thread" >&2
    exit 1
    ;;
  *)
    cat >/dev/null
    echo '{"id":1,"state":"submitted"}'
    ;;
esac
`
	ghScript := writeFakeGHScript(t, dir, "fake-gh.sh", script)
	poster := &GhPoster{TokenFile: tokenFile, GHBin: ghScript}

	var logBuf bytes.Buffer
	res := &Result{
		Verdict:           "APPROVE",
		Summary:           "Clean",
		ResolvedThreadIds: []string{"ok-1", "fail-1", "unknown-id", "fail-1", "fail-2", "ok-1", "", "  "},
	}
	err := poster.PostReview(context.Background(), Request{
		Repo:      "org/repo",
		PRNumber:  7,
		Output:    OutputPRReview,
		SessionID: "sess-1",
		LogOut:    &logBuf,
		PriorBotThreads: []ReviewThread{
			{ID: "ok-1", Path: "pkg/a.go", Line: 1, Body: "body"},
			{ID: "fail-1", Path: "pkg/b.go", Line: 2, Body: "body"},
			{ID: "fail-2", Path: "pkg/c.go", Line: 3, Body: "body"},
		},
	}, res)
	if err != nil {
		t.Fatalf("PostReview should be fail-open for resolve failures, got %v", err)
	}

	// Only the failed allowlisted IDs are recorded, deduplicated and in order.
	want := []string{"fail-1", "fail-2"}
	if len(res.PendingResolvedThreadIds) != len(want) {
		t.Fatalf("PendingResolvedThreadIds = %v, want %v", res.PendingResolvedThreadIds, want)
	}
	for i := range want {
		if res.PendingResolvedThreadIds[i] != want[i] {
			t.Fatalf("PendingResolvedThreadIds = %v, want %v", res.PendingResolvedThreadIds, want)
		}
	}
	if strings.Contains(logBuf.String(), "could not resolve review thread ok-1") {
		t.Fatalf("successful id ok-1 must not be logged as failed: %q", logBuf.String())
	}
	if !strings.Contains(logBuf.String(), "fail-1") || !strings.Contains(logBuf.String(), "fail-2") {
		t.Fatalf("expected fail-open warnings for both failing threads, got %q", logBuf.String())
	}

	// Non-forbidden errors continue the loop: one call per allowlisted id.
	raw, err := os.ReadFile(captureFile)
	if err != nil {
		t.Fatal(err)
	}
	calls := string(raw)
	if strings.Count(calls, "resolveReviewThread") != 3 {
		t.Fatalf("expected 3 resolve calls (one per allowlisted id, no duplicates), got:\n%s", calls)
	}
	if strings.Count(calls, "id=ok-1") != 1 || strings.Count(calls, "id=fail-1") != 1 || strings.Count(calls, "id=fail-2") != 1 {
		t.Fatalf("expected exactly one call per allowlisted id, got:\n%s", calls)
	}
	if strings.Contains(calls, "unknown-id") {
		t.Fatalf("unknown (non-allowlisted) thread id must not be resolved:\n%s", calls)
	}
}

func TestPostReviewPendingResolvedThreadIdsEmptyOnSuccess(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("ghs_test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
case "$*" in
  *resolveReviewThread*)
    cat <<'CANNED'
{"data":{"resolveReviewThread":{"thread":{"id":"ok-1","isResolved":true}}}}
CANNED
    exit 0
    ;;
  *)
    cat >/dev/null
    echo '{"id":1,"state":"submitted"}'
    ;;
esac
`
	ghScript := writeFakeGHScript(t, dir, "fake-gh.sh", script)
	poster := &GhPoster{TokenFile: tokenFile, GHBin: ghScript}

	res := &Result{
		Verdict:           "APPROVE",
		Summary:           "Clean",
		ResolvedThreadIds: []string{"ok-1", "ok-1", "unknown-id"},
	}
	err := poster.PostReview(context.Background(), Request{
		Repo:      "org/repo",
		PRNumber:  7,
		Output:    OutputPRReview,
		SessionID: "sess-1",
		PriorBotThreads: []ReviewThread{
			{ID: "ok-1", Path: "pkg/a.go", Line: 1, Body: "body"},
		},
	}, res)
	if err != nil {
		t.Fatalf("PostReview: %v", err)
	}
	if len(res.PendingResolvedThreadIds) != 0 {
		t.Fatalf("PendingResolvedThreadIds = %v, want empty on success", res.PendingResolvedThreadIds)
	}
}

func TestIsResolveForbiddenError(t *testing.T) {
	if isResolveForbiddenError(nil) {
		t.Error("nil error must not be forbidden")
	}
	for _, s := range []string{
		"gh api graphql failed: exit status 1: FORBIDDEN: Resource not accessible by integration",
		"FORBIDDEN",
		"resource not accessible by integration",
		"Resource not accessible by integration",
	} {
		if !isResolveForbiddenError(errors.New(s)) {
			t.Errorf("expected forbidden error for %q", s)
		}
	}
	for _, s := range []string{
		"gh api graphql failed: exit status 1: connection reset",
		"HTTP 500 Internal Server Error",
		"",
	} {
		if isResolveForbiddenError(errors.New(s)) {
			t.Errorf("expected non-forbidden error for %q", s)
		}
	}
}

func TestPostReviewForbiddenResolveShortCircuits(t *testing.T) {
	dir := t.TempDir()
	captureFile := filepath.Join(dir, "resolve-calls.log")
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("ghs_test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
printf '%s\n' "$*" >> "` + captureFile + `"
case "$*" in
  *resolveReviewThread*)
    echo "gh: FORBIDDEN: Resource not accessible by integration" >&2
    exit 1
    ;;
  *)
    cat >/dev/null
    echo '{"id":1,"state":"submitted"}'
    ;;
esac
`
	ghScript := writeFakeGHScript(t, dir, "fake-gh.sh", script)
	poster := &GhPoster{TokenFile: tokenFile, GHBin: ghScript}

	var logBuf bytes.Buffer
	res := &Result{
		Verdict:           "APPROVE",
		Summary:           "Clean",
		ResolvedThreadIds: []string{"fail-1", "fail-2", "fail-3", "unknown-id", "fail-1", "fail-2", "", "  "},
	}
	err := poster.PostReview(context.Background(), Request{
		Repo:      "org/repo",
		PRNumber:  7,
		Output:    OutputPRReview,
		SessionID: "sess-1",
		LogOut:    &logBuf,
		PriorBotThreads: []ReviewThread{
			{ID: "fail-1", Path: "pkg/a.go", Line: 1, Body: "body"},
			{ID: "fail-2", Path: "pkg/b.go", Line: 2, Body: "body"},
			{ID: "fail-3", Path: "pkg/c.go", Line: 3, Body: "body"},
		},
	}, res)
	if err != nil {
		t.Fatalf("PostReview should be fail-open for forbidden resolve failures, got %v", err)
	}

	// Short-circuit: resolveReviewThread must be called exactly once.
	raw, err := os.ReadFile(captureFile)
	if err != nil {
		t.Fatal(err)
	}
	calls := string(raw)
	if strings.Count(calls, "resolveReviewThread") != 1 {
		t.Fatalf("expected exactly 1 resolve call after forbidden failure, got:\n%s", calls)
	}
	if !strings.Contains(calls, "id=fail-1") {
		t.Fatalf("expected the failure to have been on the first allowlisted id:\n%s", calls)
	}
	if strings.Contains(calls, "id=fail-2") || strings.Contains(calls, "id=fail-3") || strings.Contains(calls, "unknown-id") {
		t.Fatalf("forbidden short-circuit must skip all remaining resolve calls:\n%s", calls)
	}

	// All allowlisted, deduplicated thread IDs are recorded in order, even
	// those after the failing one; unknown/human IDs are excluded.
	want := []string{"fail-1", "fail-2", "fail-3"}
	if len(res.PendingResolvedThreadIds) != len(want) {
		t.Fatalf("PendingResolvedThreadIds = %v, want %v", res.PendingResolvedThreadIds, want)
	}
	for i := range want {
		if res.PendingResolvedThreadIds[i] != want[i] {
			t.Fatalf("PendingResolvedThreadIds = %v, want %v", res.PendingResolvedThreadIds, want)
		}
	}

	// A single fail-open warning deferring the remainder is logged.
	logStr := logBuf.String()
	if strings.Count(logStr, "could not resolve") != 1 {
		t.Fatalf("expected exactly one fail-open warning, got %q", logStr)
	}
	if !strings.Contains(logStr, "fail-1") || !strings.Contains(logStr, "deferred") {
		t.Fatalf("expected warning naming the failing thread and noting deferral, got %q", logStr)
	}
}

func TestPostReviewNonForbiddenErrorOnFirstThreadStillAttemptsSecond(t *testing.T) {
	dir := t.TempDir()
	captureFile := filepath.Join(dir, "resolve-calls.log")
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("ghs_test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
printf '%s\n' "$*" >> "` + captureFile + `"
case "$*" in
  *resolveReviewThread*)
    id=""
    for arg in "$@"; do
      case "$arg" in
        id=*) id="${arg#id=}" ;;
      esac
    done
    if [ "$id" = "ok-1" ]; then
      cat <<'CANNED'
{"data":{"resolveReviewThread":{"thread":{"id":"ok-1","isResolved":true}}}}
CANNED
      exit 0
    fi
    echo "gh: could not resolve thread" >&2
    exit 1
    ;;
  *)
    cat >/dev/null
    echo '{"id":1,"state":"submitted"}'
    ;;
esac
`
	ghScript := writeFakeGHScript(t, dir, "fake-gh.sh", script)
	poster := &GhPoster{TokenFile: tokenFile, GHBin: ghScript}

	var logBuf bytes.Buffer
	res := &Result{
		Verdict:           "APPROVE",
		Summary:           "Clean",
		ResolvedThreadIds: []string{"fail-1", "ok-1", "fail-2", "fail-1"},
	}
	err := poster.PostReview(context.Background(), Request{
		Repo:      "org/repo",
		PRNumber:  7,
		Output:    OutputPRReview,
		SessionID: "sess-1",
		LogOut:    &logBuf,
		PriorBotThreads: []ReviewThread{
			{ID: "fail-1", Path: "pkg/a.go", Line: 1, Body: "body"},
			{ID: "ok-1", Path: "pkg/b.go", Line: 2, Body: "body"},
			{ID: "fail-2", Path: "pkg/c.go", Line: 3, Body: "body"},
		},
	}, res)
	if err != nil {
		t.Fatalf("PostReview should be fail-open for resolve failures, got %v", err)
	}

	// Non-forbidden failure on the first thread must still attempt the rest.
	raw, err := os.ReadFile(captureFile)
	if err != nil {
		t.Fatal(err)
	}
	calls := string(raw)
	if strings.Count(calls, "resolveReviewThread") != 3 {
		t.Fatalf("expected 3 resolve calls (all allowlisted ids attempted), got:\n%s", calls)
	}
	// Only the failed allowlisted IDs are recorded, in order.
	want := []string{"fail-1", "fail-2"}
	if len(res.PendingResolvedThreadIds) != len(want) {
		t.Fatalf("PendingResolvedThreadIds = %v, want %v", res.PendingResolvedThreadIds, want)
	}
	for i := range want {
		if res.PendingResolvedThreadIds[i] != want[i] {
			t.Fatalf("PendingResolvedThreadIds = %v, want %v", res.PendingResolvedThreadIds, want)
		}
	}
	if strings.Contains(logBuf.String(), "could not resolve review thread ok-1") {
		t.Fatalf("successful id ok-1 must not be logged as failed: %q", logBuf.String())
	}
}

func TestFetchUnresolvedBotThreadsPaginates(t *testing.T) {
	dir := t.TempDir()
	captureFile := filepath.Join(dir, "args.log")
	canned1 := `{
  "data": {
    "viewer": {"login": "review-bot[bot]"},
    "repository": {
      "pullRequest": {
        "reviewThreads": {
          "pageInfo": {"hasNextPage": true, "endCursor": "test-cursor-1"},
          "nodes": [
            {"id": "thread-page1-bot", "isResolved": false, "path": "pkg/a.go", "line": 10,
             "comments": {"nodes": [{"author": {"__typename": "Bot", "login": "review-bot"}, "body": "page 1 bot"}]}},
            {"id": "thread-page1-human", "isResolved": false, "path": "pkg/b.go", "line": 20,
             "comments": {"nodes": [{"author": {"__typename": "User", "login": "mallory"}, "body": "human thread"}]}},
            {"id": "thread-page1-resolved", "isResolved": true, "path": "pkg/c.go", "line": 30,
             "comments": {"nodes": [{"author": {"__typename": "Bot", "login": "review-bot"}, "body": "resolved"}]}}
          ]
        }
      }
    }
  }
}`
	canned2 := `{
  "data": {
    "viewer": {"login": "review-bot[bot]"},
    "repository": {
      "pullRequest": {
        "reviewThreads": {
          "pageInfo": {"hasNextPage": false, "endCursor": "test-cursor-2"},
          "nodes": [
            {"id": "thread-page2-bot", "isResolved": false, "path": "pkg/d.go", "line": 40,
             "comments": {"nodes": [{"author": {"__typename": "Bot", "login": "review-bot[bot]"}, "body": "page 2 bot"}]}},
            {"id": "thread-page2-empty", "isResolved": false, "path": "pkg/e.go", "line": 42,
             "comments": {"nodes": []}}
          ]
        }
      }
    }
  }
}`
	script := `#!/bin/sh
printf '%s\n' "$*" >> "` + captureFile + `"
case "$*" in
  *cursor=test-cursor-1*)
    cat <<'CANNED_EOF'
` + canned2 + `
CANNED_EOF
    ;;
  *)
    cat <<'CANNED_EOF'
` + canned1 + `
CANNED_EOF
    ;;
esac
`
	ghScript := writeFakeGHScript(t, dir, "fake-gh.sh", script)

	threads, err := fetchUnresolvedBotThreads(context.Background(), ghScript, "ghs_test", "org/repo", 7)
	if err != nil {
		t.Fatalf("fetchUnresolvedBotThreads: %v", err)
	}

	ids := []string{}
	byID := map[string]ReviewThread{}
	for _, th := range threads {
		ids = append(ids, th.ID)
		byID[th.ID] = th
	}
	if len(ids) != 2 {
		t.Fatalf("expected 2 threads across pages, got %v: %+v", ids, threads)
	}
	if byID["thread-page1-bot"].Path != "pkg/a.go" || byID["thread-page1-bot"].Line != 10 {
		t.Errorf("thread-page1-bot = %+v", byID["thread-page1-bot"])
	}
	if byID["thread-page2-bot"].Path != "pkg/d.go" || byID["thread-page2-bot"].Line != 40 {
		t.Errorf("thread-page2-bot = %+v", byID["thread-page2-bot"])
	}
	if _, ok := byID["thread-page1-human"]; ok {
		t.Error("human thread must not be kept")
	}
	if _, ok := byID["thread-page1-resolved"]; ok {
		t.Error("resolved thread must not be kept")
	}
	if _, ok := byID["thread-page2-empty"]; ok {
		t.Error("thread with no comments must not be kept")
	}

	// The cursor from page 1 must be forwarded on page 2.
	raw, err := os.ReadFile(captureFile)
	if err != nil {
		t.Fatal(err)
	}
	calls := strings.Split(strings.TrimSpace(string(raw)), "api graphql")
	if len(calls) != 3 {
		t.Fatalf("expected 2 gh calls (page 1 and page 2), got:\n%s", raw)
	}
	page1, page2 := calls[1], calls[2]
	if !strings.Contains(page2, "cursor=test-cursor-1") {
		t.Fatalf("expected page 2 call to forward the endCursor, got: %s", page2)
	}
	if strings.Contains(page1, "cursor=") {
		// page 1 carries the query text only; no cursor value may be sent
		t.Fatalf("page 1 must not pass a cursor value: %s", page1)
	}
}

func TestFetchUnresolvedBotThreadsMissingEndCursor(t *testing.T) {
	dir := t.TempDir()
	script := `#!/bin/sh
cat <<'CANNED_EOF'
{
  "data": {
    "viewer": {"login": "review-bot"},
    "repository": {
      "pullRequest": {
        "reviewThreads": {
          "pageInfo": {"hasNextPage": true, "endCursor": ""},
          "nodes": [
            {"id": "thread-bot-1", "isResolved": false, "path": "pkg/a.go", "line": 1,
             "comments": {"nodes": [{"author": {"__typename": "Bot", "login": "review-bot"}, "body": "body"}]}}
          ]
        }
      }
    }
  }
}
CANNED_EOF
`
	ghScript := writeFakeGHScript(t, dir, "fake-gh.sh", script)
	if _, err := fetchUnresolvedBotThreads(context.Background(), ghScript, "ghs_test", "org/repo", 7); err == nil {
		t.Fatal("expected error when hasNextPage is true with an empty endCursor")
	} else if !strings.Contains(err.Error(), "endCursor") {
		t.Fatalf("expected error mentioning the missing endCursor, got %v", err)
	}
}

func TestFetchUnresolvedBotThreadsMaxPagesExceeded(t *testing.T) {
	// Shrink the cap so the test stays fast.
	oldCap := maxReviewThreadPages
	maxReviewThreadPages = 3
	defer func() { maxReviewThreadPages = oldCap }()

	dir := t.TempDir()
	script := `#!/bin/sh
cat <<'CANNED_EOF'
{
  "data": {
    "viewer": {"login": "review-bot"},
    "repository": {
      "pullRequest": {
        "reviewThreads": {
          "pageInfo": {"hasNextPage": true, "endCursor": "some-cursor"},
          "nodes": [
            {"id": "thread-bot-1", "isResolved": false, "path": "pkg/a.go", "line": 1,
             "comments": {"nodes": [{"author": {"__typename": "Bot", "login": "review-bot"}, "body": "body"}]}}
          ]
        }
      }
    }
  }
}
CANNED_EOF
`
	ghScript := writeFakeGHScript(t, dir, "fake-gh.sh", script)
	_, err := fetchUnresolvedBotThreads(context.Background(), ghScript, "ghs_test", "org/repo", 7)
	if err == nil {
		t.Fatal("expected error when pagination exceeds the max page cap")
	}
	if !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("expected error mentioning the page cap, got %v", err)
	}
}
