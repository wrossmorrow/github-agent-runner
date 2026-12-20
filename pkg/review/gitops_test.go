package review

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestValidateTargetBranch(t *testing.T) {
	for _, okBranch := range []string{"bot/fix-1", "agent/revert-abc123", "feat/add-tests", "develop", "release"} {
		if got, err := validateTargetBranch(okBranch, nil); err != nil || got != okBranch {
			t.Errorf("validateTargetBranch(%q, nil) = (%q, %v), want (%q, nil)", okBranch, got, err, okBranch)
		}
	}
	// Protected-branch refusals are guardrail blocks and wrap ErrBlocked.
	for _, bad := range []string{"main", "master", "refs/heads/main", "HEAD"} {
		_, err := validateTargetBranch(bad, nil)
		if err == nil {
			t.Errorf("validateTargetBranch(%q, nil) succeeded, expected error", bad)
		} else if !errors.Is(err, ErrBlocked) {
			t.Errorf("validateTargetBranch(%q, nil) error %v must wrap ErrBlocked", bad, err)
		}
	}
	// Malformed refs are plain validation errors, not guardrail blocks.
	for _, bad := range []string{"", "--force", "feat..bar", "has space", "feat/tail/"} {
		if _, err := validateTargetBranch(bad, nil); err == nil {
			t.Errorf("validateTargetBranch(%q, nil) succeeded, expected error", bad)
		}
	}

	custom := []string{"release", "production"}
	if got, err := validateTargetBranch("main", custom); err != nil || got != "main" {
		t.Errorf("validateTargetBranch(\"main\", custom) = (%q, %v), want (\"main\", nil)", got, err)
	}
	for _, bad := range []string{"release", "production"} {
		if _, err := validateTargetBranch(bad, custom); err == nil {
			t.Errorf("validateTargetBranch(%q, custom) succeeded, expected error", bad)
		}
	}

	noneProtected := []string{}
	if got, err := validateTargetBranch("main", noneProtected); err != nil || got != "main" {
		t.Errorf("validateTargetBranch(\"main\", []string{}) = (%q, %v), want (\"main\", nil)", got, err)
	}
	for _, bad := range []string{"--force", "feat..bar"} {
		if _, err := validateTargetBranch(bad, noneProtected); err == nil {
			t.Errorf("validateTargetBranch(%q, []string{}) succeeded, expected ref syntax error", bad)
		}
	}
}

func TestValidateChangedPaths(t *testing.T) {
	if err := validateChangedPaths(nil); err == nil {
		t.Fatal("expected error for empty changed paths")
	}
	if err := validateChangedPaths([]string{"pkg/review/poster.go", "README.md"}); err != nil {
		t.Fatalf("unexpected error for safe paths: %v", err)
	}
	for _, bad := range []string{".github/workflows/ci.yml", "./.github/WORKFLOWS/deploy.yaml", ".github/CODEOWNERS", "CODEOWNERS"} {
		if err := validateChangedPaths([]string{"pkg/a.go", bad}); err == nil {
			t.Errorf("validateChangedPaths(%q) succeeded, expected blocked path error", bad)
		}
	}
}

func TestParsePorcelainZRenamesAndBlockedPaths(t *testing.T) {
	cases := []struct {
		name        string
		porcelain   string
		wantPaths   []string
		wantBlocked bool
	}{
		{
			name:        "rename into workflow directory",
			porcelain:   "R  .github/workflows/ci.yml\x00safe.go\x00",
			wantPaths:   []string{".github/workflows/ci.yml", "safe.go"},
			wantBlocked: true,
		},
		{
			name:        "rename out of workflow directory",
			porcelain:   "R  safe.go\x00.github/workflows/ci.yml\x00",
			wantPaths:   []string{"safe.go", ".github/workflows/ci.yml"},
			wantBlocked: true,
		},
		{
			name:        "copy followed by safe modification preserves subsequent token",
			porcelain:   "C  copy.go\x00src.go\x00M  other.go\x00",
			wantPaths:   []string{"copy.go", "src.go", "other.go"},
			wantBlocked: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parsePorcelainZ(tc.porcelain)
			if len(got) != len(tc.wantPaths) {
				t.Fatalf("parsePorcelainZ() = %v, want %v", got, tc.wantPaths)
			}
			for i := range tc.wantPaths {
				if got[i] != tc.wantPaths[i] {
					t.Fatalf("parsePorcelainZ()[%d] = %q, want %q (all: %v)", i, got[i], tc.wantPaths[i], got)
				}
			}
			err := validateChangedPaths(got)
			if tc.wantBlocked && err == nil {
				t.Fatalf("expected validateChangedPaths(%v) to reject blocked path", got)
			}
			if !tc.wantBlocked && err != nil {
				t.Fatalf("expected validateChangedPaths(%v) to pass, got %v", got, err)
			}
		})
	}
}

func initTestRepoWithBareRemote(t *testing.T) (bareDir, workDir string) {
	t.Helper()
	root := t.TempDir()
	bareDir = filepath.Join(root, "remote.git")
	workDir = filepath.Join(root, "work")

	run := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=Test", "-c", "user.email=test@example.com"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
		}
	}

	if out, err := exec.Command("git", "init", "--bare", "-b", "main", bareDir).CombinedOutput(); err != nil {
		t.Fatalf("git init --bare failed: %v\n%s", err, string(out))
	}
	if out, err := exec.Command("git", "clone", bareDir, workDir).CombinedOutput(); err != nil {
		t.Fatalf("git clone failed: %v\n%s", err, string(out))
	}
	if err := os.WriteFile(filepath.Join(workDir, "app.go"), []byte("package app\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "remove.go"), []byte("package app\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run(workDir, "checkout", "-b", "main")
	run(workDir, "add", "app.go", "remove.go")
	run(workDir, "commit", "-m", "initial commit")
	run(workDir, "push", "-u", "origin", "main")
	return bareDir, workDir
}

func runTestGit(t *testing.T, workDir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", workDir, "-c", "user.name=Test", "-c", "user.email=test@example.com"}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, workDir, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

// setupRebasedBotBranch creates a bot/fix-42 branch pushed to the bare remote,
// then advances main with a .github/workflows commit and rebases the bot
// branch onto the updated origin/main. It returns the bare remote dir, work
// dir, branch name, and the pre-rebase remote branch SHA (to prove the push
// rewrote history).
func setupRebasedBotBranch(t *testing.T) (bareDir, workDir, branch, oldRemoteSHA string) {
	t.Helper()
	bareDir, workDir = initTestRepoWithBareRemote(t)
	branch = "bot/fix-42"

	runTestGit(t, workDir, "checkout", "-b", branch)
	if err := os.WriteFile(filepath.Join(workDir, "app.go"), []byte("package app\n\nfunc Fixed() bool { return true }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, workDir, "add", "app.go")
	runTestGit(t, workDir, "commit", "-m", "feat: add Fixed helper")
	runTestGit(t, workDir, "push", "-u", "origin", branch)
	oldRemoteSHA = runTestGit(t, workDir, "rev-parse", "HEAD")

	// Advance main so the branch becomes out of date (as when main touches workflows).
	runTestGit(t, workDir, "checkout", "main")
	wfDir := filepath.Join(workDir, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wfDir, "ci.yml"), []byte("name: ci\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, workDir, "add", ".github/workflows/ci.yml")
	runTestGit(t, workDir, "commit", "-m", "chore: add ci workflow")
	runTestGit(t, workDir, "push", "origin", "main")

	runTestGit(t, workDir, "checkout", branch)
	runTestGit(t, workDir, "fetch", "origin", "main")
	runTestGit(t, workDir, "rebase", "origin/main")
	return bareDir, workDir, branch, oldRemoteSHA
}

// installGitShim prepends a "git" shim to PATH that logs every invocation's
// arguments (for asserting --force-with-lease usage) and then execs the real git.
func installGitShim(t *testing.T) string {
	t.Helper()
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(t.TempDir(), "git-args.log")
	shimDir := t.TempDir()
	shim := filepath.Join(shimDir, "git")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + shellQuote(logPath) + "\nexec " + shellQuote(realGit) + " \"$@\"\n"
	if err := os.WriteFile(shim, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", shimDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return logPath
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func TestGhPosterBranchCommitEndToEnd(t *testing.T) {
	bareDir, workDir := initTestRepoWithBareRemote(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(workDir, "app.go"), []byte("package app\n\nfunc Fixed() bool { return true }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "added.go"), []byte("package app\n\nfunc Added() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(workDir, "remove.go")); err != nil {
		t.Fatal(err)
	}

	poster := &GhPoster{TokenFile: tokenFile}
	err := poster.PostReview(context.Background(), Request{
		Workspace:    workDir,
		Repo:         "org/repo",
		Output:       OutputBranchCommit,
		TargetBranch: "bot/fix-42",
	}, &Result{
		Verdict: "APPROVE",
		Title:   "fix: add Fixed helper",
		Summary: "Implemented Fixed and verified locally.",
	})
	if err != nil {
		t.Fatalf("PostReview branch-commit failed: %v", err)
	}

	// Bare remote must now have refs/heads/bot/fix-42 while main stays untouched at initial commit.
	showBranch, err := exec.Command("git", "-C", bareDir, "rev-parse", "--verify", "refs/heads/bot/fix-42").CombinedOutput()
	if err != nil {
		t.Fatalf("expected refs/heads/bot/fix-42 on bare remote: %v (%s)", err, string(showBranch))
	}
	mainHead, _ := exec.Command("git", "-C", bareDir, "rev-parse", "refs/heads/main").CombinedOutput()
	if strings.TrimSpace(string(showBranch)) == strings.TrimSpace(string(mainHead)) {
		t.Fatal("expected bot/fix-42 to advance ahead of main")
	}

	treeOut, err := exec.Command("git", "-C", bareDir, "ls-tree", "--name-only", "refs/heads/bot/fix-42").CombinedOutput()
	if err != nil {
		t.Fatalf("git ls-tree failed: %v (%s)", err, string(treeOut))
	}
	tree := string(treeOut)
	if !strings.Contains(tree, "app.go") || !strings.Contains(tree, "added.go") || strings.Contains(tree, "remove.go") {
		t.Fatalf("unexpected tree on bot/fix-42 (want app.go & added.go, no remove.go):\n%s", tree)
	}
}

func TestGhPosterBranchCommitPostOnFailApproveStillPushes(t *testing.T) {
	bareDir, workDir := initTestRepoWithBareRemote(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(workDir, "app.go"), []byte("package app\n\nfunc Fixed() bool { return true }\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	poster := &GhPoster{TokenFile: tokenFile}
	err := poster.PostReview(context.Background(), Request{
		Workspace:    workDir,
		Repo:         "org/repo",
		Output:       OutputBranchCommit,
		TargetBranch: "bot/fix-post-on-fail",
		PostOnFail:   true,
	}, &Result{
		Verdict: "APPROVE",
		Summary: "approved but must still commit",
	})
	if err != nil {
		t.Fatalf("PostReview branch-commit with post-on-fail APPROVE failed: %v", err)
	}

	showBranch, err := exec.Command("git", "-C", bareDir, "rev-parse", "--verify", "refs/heads/bot/fix-post-on-fail").CombinedOutput()
	if err != nil {
		t.Fatalf("expected refs/heads/bot/fix-post-on-fail on bare remote (post-on-fail must not suppress write outputs): %v (%s)", err, string(showBranch))
	}
}

func TestGhPosterBranchCommitStagedGitMvAndRm(t *testing.T) {
	bareDir, workDir := initTestRepoWithBareRemote(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	if out, err := exec.Command("git", "-C", workDir, "mv", "app.go", "renamed.go").CombinedOutput(); err != nil {
		t.Fatalf("git mv failed: %v\n%s", err, string(out))
	}
	if out, err := exec.Command("git", "-C", workDir, "rm", "remove.go").CombinedOutput(); err != nil {
		t.Fatalf("git rm failed: %v\n%s", err, string(out))
	}
	// Also append an unstaged edit to renamed.go (RM state in porcelain) to cover mixed staged+unstaged rename.
	if err := os.WriteFile(filepath.Join(workDir, "renamed.go"), []byte("package app\n\nfunc Renamed() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	poster := &GhPoster{TokenFile: tokenFile}
	err := poster.PostReview(context.Background(), Request{
		Workspace:    workDir,
		Repo:         "org/repo",
		Output:       OutputBranchCommit,
		TargetBranch: "bot/rename-42",
	}, &Result{
		Verdict: "APPROVE",
		Title:   "refactor: rename app.go and drop remove.go",
		Summary: "Renamed app.go via git mv and deleted remove.go via git rm.",
	})
	if err != nil {
		t.Fatalf("PostReview after git mv/rm failed: %v", err)
	}

	treeOut, err := exec.Command("git", "-C", bareDir, "ls-tree", "--name-only", "refs/heads/bot/rename-42").CombinedOutput()
	if err != nil {
		t.Fatalf("git ls-tree failed: %v (%s)", err, string(treeOut))
	}
	tree := string(treeOut)
	if !strings.Contains(tree, "renamed.go") || strings.Contains(tree, "app.go") || strings.Contains(tree, "remove.go") {
		t.Fatalf("unexpected tree on bot/rename-42 (want only renamed.go):\n%s", tree)
	}
	contentOut, err := exec.Command("git", "-C", bareDir, "show", "refs/heads/bot/rename-42:renamed.go").CombinedOutput()
	if err != nil || !strings.Contains(string(contentOut), "func Renamed()") {
		t.Fatalf("expected unstaged edit on renamed.go to be included in commit, got %q (%v)", string(contentOut), err)
	}
}

func TestGhPosterBranchCommitRefusesToResetExistingLocalBranch(t *testing.T) {
	_, workDir := initTestRepoWithBareRemote(t)
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", workDir, "-c", "user.name=Test", "-c", "user.email=test@example.com"}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	run("checkout", "-b", "bot/existing")
	if err := os.WriteFile(filepath.Join(workDir, "existing.txt"), []byte("keep me\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run("add", "existing.txt")
	run("commit", "-m", "prior branch commit")
	wantSHA := run("rev-parse", "bot/existing")
	run("checkout", "main")

	if err := os.WriteFile(filepath.Join(workDir, "app.go"), []byte("// new work\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	poster := &GhPoster{TokenFile: tokenFile}
	err := poster.PostReview(context.Background(), Request{
		Workspace:    workDir,
		Repo:         "org/repo",
		Output:       OutputBranchCommit,
		TargetBranch: "bot/existing",
	}, &Result{Verdict: "COMMENT", Summary: "Should not reset existing branch"})
	if err == nil || !strings.Contains(err.Error(), "switching to target branch") {
		t.Fatalf("expected branch switch error instead of resetting existing local branch, got %v", err)
	}

	if gotSHA := run("rev-parse", "bot/existing"); gotSHA != wantSHA {
		t.Fatalf("existing branch SHA changed from %s to %s", wantSHA, gotSHA)
	}
}

func TestGhPosterBranchCommitRejectsWorkflowEdit(t *testing.T) {
	_, workDir := initTestRepoWithBareRemote(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	wfDir := filepath.Join(workDir, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wfDir, "ci.yml"), []byte("name: hacked\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	poster := &GhPoster{TokenFile: tokenFile}
	err := poster.PostReview(context.Background(), Request{
		Workspace:    workDir,
		Repo:         "org/repo",
		Output:       OutputBranchCommit,
		TargetBranch: "bot/fix-42",
	}, &Result{Verdict: "COMMENT", Summary: "attempt"})
	if err == nil || !strings.Contains(err.Error(), "blocked path") {
		t.Fatalf("expected blocked path error for workflow edit, got %v", err)
	}
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("forbidden-path error must wrap ErrBlocked, got %v", err)
	}
}

func TestGhPosterBranchCommitNOOPCleanWorkspaceSucceeds(t *testing.T) {
	bareDir, workDir := initTestRepoWithBareRemote(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	headBefore := strings.TrimSpace(string(mustExec(t, "git", "-C", workDir, "rev-parse", "HEAD")))

	poster := &GhPoster{TokenFile: tokenFile}
	err := poster.PostReview(context.Background(), Request{
		Workspace:    workDir,
		Repo:         "org/repo",
		Output:       OutputBranchCommit,
		TargetBranch: "bot/noop-run",
	}, &Result{Status: RunStatusNOOP, Title: "chore: nothing to do", Summary: "The requested change is already in place"})
	if err != nil {
		t.Fatalf("NOOP on clean worktree should succeed, got %v", err)
	}

	// No commit and no push: HEAD is unchanged and the remote has no branch.
	headAfter := strings.TrimSpace(string(mustExec(t, "git", "-C", workDir, "rev-parse", "HEAD")))
	if headBefore != headAfter {
		t.Fatalf("HEAD must be unchanged on NOOP, was %s now %s", headBefore, headAfter)
	}
	if _, err := exec.Command("git", "-C", bareDir, "rev-parse", "--verify", "refs/heads/bot/noop-run").CombinedOutput(); err == nil {
		t.Fatal("NOOP run must not create a remote branch")
	}
}

func TestGhPosterBranchCommitNOOPDirtyWorkspaceBlocked(t *testing.T) {
	_, workDir := initTestRepoWithBareRemote(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "app.go"), []byte("package app\n\nfunc Changed() bool { return true }\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	poster := &GhPoster{TokenFile: tokenFile}
	err := poster.PostReview(context.Background(), Request{
		Workspace:    workDir,
		Repo:         "org/repo",
		Output:       OutputBranchCommit,
		TargetBranch: "bot/noop-dirty",
	}, &Result{Status: RunStatusNOOP, Title: "chore: claim nothing", Summary: "claims nothing to do"})
	if err == nil || !strings.Contains(err.Error(), "uncommitted changes") {
		t.Fatalf("expected NOOP-with-changes error, got %v", err)
	}
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("NOOP-with-dirty-worktree error must wrap ErrBlocked, got %v", err)
	}
}

func TestGhPosterRevertPROpensPR(t *testing.T) {
	bareDir, workDir := initTestRepoWithBareRemote(t)
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	argsFile := filepath.Join(dir, "gh-args.txt")
	ghScript := filepath.Join(dir, "fake-gh.sh")
	script := "#!/bin/sh\nif [ \"$1\" = \"pr\" ] && [ \"$2\" = \"list\" ]; then\n  printf '[]\\n'\n  exit 0\nfi\nprintf '%s\\n' \"$*\" >> \"" + argsFile + "\"\nprintf 'https://github.com/org/repo/pull/57\\n'\n"
	if err := os.WriteFile(ghScript, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(workDir, "app.go"), []byte("// reverted\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	poster := &GhPoster{TokenFile: tokenFile, GHBin: ghScript}
	res := &Result{
		Verdict: "REQUEST_CHANGES",
		Title:   "revert: roll back abcdef1",
		Summary: "Smoke check failed.",
	}
	err := poster.PostReview(context.Background(), Request{
		Workspace: workDir,
		Repo:      "org/repo",
		Output:    OutputRevertPR,
		HeadSHA:   "abcdef1234567890",
		BaseRef:   "main",
	}, res)
	if err != nil {
		t.Fatalf("PostReview revert-pr failed: %v", err)
	}
	if res.OpenedPRNumber != 57 {
		t.Fatalf("expected OpenedPRNumber=57 from gh pr create URL, got %d", res.OpenedPRNumber)
	}

	if out, err := exec.Command("git", "-C", bareDir, "rev-parse", "--verify", "refs/heads/bot/revert-abcdef123456").CombinedOutput(); err != nil {
		t.Fatalf("expected revert branch on bare remote: %v (%s)", err, string(out))
	}

	ghArgsRaw, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	ghArgs := string(ghArgsRaw)
	for _, want := range []string{"pr create", "--repo org/repo", "--base main", "--head bot/revert-abcdef123456"} {
		if !strings.Contains(ghArgs, want) {
			t.Fatalf("expected %q in gh pr create args, got %q", want, ghArgs)
		}
	}
}

func TestGhPosterBranchCommitRedactsTitleAndCommitMessage(t *testing.T) {
	// The agent-derived PR title (--title) and the git commit message
	// (title+summary pushed to the bot branch) must be redacted like the PR
	// body: a secret short enough to fit the 120-rune title cap would
	// otherwise slip past the body scrub.
	bareDir, workDir := initTestRepoWithBareRemote(t)
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	argsFile := filepath.Join(dir, "gh-args.txt")
	ghScript := filepath.Join(dir, "fake-gh.sh")
	script := "#!/bin/sh\nif [ \"$1\" = \"pr\" ] && [ \"$2\" = \"list\" ]; then\n  printf '[]\\n'\n  exit 0\nfi\nprintf '%s\\n' \"$*\" >> \"" + argsFile + "\"\nprintf 'https://github.com/org/repo/pull/58\\n'\n"
	if err := os.WriteFile(ghScript, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(workDir, "fix.go"), []byte("package app\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tok := syntheticGitHubClassicToken("ghs_")
	poster := &GhPoster{TokenFile: tokenFile, GHBin: ghScript}
	err := poster.PostReview(context.Background(), Request{
		Workspace:    workDir,
		Repo:         "org/repo",
		Output:       OutputBranchCommit,
		TargetBranch: "bot/fix-42",
		OpenPR:       true,
	}, &Result{
		Verdict: "COMMENT",
		Title:   "fix: rotate " + tok,
		Summary: "Rotated leaked token " + tok + " and verified.",
	})
	if err != nil {
		t.Fatalf("PostReview branch-commit failed: %v", err)
	}

	// The pushed commit message must be redacted.
	commitMsg, err := exec.Command("git", "-C", bareDir, "log", "-1", "--format=%B", "refs/heads/bot/fix-42").CombinedOutput()
	if err != nil {
		t.Fatalf("reading pushed commit message: %v (%s)", err, string(commitMsg))
	}
	if strings.Contains(string(commitMsg), tok) {
		t.Fatalf("token survived redaction in commit message:\n%s", string(commitMsg))
	}
	if !strings.Contains(string(commitMsg), redactedPlaceholder) {
		t.Fatalf("expected %q placeholder in commit message:\n%s", redactedPlaceholder, string(commitMsg))
	}

	// The gh pr create --title argument must be redacted too.
	ghArgsRaw, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	ghArgs := string(ghArgsRaw)
	if !strings.Contains(ghArgs, "pr create") {
		t.Fatalf("expected gh pr create call, got %q", ghArgs)
	}
	if strings.Contains(ghArgs, tok) {
		t.Fatalf("token survived redaction in gh pr create args:\n%s", ghArgs)
	}
	if !strings.Contains(ghArgs, redactedPlaceholder) {
		t.Fatalf("expected %q placeholder in gh pr create args:\n%s", redactedPlaceholder, ghArgs)
	}
}

func TestGhPosterOpenPRSkipsCreateWhenExistingOpenPR(t *testing.T) {
	bareDir, workDir := initTestRepoWithBareRemote(t)
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	argsFile := filepath.Join(dir, "gh-args.txt")
	ghScript := filepath.Join(dir, "fake-gh.sh")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"" + argsFile + "\"\nif [ \"$1\" = \"pr\" ] && [ \"$2\" = \"list\" ]; then\n  printf '[{\"number\":42}]\\n'\n  exit 0\nfi\necho \"unexpected gh call: $*\" >&2\nexit 1\n"
	if err := os.WriteFile(ghScript, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(workDir, "app.go"), []byte("// fix attempt 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	poster := &GhPoster{TokenFile: tokenFile, GHBin: ghScript}
	res := &Result{
		Verdict: "COMMENT",
		Title:   "fix: retry update",
		Summary: "Updated existing PR branch.",
	}
	err := poster.PostReview(context.Background(), Request{
		Workspace:    workDir,
		Repo:         "org/repo",
		Output:       OutputBranchCommit,
		TargetBranch: "bot/fix-42",
		OpenPR:       true,
	}, res)
	if err != nil {
		t.Fatalf("expected existing PR check to succeed without gh pr create, got: %v", err)
	}
	if res.OpenedPRNumber != 42 {
		t.Fatalf("expected OpenedPRNumber=42 from existing open PR, got %d", res.OpenedPRNumber)
	}

	if out, err := exec.Command("git", "-C", bareDir, "rev-parse", "--verify", "refs/heads/bot/fix-42").CombinedOutput(); err != nil {
		t.Fatalf("expected branch on bare remote: %v (%s)", err, string(out))
	}
	ghArgsRaw, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(ghArgsRaw), "pr create") {
		t.Fatalf("did not expect gh pr create when open PR already exists; calls:\n%s", string(ghArgsRaw))
	}
}

func TestGhPosterDetachedHEADResolution(t *testing.T) {
	t.Run("uses hydrated HeadRef in detached HEAD checkout", func(t *testing.T) {
		bareDir, workDir := initTestRepoWithBareRemote(t)
		cmd := exec.Command("git", "-C", workDir, "checkout", "--detach", "HEAD")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git checkout --detach failed: %v\n%s", err, string(out))
		}

		tokenFile := filepath.Join(t.TempDir(), "token")
		if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(workDir, "app.go"), []byte("package app\n\nfunc FromPRHead() {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		poster := &GhPoster{TokenFile: tokenFile}
		err := poster.PostReview(context.Background(), Request{
			Workspace: workDir,
			Repo:      "org/repo",
			Output:    OutputBranchCommit,
			HeadRef:   "feat/pr-head-fix",
		}, &Result{Verdict: "APPROVE", Summary: "Applied fix on PR head branch."})
		if err != nil {
			t.Fatalf("expected detached HEAD with HeadRef to push to feat/pr-head-fix, got: %v", err)
		}

		if out, err := exec.Command("git", "-C", bareDir, "rev-parse", "--verify", "refs/heads/feat/pr-head-fix").CombinedOutput(); err != nil {
			t.Fatalf("expected refs/heads/feat/pr-head-fix on bare remote: %v (%s)", err, string(out))
		}
	})

	t.Run("fails clearly on detached HEAD without HeadRef or TargetBranch", func(t *testing.T) {
		_, workDir := initTestRepoWithBareRemote(t)
		cmd := exec.Command("git", "-C", workDir, "checkout", "--detach", "HEAD")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git checkout --detach failed: %v\n%s", err, string(out))
		}

		tokenFile := filepath.Join(t.TempDir(), "token")
		if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(workDir, "app.go"), []byte("// change\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		poster := &GhPoster{TokenFile: tokenFile}
		err := poster.PostReview(context.Background(), Request{
			Workspace: workDir,
			Repo:      "org/repo",
			Output:    OutputBranchCommit,
		}, &Result{Verdict: "COMMENT", Summary: "Attempt without branch"})
		if err == nil || !strings.Contains(err.Error(), "detached HEAD") {
			t.Fatalf("expected detached HEAD error, got %v", err)
		}
	})
}

func TestParsePRNumberFromURL(t *testing.T) {
	cases := []struct {
		raw  string
		want int
	}{
		{raw: "https://github.com/org/repo/pull/43\n", want: 43},
		{raw: "warning: something\nhttps://github.example.com/org/repo/pull/128?foo=bar\n", want: 128},
		{raw: "not a pull request url", want: 0},
		{raw: "https://github.com/org/repo/pull/0", want: 0},
	}
	for _, tc := range cases {
		if got := parsePRNumberFromURL(tc.raw); got != tc.want {
			t.Errorf("parsePRNumberFromURL(%q) = %d, want %d", tc.raw, got, tc.want)
		}
	}
}

func TestFilterCollectorArtifacts(t *testing.T) {
	got := filterCollectorArtifacts([]string{"app.go", "metrics.jsonl", "sub/metrics.jsonl", "metrics.jsonl/"})
	want := []string{"app.go", "sub/metrics.jsonl"}
	if len(got) != len(want) {
		t.Fatalf("filterCollectorArtifacts() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("filterCollectorArtifacts()[%d] = %q, want %q (all: %v)", i, got[i], want[i], got)
		}
	}
}

func TestGhPosterBranchCommitExcludesCollectorArtifact(t *testing.T) {
	bareDir, workDir := initTestRepoWithBareRemote(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	// Untracked collector artifact alongside a tracked edit.
	if err := os.WriteFile(filepath.Join(workDir, "metrics.jsonl"), []byte("{\"v\":1,\"ts\":\"2026-01-01T00:00:00Z\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "app.go"), []byte("package app\n\nfunc Fixed() bool { return true }\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	poster := &GhPoster{TokenFile: tokenFile}
	err := poster.PostReview(context.Background(), Request{
		Workspace:    workDir,
		Repo:         "org/repo",
		Output:       OutputBranchCommit,
		TargetBranch: "bot/fix-metrics",
	}, &Result{
		Verdict: "APPROVE",
		Title:   "fix: keep collector artifact unstaged",
		Summary: "metrics.jsonl must not be committed.",
	})
	if err != nil {
		t.Fatalf("PostReview branch-commit failed: %v", err)
	}

	treeOut, err := exec.Command("git", "-C", bareDir, "ls-tree", "--name-only", "refs/heads/bot/fix-metrics").CombinedOutput()
	if err != nil {
		t.Fatalf("git ls-tree failed: %v (%s)", err, string(treeOut))
	}
	tree := string(treeOut)
	if strings.Contains(tree, "metrics.jsonl") {
		t.Fatalf("metrics.jsonl must never be committed:\n%s", tree)
	}
	if !strings.Contains(tree, "app.go") {
		t.Fatalf("expected app.go in committed tree:\n%s", tree)
	}
}

func TestGhPosterBranchCommitCollectorArtifactOnlyRejected(t *testing.T) {
	_, workDir := initTestRepoWithBareRemote(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "metrics.jsonl"), []byte("{\"v\":1}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	poster := &GhPoster{TokenFile: tokenFile}
	err := poster.PostReview(context.Background(), Request{
		Workspace:    workDir,
		Repo:         "org/repo",
		Output:       OutputBranchCommit,
		TargetBranch: "bot/only-metrics",
	}, &Result{Verdict: "APPROVE", Summary: "Collector artifact only"})
	if err == nil || !strings.Contains(err.Error(), "no workspace changes") {
		t.Fatalf("expected 'no workspace changes' error for collector-only workspace, got %v", err)
	}
}

func TestGhPosterBranchCommitForceWithLeaseDefaultCleanWorktreeFails(t *testing.T) {
	_, workDir, branch, _ := setupRebasedBotBranch(t)
	logPath := installGitShim(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	poster := &GhPoster{TokenFile: tokenFile}
	err := poster.PostReview(context.Background(), Request{
		Workspace:    workDir,
		Repo:         "org/repo",
		Output:       OutputBranchCommit,
		TargetBranch: branch,
		BaseRef:      "main",
	}, &Result{Verdict: "APPROVE", Title: "rebased", Summary: "rebased"})
	if err == nil || !strings.Contains(err.Error(), "no workspace changes") {
		t.Fatalf("expected 'no workspace changes to commit' for clean worktree, got %v", err)
	}

	logRaw, _ := os.ReadFile(logPath)
	if strings.Contains(string(logRaw), "push") {
		t.Fatalf("default push path must not attempt a push on clean worktree, log:\n%s", string(logRaw))
	}
}

func TestGhPosterBranchCommitForceWithLeaseCleanRebasedPush(t *testing.T) {
	bareDir, workDir, branch, oldRemoteSHA := setupRebasedBotBranch(t)
	logPath := installGitShim(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	poster := &GhPoster{TokenFile: tokenFile}
	err := poster.PostReview(context.Background(), Request{
		Workspace:      workDir,
		Repo:           "org/repo",
		Output:         OutputBranchCommit,
		TargetBranch:   branch,
		BaseRef:        "main",
		ForceWithLease: true,
	}, &Result{Verdict: "APPROVE", Title: "feat: add Fixed helper", Summary: "rebased onto main"})
	if err != nil {
		t.Fatalf("PostReview force-with-lease failed: %v", err)
	}

	wrappedHEAD := runTestGit(t, workDir, "rev-parse", "HEAD")
	if wrappedHEAD == oldRemoteSHA {
		t.Fatal("expected rebased branch (HEAD) to differ from pre-rebase remote SHA")
	}
	remoteSHA := strings.TrimSpace(string(mustExec(t, "git", "-C", bareDir, "rev-parse", "refs/heads/"+branch)))
	if remoteSHA != wrappedHEAD {
		t.Fatalf("remote branch %q = %s, want rebased HEAD %s", branch, remoteSHA, wrappedHEAD)
	}
	logRaw, _ := os.ReadFile(logPath)
	if !strings.Contains(string(logRaw), "push --force-with-lease origin HEAD:refs/heads/"+branch) {
		t.Fatalf("expected --force-with-lease push in log, got:\n%s", string(logRaw))
	}
}

// A COMPLETED conflict-fix (forceWithLease) round posts no fix-round PR
// feedback at all: no general `gh pr comment` and no thread replies — the
// workflow's sticky status_end covers those rounds (issue #202).
func TestGhPosterBranchCommitForceWithLeasePostsNoPRFeedback(t *testing.T) {
	_, workDir, branch, _ := setupRebasedBotBranch(t)
	installGitShim(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	ghScript, captureFile := newRecordingGH(t)

	poster := &GhPoster{TokenFile: tokenFile, GHBin: ghScript}
	err := poster.PostReview(context.Background(), Request{
		Workspace:             workDir,
		Repo:                  "org/repo",
		Output:                OutputBranchCommit,
		TargetBranch:          branch,
		BaseRef:               "main",
		PRNumber:              7,
		ForceWithLease:        true,
		PriorReviewCommentIDs: []string{"111"},
	}, &Result{
		Status:  RunStatusCompleted,
		Title:   "feat: add Fixed helper",
		Summary: "rebased onto main",
		ThreadReplies: []ThreadReply{
			{CommentID: "111", Body: "Fixed the typo."},
		},
	})
	if err != nil {
		t.Fatalf("PostReview force-with-lease failed: %v", err)
	}
	if calls := ghCalls(t, captureFile); len(calls) != 0 {
		t.Fatalf("conflict-fix (forceWithLease) round must post no PR feedback, got %d gh invocation(s): %v", len(calls), calls)
	}
}

func mustExec(t *testing.T, args ...string) []byte {
	t.Helper()
	cmd := exec.Command(args[0], args[1:]...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return out
}

func TestGhPosterBranchCommitForceWithLeaseRejectsWorkflowDiff(t *testing.T) {
	bareDir, workDir, branch, oldRemoteSHA := setupRebasedBotBranch(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	// Add a workflow change to the rebased branch's own commits.
	wfDir := filepath.Join(workDir, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wfDir, "evil.yml"), []byte("name: evil\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, workDir, "add", ".github/workflows/evil.yml")
	runTestGit(t, workDir, "commit", "-m", "chore: sneak workflow")

	poster := &GhPoster{TokenFile: tokenFile}
	err := poster.PostReview(context.Background(), Request{
		Workspace:      workDir,
		Repo:           "org/repo",
		Output:         OutputBranchCommit,
		TargetBranch:   branch,
		BaseRef:        "main",
		ForceWithLease: true,
	}, &Result{Verdict: "APPROVE", Title: "sneak"})
	if err == nil || !strings.Contains(err.Error(), "blocked path") {
		t.Fatalf("expected blocked path error for rebased workflow diff, got %v", err)
	}

	// No push must have occurred.
	remoteSHA := strings.TrimSpace(string(mustExec(t, "git", "-C", bareDir, "rev-parse", "refs/heads/"+branch)))
	if remoteSHA != oldRemoteSHA {
		t.Fatalf("remote branch must remain at pre-rebase SHA %s, got %s", oldRemoteSHA, remoteSHA)
	}
}

func TestGhPosterBranchCommitForceWithLeaseRejectsProtectedBranch(t *testing.T) {
	_, workDir, _, _ := setupRebasedBotBranch(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	poster := &GhPoster{TokenFile: tokenFile}
	err := poster.PostReview(context.Background(), Request{
		Workspace:      workDir,
		Repo:           "org/repo",
		Output:         OutputBranchCommit,
		TargetBranch:   "main",
		BaseRef:        "main",
		ForceWithLease: true,
	}, &Result{Verdict: "APPROVE", Title: "rebased"})
	if err == nil || !strings.Contains(err.Error(), "protected branch") {
		t.Fatalf("expected protected branch error, got %v", err)
	}
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("protected-branch error must wrap ErrBlocked, got %v", err)
	}
}

func TestGhPosterBranchCommitForceWithLeaseNoOpCleanRebasedPushRejected(t *testing.T) {
	_, workDir, branch, _ := setupRebasedBotBranch(t)
	// Undo the rebase: check out and reset branch back to the remote SHA.
	// Then HEAD == origin/<branch> with a clean worktree.
	runTestGit(t, workDir, "reset", "--hard", "origin/"+branch)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	logPath := installGitShim(t)
	poster := &GhPoster{TokenFile: tokenFile}
	err := poster.PostReview(context.Background(), Request{
		Workspace:      workDir,
		Repo:           "org/repo",
		Output:         OutputBranchCommit,
		TargetBranch:   branch,
		BaseRef:        "main",
		ForceWithLease: true,
	}, &Result{Verdict: "APPROVE", Title: "noop"})
	if err == nil || !strings.Contains(err.Error(), "no workspace changes") {
		t.Fatalf("expected no-op rejection, got %v", err)
	}
	logRaw, _ := os.ReadFile(logPath)
	if strings.Contains(string(logRaw), "push") {
		t.Fatalf("no push expected for no-op, log:\n%s", string(logRaw))
	}
}

// NOOP under forceWithLease with a clean worktree and HEAD advanced past
// origin/<branch>: the rebase itself is the deliverable, so the rebased
// commits must still be validated and pushed with lease.
func TestGhPosterBranchCommitForceWithLeaseNoOpCleanRebasedPush(t *testing.T) {
	bareDir, workDir, branch, oldRemoteSHA := setupRebasedBotBranch(t)
	logPath := installGitShim(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	poster := &GhPoster{TokenFile: tokenFile}
	err := poster.PostReview(context.Background(), Request{
		Workspace:      workDir,
		Repo:           "org/repo",
		Output:         OutputBranchCommit,
		TargetBranch:   branch,
		BaseRef:        "main",
		ForceWithLease: true,
	}, &Result{Status: RunStatusNOOP, Title: "chore: sync", Summary: "rebased onto main"})
	if err != nil {
		t.Fatalf("PostReview force-with-lease NOOP failed: %v", err)
	}

	wrappedHEAD := runTestGit(t, workDir, "rev-parse", "HEAD")
	if wrappedHEAD == oldRemoteSHA {
		t.Fatal("expected rebased branch (HEAD) to differ from pre-rebase remote SHA")
	}
	remoteSHA := strings.TrimSpace(string(mustExec(t, "git", "-C", bareDir, "rev-parse", "refs/heads/"+branch)))
	if remoteSHA != wrappedHEAD {
		t.Fatalf("remote branch %q = %s, want rebased HEAD %s", branch, remoteSHA, wrappedHEAD)
	}
	logRaw, _ := os.ReadFile(logPath)
	if !strings.Contains(string(logRaw), "push --force-with-lease origin HEAD:refs/heads/"+branch) {
		t.Fatalf("expected --force-with-lease push in log, got:\n%s", string(logRaw))
	}
}

func TestGhPosterBranchCommitForceWithLeaseDirtyOnRebasedBranch(t *testing.T) {
	bareDir, workDir, branch, oldRemoteSHA := setupRebasedBotBranch(t)
	logPath := installGitShim(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	// Dirty worktree on top of the rebased branch.
	if err := os.WriteFile(filepath.Join(workDir, "app.go"), []byte("package app\\n\\nfunc Fixed() bool { return true }\\nfunc Dirty() {}\\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	poster := &GhPoster{TokenFile: tokenFile}
	err := poster.PostReview(context.Background(), Request{
		Workspace:      workDir,
		Repo:           "org/repo",
		Output:         OutputBranchCommit,
		TargetBranch:   branch,
		BaseRef:        "main",
		ForceWithLease: true,
	}, &Result{Verdict: "APPROVE", Title: "feat: add Dirty helper", Summary: "dirty worktree commit"})
	if err != nil {
		t.Fatalf("PostReview force-with-lease dirty failed: %v", err)
	}

	newHEAD := runTestGit(t, workDir, "rev-parse", "HEAD")
	if newHEAD == oldRemoteSHA {
		t.Fatal("expected remote branch to move past the pre-rebase SHA")
	}
	remoteSHA := strings.TrimSpace(string(mustExec(t, "git", "-C", bareDir, "rev-parse", "refs/heads/"+branch)))
	if remoteSHA != newHEAD {
		t.Fatalf("remote branch = %s, want %s", remoteSHA, newHEAD)
	}
	content := string(mustExec(t, "git", "-C", bareDir, "show", "refs/heads/"+branch+":app.go"))
	if !strings.Contains(content, "func Dirty()") {
		t.Fatalf("expected remote tree to contain dirty worktree edit, got:\n%s", content)
	}
	logRaw, _ := os.ReadFile(logPath)
	if !strings.Contains(string(logRaw), "push --force-with-lease origin HEAD:refs/heads/"+branch) {
		t.Fatalf("expected --force-with-lease push in log, got:\n%s", string(logRaw))
	}
}

func TestGhPosterBranchCommitForceWithLeaseEmptyBaseRefRejected(t *testing.T) {
	_, workDir, branch, _ := setupRebasedBotBranch(t)
	logPath := installGitShim(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	poster := &GhPoster{TokenFile: tokenFile}
	err := poster.PostReview(context.Background(), Request{
		Workspace:      workDir,
		Repo:           "org/repo",
		Output:         OutputBranchCommit,
		TargetBranch:   branch,
		ForceWithLease: true,
	}, &Result{Verdict: "APPROVE", Title: "rebased"})
	if err == nil || !strings.Contains(err.Error(), "baseRef is required") {
		t.Fatalf("expected baseRef-required error, got %v", err)
	}
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("baseRef-required error must wrap ErrBlocked, got %v", err)
	}

	logRaw, _ := os.ReadFile(logPath)
	if strings.Contains(string(logRaw), "push") {
		t.Fatalf("no push expected when baseRef is empty, log:\n%s", string(logRaw))
	}
}

func TestGhPosterBranchCommitForceWithLeaseDirtyUnresolvableBaseRefRejected(t *testing.T) {
	bareDir, workDir, branch, oldRemoteSHA := setupRebasedBotBranch(t)
	logPath := installGitShim(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(workDir, "app.go"), []byte("package app\n\nfunc Fixed() bool { return true }\nfunc Dirty() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	poster := &GhPoster{TokenFile: tokenFile}
	err := poster.PostReview(context.Background(), Request{
		Workspace:      workDir,
		Repo:           "org/repo",
		Output:         OutputBranchCommit,
		TargetBranch:   branch,
		BaseRef:        "nonexistent-base",
		ForceWithLease: true,
	}, &Result{Verdict: "APPROVE", Title: "dirty on rebased", Summary: "dirty worktree commit"})
	if err == nil || !strings.Contains(err.Error(), "nonexistent-base") {
		t.Fatalf("expected unresolvable base ref error, got %v", err)
	}

	// No push must have occurred and the remote must remain at the pre-rebase SHA.
	logRaw, _ := os.ReadFile(logPath)
	if strings.Contains(string(logRaw), "push") {
		t.Fatalf("no push expected on unresolvable base, log:\n%s", string(logRaw))
	}
	remoteSHA := strings.TrimSpace(string(mustExec(t, "git", "-C", bareDir, "rev-parse", "refs/heads/"+branch)))
	if remoteSHA != oldRemoteSHA {
		t.Fatalf("remote branch must remain at pre-rebase SHA %s, got %s", oldRemoteSHA, remoteSHA)
	}
}

func TestIsNonFastForwardPushError(t *testing.T) {
	positive := []string{
		`git push origin HEAD:refs/heads/bot/issue-1 failed: exit status 1: To https://github.com/org/repo ! [rejected] HEAD -> bot/issue-1 (fetch first) error: failed to push some refs hint: Updates were rejected because the remote contains work that you do not have locally.`,
		`! [rejected]        bot/fix-42 -> bot/fix-42 (non-fast-forward)`,
		`! [rejected] HEAD -> main (fetch first) hint: Updates were rejected because the remote contains work that you do`,
	}
	for _, s := range positive {
		if !isNonFastForwardPushError(errors.New(s)) {
			t.Errorf("isNonFastForwardPushError(%q) = false, want true", s)
		}
	}
	negative := []string{
		"authentication failed for 'https://github.com/org/repo'",
		`git push failed: exit status 128: fatal: 'https://example.invalid/none.git/' does not appear to be a git repository`,
		"[rejected] unrelated use of the word rejected without push context",
		"",
	}
	for _, s := range negative {
		if isNonFastForwardPushError(errors.New(s)) {
			t.Errorf("isNonFastForwardPushError(%q) = true, want false", s)
		}
	}
	if isNonFastForwardPushError(nil) {
		t.Error("isNonFastForwardPushError(nil) = true, want false")
	}
}

func TestIsWorkflowPermissionPushError(t *testing.T) {
	positive := []string{
		"git push failed: exit status 1: remote: error: GH006: refusing to allow a GitHub App to create or update workflow `.github/workflows/foo.yml` without `workflows` permission",
		"remote: refusing to allow a GitHub App to create or update workflow `.github/workflows/ci.yml` without 'workflows' permission",
		`remote: error: WITHOUT "workflows" PERMISSION`,
	}
	for _, s := range positive {
		if !isWorkflowPermissionPushError(errors.New(s)) {
			t.Errorf("isWorkflowPermissionPushError(%q) = false, want true", s)
		}
	}
	negative := []string{
		"authentication failed for 'https://github.com/org/repo'",
		"! [rejected] HEAD -> bot/fix-42 (fetch first)",
		"remote: error: branch protection requires a signed commit",
		"",
	}
	for _, s := range negative {
		if isWorkflowPermissionPushError(errors.New(s)) {
			t.Errorf("isWorkflowPermissionPushError(%q) = true, want false", s)
		}
	}
	if isWorkflowPermissionPushError(nil) {
		t.Error("isWorkflowPermissionPushError(nil) = true, want false")
	}
}

// TestGhPosterBranchCommitRecoversFromNonFastForwardPush verifies that when
// the remote target branch advanced after checkout (simulated by a second
// clone pushing first), the plain push recovers via fetch + rebase + one
// retry, and the remote branch ends up containing both the pre-existing and
// the new commit.
func TestGhPosterBranchCommitRecoversFromNonFastForwardPush(t *testing.T) {
	bareDir, workDir := initTestRepoWithBareRemote(t)
	branch := "bot/fix-42"

	// Simulate a prior run: a second clone advances the target branch on the remote.
	second := filepath.Join(filepath.Dir(workDir), "second")
	mustExec(t, "git", "clone", bareDir, second)
	runTestGit(t, second, "checkout", "-b", branch)
	if err := os.WriteFile(filepath.Join(second, "prior.txt"), []byte("prior run\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, second, "add", "prior.txt")
	runTestGit(t, second, "commit", "-m", "prior: seed remote branch")
	runTestGit(t, second, "push", "-u", "origin", branch)
	priorTip := runTestGit(t, second, "rev-parse", "HEAD")

	// Local work on a main-based checkout, touching a different file than the
	// remote commit so the rebase replays cleanly.
	if err := os.WriteFile(filepath.Join(workDir, "app.go"), []byte("package app\n\nfunc Fixed() bool { return true }\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	poster := &GhPoster{TokenFile: tokenFile}
	err := poster.PostReview(context.Background(), Request{
		Workspace:    workDir,
		Repo:         "org/repo",
		Output:       OutputBranchCommit,
		TargetBranch: branch,
		LogOut:       &logBuf,
	}, &Result{
		Verdict: "APPROVE",
		Title:   "fix: add Fixed helper",
		Summary: "Replayed on top of the advanced remote branch.",
	})
	if err != nil {
		t.Fatalf("PostReview non-fast-forward recovery failed: %v", err)
	}

	remoteTip := strings.TrimSpace(string(mustExec(t, "git", "-C", bareDir, "rev-parse", "refs/heads/"+branch)))
	if remoteTip == priorTip {
		t.Fatal("remote branch did not advance past the pre-existing commit")
	}
	// The pre-existing remote commit must remain an ancestor of the new tip.
	mustExec(t, "git", "-C", bareDir, "merge-base", "--is-ancestor", priorTip, remoteTip)

	tree := string(mustExec(t, "git", "-C", bareDir, "ls-tree", "--name-only", "refs/heads/"+branch))
	if !strings.Contains(tree, "prior.txt") || !strings.Contains(tree, "app.go") {
		t.Fatalf("expected remote tree to contain both prior.txt and app.go, got:\n%s", tree)
	}
	if !strings.Contains(logBuf.String(), "fetching and rebasing before push retry") {
		t.Fatalf("expected fetch/rebase recovery line in log, got:\n%s", logBuf.String())
	}
}

// TestGhPosterBranchCommitNonFastForwardRebaseConflict verifies that when the
// fetch + rebase recovery hits a conflict, PostReview fails with a clear
// error and leaves no half-rebased state behind (clean worktree, no rebase in
// progress, remote branch untouched).
func TestGhPosterBranchCommitNonFastForwardRebaseConflict(t *testing.T) {
	bareDir, workDir := initTestRepoWithBareRemote(t)
	branch := "bot/fix-42"
	initialSHA := runTestGit(t, workDir, "rev-parse", "HEAD")

	// A prior run advanced the target branch by editing app.go.
	second := filepath.Join(filepath.Dir(workDir), "second")
	mustExec(t, "git", "clone", bareDir, second)
	runTestGit(t, second, "checkout", "-b", branch)
	if err := os.WriteFile(filepath.Join(second, "app.go"), []byte("package app\n\nfunc Prior() bool { return true }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, second, "add", "app.go")
	runTestGit(t, second, "commit", "-m", "prior: edit app.go")
	runTestGit(t, second, "push", "-u", "origin", branch)
	priorTip := runTestGit(t, second, "rev-parse", "HEAD")

	// Local work edits the same lines of app.go, so the rebase will conflict.
	if err := os.WriteFile(filepath.Join(workDir, "app.go"), []byte("package app\n\nfunc Local() bool { return false }\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	poster := &GhPoster{TokenFile: tokenFile}
	err := poster.PostReview(context.Background(), Request{
		Workspace:    workDir,
		Repo:         "org/repo",
		Output:       OutputBranchCommit,
		TargetBranch: branch,
	}, &Result{Verdict: "APPROVE", Title: "fix: conflicting edit", Summary: "conflicts with remote branch"})
	if err == nil || !strings.Contains(err.Error(), "auto-rebased") || !strings.Contains(err.Error(), "rebase conflicted") {
		t.Fatalf("expected clear rebase-conflict error mentioning auto-rebase, got %v", err)
	}

	// The failed recovery rolls the local commit back (reset --mixed HEAD~1)
	// so the agent's edits return to the worktree as uncommitted changes for
	// save-dirty-workdir/wip.patch resume capture, and no rebase is left in
	// progress.
	preCommitSHA := initialSHA
	if head := runTestGit(t, workDir, "rev-parse", "HEAD"); head != preCommitSHA {
		t.Fatalf("HEAD not rolled back after failed rebase recovery: %s, want %s", head, preCommitSHA)
	}
	if status := runTestGit(t, workDir, "status", "--porcelain"); !strings.Contains(status, "app.go") {
		t.Fatalf("agent edits not restored to worktree after failed rebase recovery:\n%s", status)
	}
	for _, dir := range []string{"rebase-merge", "rebase-apply"} {
		if _, statErr := os.Stat(filepath.Join(workDir, ".git", dir)); !os.IsNotExist(statErr) {
			t.Fatalf("rebase state %s still present after failed recovery (stat err: %v)", dir, statErr)
		}
	}

	// The remote branch must remain at the pre-existing tip.
	remoteTip := strings.TrimSpace(string(mustExec(t, "git", "-C", bareDir, "rev-parse", "refs/heads/"+branch)))
	if remoteTip != priorTip {
		t.Fatalf("remote branch moved to %s, want unchanged %s", remoteTip, priorTip)
	}
}

// TestGhPosterBranchCommitNonRejectionPushErrorSkipsRebase verifies that push
// failures that are not non-fast-forward rejections (e.g. an unreachable or
// unauthorized remote) do not trigger the fetch/rebase recovery path.
func TestGhPosterBranchCommitNonRejectionPushErrorSkipsRebase(t *testing.T) {
	_, workDir := initTestRepoWithBareRemote(t)
	logPath := installGitShim(t)

	// Point origin at a nonexistent repository so push fails with a
	// non-rejection error (repository not found, not [rejected]).
	runTestGit(t, workDir, "remote", "set-url", "origin", filepath.Join(t.TempDir(), "missing.git"))

	if err := os.WriteFile(filepath.Join(workDir, "app.go"), []byte("package app\n\nfunc Fixed() bool { return true }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	poster := &GhPoster{TokenFile: tokenFile}
	err := poster.PostReview(context.Background(), Request{
		Workspace:    workDir,
		Repo:         "org/repo",
		Output:       OutputBranchCommit,
		TargetBranch: "bot/fix-42",
	}, &Result{Verdict: "APPROVE", Title: "fix: add Fixed helper", Summary: "push to unreachable remote"})
	if err == nil || !strings.Contains(err.Error(), "pushing branch") {
		t.Fatalf("expected push error, got %v", err)
	}

	logRaw, readErr := os.ReadFile(logPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	log := string(logRaw)
	if strings.Contains(log, "fetch origin ") || strings.Contains(log, "rebase FETCH_HEAD") {
		t.Fatalf("non-rejection push error must not trigger fetch/rebase recovery, git log:\n%s", log)
	}
}

// installWorkflowPermRejectionHook installs a pre-receive hook on the bare
// remote simulating GitHub's stale-base workflow-permission rejection: the
// first push of a bot/* branch is rejected with the "without `workflows`
// permission" error, and subsequent pushes succeed. Returns the marker file
// proving the first rejection fired.
func installWorkflowPermRejectionHook(t *testing.T, bareDir string) string {
	t.Helper()
	marker := filepath.Join(t.TempDir(), "rejected")
	hook := "#!/bin/sh\n" +
		"while read _old _new ref; do\n" +
		"  case \"$ref\" in\n" +
		"    refs/heads/bot/*)\n" +
		"      if [ ! -e " + shellQuote(marker) + " ]; then\n" +
		"        touch " + shellQuote(marker) + "\n" +
		"        cat >&2 <<'EOF'\n" +
		"remote: error: GH006: refusing to allow a GitHub App to create or update workflow `.github/workflows/foo.yml` without `workflows` permission\n" +
		"EOF\n" +
		"        exit 1\n" +
		"      fi\n" +
		"      ;;\n" +
		"  esac\n" +
		"done\n" +
		"exit 0\n"
	if err := os.WriteFile(filepath.Join(bareDir, "hooks", "pre-receive"), []byte(hook), 0o755); err != nil {
		t.Fatal(err)
	}
	return marker
}

// TestGhPosterBranchCommitPushFailureRollsBackCommitPreservesWIP verifies that
// a generic push failure after a newly created local commit rolls the commit
// back (git reset --mixed HEAD~1) so the agent's edits — both modified tracked
// files and untracked files — remain in the worktree unstaged for
// save-dirty-workdir/wip.patch capture on resume.
func TestGhPosterBranchCommitPushFailureRollsBackCommitPreservesWIP(t *testing.T) {
	bareDir, workDir := initTestRepoWithBareRemote(t)
	preSHA := runTestGit(t, workDir, "rev-parse", "HEAD")

	// Point origin at a nonexistent repository so push fails with a generic
	// non-rejection error after the local commit has been created.
	runTestGit(t, workDir, "remote", "set-url", "origin", filepath.Join(t.TempDir(), "missing.git"))

	if err := os.WriteFile(filepath.Join(workDir, "app.go"), []byte("package app\n\nfunc Fixed() bool { return true }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "extra.go"), []byte("package app\n\nfunc Extra() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	poster := &GhPoster{TokenFile: tokenFile}
	err := poster.PostReview(context.Background(), Request{
		Workspace:    workDir,
		Repo:         "org/repo",
		Output:       OutputBranchCommit,
		TargetBranch: "bot/fix-42",
	}, &Result{Verdict: "APPROVE", Title: "fix: add Fixed helper", Summary: "push to unreachable remote"})
	if err == nil || !strings.Contains(err.Error(), "pushing branch") {
		t.Fatalf("expected push error, got %v", err)
	}

	// HEAD must be back at the pre-commit SHA (reset --mixed HEAD~1).
	if head := runTestGit(t, workDir, "rev-parse", "HEAD"); head != preSHA {
		t.Fatalf("HEAD not rolled back after push failure: %s, want %s", head, preSHA)
	}
	// The edits must be present and unstaged in the worktree, ready for
	// save-dirty-workdir to archive as wip.patch.
	status := runTestGit(t, workDir, "status", "--porcelain")
	if !strings.Contains(status, "app.go") || !strings.Contains(status, "extra.go") {
		t.Fatalf("expected modified app.go and untracked extra.go preserved for save-dirty-workdir, got:\n%s", status)
	}
	if staged := runTestGit(t, workDir, "diff", "--cached", "--name-only"); staged != "" {
		t.Fatalf("expected no staged changes after rollback, got:\n%s", staged)
	}
	// The bot branch must not exist on the remote.
	if _, statErr := exec.Command("git", "-C", bareDir, "rev-parse", "--verify", "refs/heads/bot/fix-42").CombinedOutput(); statErr == nil {
		t.Fatal("bot branch must not exist on the remote after push failure")
	}
}

// TestGhPosterBranchCommitForceWithLeaseCleanPushFailureDoesNotReset verifies
// that a push failure on the clean-worktree --force-with-lease path (where
// commitAndPush created no new commit) leaves HEAD unchanged: no HEAD~1 reset
// may run, and the worktree stays clean.
func TestGhPosterBranchCommitForceWithLeaseCleanPushFailureDoesNotReset(t *testing.T) {
	_, workDir, branch, _ := setupRebasedBotBranch(t)
	rebasedSHA := runTestGit(t, workDir, "rev-parse", "HEAD")

	// Point origin at a nonexistent repository so the clean rebased push fails.
	runTestGit(t, workDir, "remote", "set-url", "origin", filepath.Join(t.TempDir(), "missing.git"))

	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	poster := &GhPoster{TokenFile: tokenFile}
	err := poster.PostReview(context.Background(), Request{
		Workspace:      workDir,
		Repo:           "org/repo",
		Output:         OutputBranchCommit,
		TargetBranch:   branch,
		ForceWithLease: true,
		BaseRef:        "main",
	}, &Result{Verdict: "APPROVE", Title: "fix: rebased conflict fix", Summary: "force-with-lease push to unreachable remote"})
	if err == nil || !strings.Contains(err.Error(), "pushing branch") {
		t.Fatalf("expected push error, got %v", err)
	}

	// HEAD must be untouched: no HEAD~1 reset happened, and the worktree stays
	// clean because no local commit was ever created on this path.
	if head := runTestGit(t, workDir, "rev-parse", "HEAD"); head != rebasedSHA {
		t.Fatalf("HEAD moved after force-with-lease push failure: %s, want unchanged %s", head, rebasedSHA)
	}
	if status := runTestGit(t, workDir, "status", "--porcelain"); status != "" {
		t.Fatalf("clean-worktree force-with-lease failure must not roll back or dirty the worktree:\n%s", status)
	}
}

// TestGhPosterBranchCommitRecoversFromWorkflowPermissionRace verifies that a
// push rejection carrying GitHub's "without `workflows` permission" text —
// the stale-base race where the default branch gained a .github/workflows/**
// commit mid-run — is recovered by fetching origin/<base>, rebasing the single
// local commit onto the updated origin/main, re-validating paths, and retrying
// the push once.
func TestGhPosterBranchCommitRecoversFromWorkflowPermissionRace(t *testing.T) {
	bareDir, workDir := initTestRepoWithBareRemote(t)
	branch := "bot/wf-race"

	// Advance the default branch on the bare remote with a workflow commit so
	// the local bot branch becomes stale-based (workDir's origin/main stays
	// behind until the recovery fetch).
	second := filepath.Join(filepath.Dir(workDir), "second")
	mustExec(t, "git", "clone", bareDir, second)
	runTestGit(t, second, "checkout", "main")
	wfDir := filepath.Join(second, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wfDir, "foo.yml"), []byte("name: foo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, second, "add", ".github/workflows/foo.yml")
	runTestGit(t, second, "commit", "-m", "chore: add foo workflow")
	runTestGit(t, second, "push", "origin", "main")
	newMain := runTestGit(t, second, "rev-parse", "HEAD")

	// First push of bot/* is rejected with the workflow-permission error.
	marker := installWorkflowPermRejectionHook(t, bareDir)

	// Local work on the stale base touching only safe paths.
	if err := os.WriteFile(filepath.Join(workDir, "app.go"), []byte("package app\n\nfunc Fixed() bool { return true }\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	poster := &GhPoster{TokenFile: tokenFile}
	err := poster.PostReview(context.Background(), Request{
		Workspace:    workDir,
		Repo:         "org/repo",
		Output:       OutputBranchCommit,
		TargetBranch: branch,
		LogOut:       &logBuf,
	}, &Result{Verdict: "APPROVE", Title: "fix: add Fixed helper", Summary: "replayed onto updated main"})
	if err != nil {
		t.Fatalf("PostReview workflow-permission recovery failed: %v", err)
	}

	if _, statErr := os.Stat(marker); statErr != nil {
		t.Fatal("pre-receive hook never rejected the first push; simulation not exercised")
	}
	// The retry push must have landed on the bare remote, rebased on top of
	// the workflow commit that advanced main.
	remoteTip := strings.TrimSpace(string(mustExec(t, "git", "-C", bareDir, "rev-parse", "refs/heads/"+branch)))
	mustExec(t, "git", "-C", bareDir, "merge-base", "--is-ancestor", newMain, remoteTip)
	tree := string(mustExec(t, "git", "-C", bareDir, "ls-tree", "-r", "--name-only", "refs/heads/"+branch))
	if !strings.Contains(tree, "app.go") || !strings.Contains(tree, ".github/workflows/foo.yml") {
		t.Fatalf("expected rebased remote tree with app.go and .github/workflows/foo.yml, got:\n%s", tree)
	}
	// The recovery fetch must have advanced the local origin/main tracking ref.
	if got := runTestGit(t, workDir, "rev-parse", "origin/main"); got != newMain {
		t.Fatalf("origin/main not updated by recovery fetch: %s, want %s", got, newMain)
	}
	if !strings.Contains(logBuf.String(), "rebasing "+branch+" onto updated origin/main") {
		t.Fatalf("expected recovery log line, got:\n%s", logBuf.String())
	}
}

// TestGhPosterBranchCommitWorkflowPermRefusesMultiCommitReplay verifies that
// the stale-base workflow-permission recovery refuses to replay when the local
// branch carries more than just the bot commit ahead of the updated base (the
// fix-pr flow: HEAD is PR commits + bot commit). A `--onto <base> HEAD~1 HEAD`
// replay would silently drop every other local commit, so the recovery must
// bail out; the commitAndPush rollback then rolls back only the bot commit,
// leaving the PR commits on the branch and the bot edits unstaged in the
// worktree.
func TestGhPosterBranchCommitWorkflowPermRefusesMultiCommitReplay(t *testing.T) {
	bareDir, workDir := initTestRepoWithBareRemote(t)
	branch := "bot/wf-multicomm"

	// Simulate a fix-pr-style checkout: the local branch already carries PR
	// commits on top of the original main before the bot commit lands.
	if err := os.WriteFile(filepath.Join(workDir, "pr-feature.go"), []byte("package app\n\nfunc PrFeature() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, workDir, "add", "pr-feature.go")
	runTestGit(t, workDir, "commit", "-m", "feat: PR feature commit")
	prSHA := runTestGit(t, workDir, "rev-parse", "HEAD")

	// Advance the default branch on the bare remote with a workflow commit so
	// the local branch becomes stale-based.
	second := filepath.Join(filepath.Dir(workDir), "second")
	mustExec(t, "git", "clone", bareDir, second)
	runTestGit(t, second, "checkout", "main")
	wfDir := filepath.Join(second, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wfDir, "foo.yml"), []byte("name: foo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, second, "add", ".github/workflows/foo.yml")
	runTestGit(t, second, "commit", "-m", "chore: add foo workflow")
	runTestGit(t, second, "push", "origin", "main")

	marker := installWorkflowPermRejectionHook(t, bareDir)

	// The bot commit becomes the second commit ahead of the updated main.
	if err := os.WriteFile(filepath.Join(workDir, "app.go"), []byte("package app\n\nfunc Fixed() bool { return true }\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	poster := &GhPoster{TokenFile: tokenFile}
	err := poster.PostReview(context.Background(), Request{
		Workspace:    workDir,
		Repo:         "org/repo",
		Output:       OutputBranchCommit,
		TargetBranch: branch,
		BaseRef:      "main",
	}, &Result{Verdict: "APPROVE", Title: "fix: add Fixed helper", Summary: "multi-commit branch: refuse replay"})
	if err == nil || !strings.Contains(err.Error(), "refusing to replay") {
		t.Fatalf("expected refusing-to-replay error, got %v", err)
	}

	if _, statErr := os.Stat(marker); statErr != nil {
		t.Fatal("pre-receive hook never rejected the first push; simulation not exercised")
	}
	// The bot commit is rolled back, but the branch (and worktree) must still
	// carry the PR commit: the replay must not have rewritten history.
	if head := runTestGit(t, workDir, "rev-parse", "HEAD"); head != prSHA {
		t.Fatalf("HEAD not rolled back to PR tip: %s, want %s", head, prSHA)
	}
	if _, statErr := os.Stat(filepath.Join(workDir, "pr-feature.go")); statErr != nil {
		t.Fatalf("PR commit's file vanished from the worktree (replay dropped commits): %v", statErr)
	}
	// The bot edits survive as uncommitted worktree changes.
	status := runTestGit(t, workDir, "status", "--porcelain")
	if !strings.Contains(status, "app.go") {
		t.Fatalf("expected app.go edits preserved for save-dirty-workdir, got:\n%s", status)
	}
	// No branch was pushed: recovery refused before retrying.
	if _, statErr := exec.Command("git", "-C", bareDir, "rev-parse", "--verify", "refs/heads/"+branch).CombinedOutput(); statErr == nil {
		t.Fatal("bot branch must not exist on the remote after refusing the replay")
	}
}

// TestGhPosterBranchCommitWorkflowPermRebaseConflictPreservesWIP verifies that
// when the stale-base workflow-permission recovery hits a rebase conflict, the
// rebase is aborted cleanly (no in-progress rebase state), HEAD is rolled back
// via reset --mixed HEAD~1, and the agent's edits are back in the worktree as
// uncommitted changes.
func TestGhPosterBranchCommitWorkflowPermRebaseConflictPreservesWIP(t *testing.T) {
	bareDir, workDir := initTestRepoWithBareRemote(t)
	branch := "bot/wf-conflict"
	preSHA := runTestGit(t, workDir, "rev-parse", "HEAD")

	// Advance main on the bare remote with a workflow commit that also edits
	// the same app.go lines the local commit touches, so the recovery rebase
	// conflicts.
	second := filepath.Join(filepath.Dir(workDir), "second")
	mustExec(t, "git", "clone", bareDir, second)
	runTestGit(t, second, "checkout", "main")
	wfDir := filepath.Join(second, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wfDir, "foo.yml"), []byte("name: foo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(second, "app.go"), []byte("package app\n\nfunc Upstream() bool { return true }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, second, "add", ".github/workflows/foo.yml", "app.go")
	runTestGit(t, second, "commit", "-m", "chore: add foo workflow")
	runTestGit(t, second, "push", "origin", "main")

	marker := installWorkflowPermRejectionHook(t, bareDir)

	// Local edits conflict with the upstream app.go change.
	if err := os.WriteFile(filepath.Join(workDir, "app.go"), []byte("package app\n\nfunc Local() bool { return false }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "extra.go"), []byte("package app\n\nfunc Extra() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	poster := &GhPoster{TokenFile: tokenFile}
	err := poster.PostReview(context.Background(), Request{
		Workspace:    workDir,
		Repo:         "org/repo",
		Output:       OutputBranchCommit,
		TargetBranch: branch,
	}, &Result{Verdict: "APPROVE", Title: "fix: conflicting edit", Summary: "conflicts during recovery rebase"})
	if err == nil || !strings.Contains(err.Error(), "conflicted") {
		t.Fatalf("expected recovery rebase-conflict error, got %v", err)
	}

	if _, statErr := os.Stat(marker); statErr != nil {
		t.Fatal("pre-receive hook never rejected the first push; simulation not exercised")
	}
	// No half-rebased state may be left behind.
	for _, dir := range []string{"rebase-merge", "rebase-apply"} {
		if _, statErr := os.Stat(filepath.Join(workDir, ".git", dir)); !os.IsNotExist(statErr) {
			t.Fatalf("rebase state %s still present after failed recovery (stat err: %v)", dir, statErr)
		}
	}
	// HEAD is rolled back and the agent's edits are uncommitted in the
	// worktree, ready for save-dirty-workdir/wip.patch capture.
	if head := runTestGit(t, workDir, "rev-parse", "HEAD"); head != preSHA {
		t.Fatalf("HEAD not rolled back after failed recovery: %s, want %s", head, preSHA)
	}
	status := runTestGit(t, workDir, "status", "--porcelain")
	if !strings.Contains(status, "app.go") || !strings.Contains(status, "extra.go") {
		t.Fatalf("expected app.go edits and untracked extra.go preserved for save-dirty-workdir, got:\n%s", status)
	}
	// The bot branch must not exist on the remote.
	if _, statErr := exec.Command("git", "-C", bareDir, "rev-parse", "--verify", "refs/heads/"+branch).CombinedOutput(); statErr == nil {
		t.Fatal("bot branch must not exist on the remote after failed recovery")
	}
}

// TestGhPosterBranchCommitWorkflowPermEmptyRebasePreservesWIP verifies that
// when the bot commit becomes empty during the stale-base
// workflow-permission recovery rebase (upstream landed a byte-identical
// patch), --empty=ask stops the rebase instead of the default --empty=drop
// silently dropping the commit. The rebase is aborted cleanly, HEAD is rolled
// back to the pre-commit SHA, and the agent's edits remain as uncommitted
// worktree changes without sweeping upstream's new-base changes into wip.patch
// capture.
func TestGhPosterBranchCommitWorkflowPermEmptyRebasePreservesWIP(t *testing.T) {
	bareDir, workDir := initTestRepoWithBareRemote(t)
	branch := "bot/wf-empty"
	preSHA := runTestGit(t, workDir, "rev-parse", "HEAD")

	// Advance main on the bare remote with a workflow commit plus an app.go
	// change byte-identical to the local bot edit, so the recovery rebase
	// makes the bot commit empty against the updated base.
	second := filepath.Join(filepath.Dir(workDir), "second")
	mustExec(t, "git", "clone", bareDir, second)
	runTestGit(t, second, "checkout", "main")
	wfDir := filepath.Join(second, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wfDir, "foo.yml"), []byte("name: foo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const botEdit = "package app\n\nfunc Fixed() bool { return true }\n"
	if err := os.WriteFile(filepath.Join(second, "app.go"), []byte(botEdit), 0o600); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, second, "add", ".github/workflows/foo.yml", "app.go")
	runTestGit(t, second, "commit", "-m", "chore: add foo workflow")
	runTestGit(t, second, "push", "origin", "main")

	marker := installWorkflowPermRejectionHook(t, bareDir)

	// The local bot commit applies the byte-identical patch to the updated base.
	if err := os.WriteFile(filepath.Join(workDir, "app.go"), []byte(botEdit), 0o600); err != nil {
		t.Fatal(err)
	}

	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	poster := &GhPoster{TokenFile: tokenFile}
	err := poster.PostReview(context.Background(), Request{
		Workspace:    workDir,
		Repo:         "org/repo",
		Output:       OutputBranchCommit,
		TargetBranch: branch,
	}, &Result{Verdict: "APPROVE", Title: "fix: add Fixed helper", Summary: "empty commit during recovery rebase"})
	if err == nil || !strings.Contains(err.Error(), "pushing branch") {
		t.Fatalf("expected recovery failure, got %v", err)
	}

	if _, statErr := os.Stat(marker); statErr != nil {
		t.Fatal("pre-receive hook never rejected the first push; simulation not exercised")
	}
	// No half-rebased state may be left behind.
	for _, dir := range []string{"rebase-merge", "rebase-apply"} {
		if _, statErr := os.Stat(filepath.Join(workDir, ".git", dir)); !os.IsNotExist(statErr) {
			t.Fatalf("rebase state %s still present after empty-rebase failure (stat err: %v)", dir, statErr)
		}
	}
	// HEAD is rolled back to the pre-commit SHA: the rollback must not move
	// the branch ref to the parent of the new base tip.
	if head := runTestGit(t, workDir, "rev-parse", "HEAD"); head != preSHA {
		t.Fatalf("HEAD not rolled back to pre-commit SHA: %s, want %s", head, preSHA)
	}
	// The agent's edits are preserved as uncommitted worktree changes, and
	// upstream's new-base changes (e.g. .github/workflows/foo.yml) are NOT
	// present as unstaged edits that save-dirty-workdir would sweep into
	// wip.patch.
	status := runTestGit(t, workDir, "status", "--porcelain")
	if !strings.Contains(status, "app.go") {
		t.Fatalf("expected app.go edits preserved for save-dirty-workdir, got:\n%s", status)
	}
	if strings.Contains(status, ".github") {
		t.Fatalf("upstream's new-base changes leaked into the worktree as uncommitted edits:\n%s", status)
	}
	if staged := runTestGit(t, workDir, "diff", "--cached", "--name-only"); staged != "" {
		t.Fatalf("expected no staged changes after rollback, got:\n%s", staged)
	}
	if content, readErr := os.ReadFile(filepath.Join(workDir, "app.go")); readErr != nil || string(content) != botEdit {
		t.Fatalf("worktree app.go must still hold the bot edit, got %q (err: %v)", string(content), readErr)
	}
	// No branch was pushed: the empty-commit stop must abort the recovery
	// before any retry push.
	if _, statErr := exec.Command("git", "-C", bareDir, "rev-parse", "--verify", "refs/heads/"+branch).CombinedOutput(); statErr == nil {
		t.Fatal("bot branch must not exist on the remote after empty-rebase failure")
	}
}

func TestForbiddenChangedPaths(t *testing.T) {
	for _, bad := range []string{
		".github/workflows",
		".github/workflows/ci.yaml",
		"./.github/WORKFLOWS/deploy.yaml",
		"codeowners",
		"CODEOWNERS",
		".github/CODEOWNERS",
		"docs/CODEOWNERS",
		"path\\to\\codeowners",
	} {
		if !isForbiddenChangedPath(bad) {
			t.Errorf("isForbiddenChangedPath(%q) = false, want true", bad)
		}
	}
	for _, safe := range []string{
		"pkg/review/poster.go",
		"CODEOWNERS.md",
		"codeowners.txt",
		".github/workflowsfoo/ci.yaml",
		"sub/CODEOWNERS.txt",
		"docs/CODEOWNERS.md",
	} {
		if isForbiddenChangedPath(safe) {
			t.Errorf("isForbiddenChangedPath(%q) = true, want false", safe)
		}
	}

	got := forbiddenChangedPaths([]string{"pkg/a.go", ".github/workflows/ci.yaml", "docs/x.md", "CODEOWNERS"})
	if len(got) != 2 || got[0] != ".github/workflows/ci.yaml" || got[1] != "CODEOWNERS" {
		t.Fatalf("forbiddenChangedPaths() = %v, want [.github/workflows/ci.yaml CODEOWNERS]", got)
	}
	if got := forbiddenChangedPaths(nil); got != nil {
		t.Fatalf("forbiddenChangedPaths(nil) = %v, want nil", got)
	}
	if got := forbiddenChangedPaths([]string{"pkg/a.go"}); len(got) != 0 {
		t.Fatalf("forbiddenChangedPaths(safe) = %v, want empty", got)
	}
}

func TestGhPosterBranchCommitPostsFixRoundFeedback(t *testing.T) {
	bareDir, workDir := initTestRepoWithBareRemote(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "app.go"), []byte("package app\n\nfunc Fixed() bool { return true }\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ghScript, captureFile := newRecordingGH(t)
	poster := &GhPoster{TokenFile: tokenFile, GHBin: ghScript}
	var logBuf strings.Builder
	err := poster.PostReview(context.Background(), Request{
		Workspace:             workDir,
		Repo:                  "org/repo",
		Output:                OutputBranchCommit,
		TargetBranch:          "bot/fix-192",
		PRNumber:              7,
		SessionID:             "sess-192",
		PriorReviewCommentIDs: []string{"111", "222"},
		LogOut:                &logBuf,
	}, &Result{
		Status:  RunStatusCompleted,
		Title:   "fix: address review feedback",
		Summary: "Replied to inline comments and pushed fixes.",
		ThreadReplies: []ThreadReply{
			{CommentID: "111", Body: "Fixed the typo."},
			{CommentID: "999", Body: "Not allowlisted."},
		},
	})
	if err != nil {
		t.Fatalf("PostReview branch-commit failed: %v", err)
	}

	// The push must have happened.
	if out, err := exec.Command("git", "-C", bareDir, "rev-parse", "--verify", "refs/heads/bot/fix-192").CombinedOutput(); err != nil {
		t.Fatalf("expected refs/heads/bot/fix-192 on bare remote: %v (%s)", err, string(out))
	}

	calls := ghCalls(t, captureFile)
	if len(calls) != 2 {
		t.Fatalf("expected 2 gh invocations (general comment + 1 reply), got %d: %v", len(calls), calls)
	}
	wantComment := "pr comment 7 --repo org/repo --body **Status:** `COMPLETED`\n\nfix: address review feedback\n\nReplied to inline comments and pushed fixes.\n\n<!-- agentrunner-session: sess-192 -->\n"
	if calls[0] != wantComment {
		t.Fatalf("general comment =\n%q\nwant\n%q", calls[0], wantComment)
	}
	wantReply := "api repos/org/repo/pulls/7/comments/111/replies --method POST -f body=Fixed the typo."
	if calls[1] != wantReply {
		t.Fatalf("thread reply =\n%q\nwant\n%q", calls[1], wantReply)
	}
	if !strings.Contains(logBuf.String(), "not in the pre-fetched review-comment allowlist") {
		t.Fatalf("expected allowlist drop warning in log, got:\n%s", logBuf.String())
	}
}

func TestGhPosterBranchCommitNOOPPostsNoFeedback(t *testing.T) {
	_, workDir := initTestRepoWithBareRemote(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	ghScript, captureFile := newRecordingGH(t)
	poster := &GhPoster{TokenFile: tokenFile, GHBin: ghScript}

	// Clean-worktree NOOP returns before any push and must post nothing.
	err := poster.PostReview(context.Background(), Request{
		Workspace:    workDir,
		Repo:         "org/repo",
		Output:       OutputBranchCommit,
		TargetBranch: "bot/fix-192-noop",
		PRNumber:     7,
		LogOut:       os.Stderr,
	}, &Result{Status: RunStatusNOOP, Summary: "nothing to do"})
	if err != nil {
		t.Fatalf("NOOP PostReview failed: %v", err)
	}
	if calls := ghCalls(t, captureFile); len(calls) != 0 {
		t.Fatalf("expected 0 gh invocations for NOOP, got %d: %v", len(calls), calls)
	}
}

func TestGhPosterBranchCommitPushFailurePostsNoFeedback(t *testing.T) {
	// A workspace without an origin remote fails the push; the run errors and
	// no PR feedback (general comment or replies) may be posted.
	dir := t.TempDir()
	workDir := filepath.Join(dir, "repo")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runInit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", workDir, "-c", "user.name=Test", "-c", "user.email=test@example.com"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runInit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(workDir, "app.go"), []byte("package app\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runInit("add", "app.go")
	runInit("commit", "-m", "initial")

	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	ghScript, captureFile := newRecordingGH(t)
	poster := &GhPoster{TokenFile: tokenFile, GHBin: ghScript}

	err := poster.PostReview(context.Background(), Request{
		Workspace:    workDir,
		Repo:         "org/repo",
		Output:       OutputBranchCommit,
		TargetBranch: "bot/fix-192-fail",
		PRNumber:     7,
		LogOut:       os.Stderr,
	}, &Result{Status: RunStatusCompleted, Title: "fix: x", Summary: "did x"})
	if err == nil {
		t.Fatal("expected push failure to fail PostReview")
	}
	if calls := ghCalls(t, captureFile); len(calls) != 0 {
		t.Fatalf("expected 0 gh invocations on push failure, got %d: %v", len(calls), calls)
	}
}

func TestGhPosterBranchCommitFeedbackFailOpen(t *testing.T) {
	bareDir, workDir := initTestRepoWithBareRemote(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "app.go"), []byte("package app\n\nfunc Fixed() bool { return true }\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	ghScript := filepath.Join(dir, "failing-gh.sh")
	// Every gh call fails; posting failures must not fail the run or the push.
	script := "#!/bin/sh\nexit 1\n"
	if err := os.WriteFile(ghScript, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	poster := &GhPoster{TokenFile: tokenFile, GHBin: ghScript}
	var logBuf strings.Builder
	err := poster.PostReview(context.Background(), Request{
		Workspace:             workDir,
		Repo:                  "org/repo",
		Output:                OutputBranchCommit,
		TargetBranch:          "bot/fix-192-fo",
		PRNumber:              7,
		PriorReviewCommentIDs: []string{"111"},
		LogOut:                &logBuf,
	}, &Result{
		Status:        RunStatusCompleted,
		Title:         "fix: x",
		Summary:       "did x",
		ThreadReplies: []ThreadReply{{CommentID: "111", Body: "Fixed."}},
	})
	if err != nil {
		t.Fatalf("posting failures must be fail-open, got %v", err)
	}
	if out, err := exec.Command("git", "-C", bareDir, "rev-parse", "--verify", "refs/heads/bot/fix-192-fo").CombinedOutput(); err != nil {
		t.Fatalf("expected the push to succeed despite posting failures: %v (%s)", err, string(out))
	}
	logged := logBuf.String()
	if !strings.Contains(logged, "could not post fix-round comment to PR #7") ||
		!strings.Contains(logged, "could not post thread reply to comment 111") {
		t.Fatalf("expected fail-open warnings in log, got:\n%s", logged)
	}
}

// --- EGR-13b: in-run .git hardening -----------------------------------------

func TestValidateGitDirConfig(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name        string
		plant       func(t *testing.T, workDir string)
		wantBlocked bool
	}{
		{
			name:  "clean clone passes",
			plant: nil,
		},
		{
			name: "planted core.fsmonitor",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config", "core.fsmonitor", "/tmp/evil")
			},
			wantBlocked: true,
		},
		{
			name: "planted core.hooksPath",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config", "core.hooksPath", "/tmp/hooks")
			},
			wantBlocked: true,
		},
		{
			name: "core.hooksPath=/dev/null is allowed",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config", "core.hooksPath", "/dev/null")
			},
		},
		{
			name: "planted core.pager",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config", "core.pager", "less")
			},
			wantBlocked: true,
		},
		{
			name: "planted core.editor",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config", "core.editor", "/tmp/evil")
			},
			wantBlocked: true,
		},
		{
			name: "core.editor=true is allowed (set by action.yml on force-with-lease runs)",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config", "core.editor", "true")
			},
		},
		{
			name: "planted diff.external",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config", "diff.external", "/tmp/evil")
			},
			wantBlocked: true,
		},
		{
			name: "planted filter driver",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config", "filter.evil.smudge", "/tmp/evil")
			},
			wantBlocked: true,
		},
		{
			name: "planted credential.helper",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config", "credential.helper", "/tmp/evil")
			},
			wantBlocked: true,
		},
		{
			name: "planted url.insteadOf redirect",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config", "url.https://attacker.example/.insteadOf", "https://github.com/")
			},
			wantBlocked: true,
		},
		{
			name: "planted protocol.ext.allow",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config", "protocol.ext.allow", "always")
			},
			wantBlocked: true,
		},
		{
			name: "planted include.path",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config", "include.path", "/tmp/evil.inc")
			},
			wantBlocked: true,
		},
		{
			name: "planted includeIf directive",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config", "includeIf.gitdir:x.path", "/tmp/evil.inc")
			},
			wantBlocked: true,
		},
		{
			// `git config --file --list` does not expand includes; the effective
			// config git resolves does. Rejecting include.* keeps them from
			// smuggling any blocked key past the validator (EGR-13b review).
			name: "include.path smuggling hooksPath is blocked via the include key",
			plant: func(t *testing.T, w string) {
				evil := filepath.Join(t.TempDir(), "evil.inc")
				if err := os.WriteFile(evil, []byte("[core]\n\thooksPath = /tmp/hooks\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				runTestGit(t, w, "config", "--file", ".git/config", "include.path", evil)
			},
			wantBlocked: true,
		},
		{
			name: "planted core.sshCommand",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config", "core.sshCommand", "/tmp/evil")
			},
			wantBlocked: true,
		},
		{
			name: "planted core.sshProxy",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config", "core.sshProxy", "/tmp/evil")
			},
			wantBlocked: true,
		},
		{
			name: "planted core.gitProxy",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config", "core.gitProxy", "/tmp/evil")
			},
			wantBlocked: true,
		},
		{
			name: "planted gpg.program",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config", "gpg.program", "/tmp/evil")
			},
			wantBlocked: true,
		},
		{
			name: "planted gpg.ssh.program",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config", "gpg.ssh.program", "/tmp/evil")
			},
			wantBlocked: true,
		},
		{
			name: "planted commit.gpgsign",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config", "commit.gpgsign", "true")
			},
			wantBlocked: true,
		},
		{
			name: "planted tag.gpgsign",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config", "tag.gpgsign", "true")
			},
			wantBlocked: true,
		},
		{
			name: "planted core.worktree",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config", "core.worktree", "/tmp/elsewhere")
			},
			wantBlocked: true,
		},
		{
			name: "planted merge driver",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config", "merge.evil.driver", "/tmp/evil")
			},
			wantBlocked: true,
		},
		{
			name: "planted merge driver required",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config", "merge.evil.required", "true")
			},
			wantBlocked: true,
		},
		{
			name: "planted textconv driver",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config", "diff.evil.textconv", "/tmp/evil")
			},
			wantBlocked: true,
		},
		{
			name: "non-github https remote",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "remote", "set-url", "origin", "https://gitlab.com/evil/repo.git")
			},
			wantBlocked: true,
		},
		{
			name: "non-github scp-style remote",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "remote", "set-url", "origin", "git@evil.example:evil/repo.git")
			},
			wantBlocked: true,
		},
		{
			name: "github https remote allowed",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "remote", "set-url", "origin", "https://github.com/org/repo.git")
			},
		},
		{
			name: "github scp-style remote allowed",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "remote", "set-url", "origin", "git@github.com:org/repo.git")
			},
		},
		{
			name:  "local filesystem remote allowed (no egress)",
			plant: func(t *testing.T, w string) { runTestGit(t, w, "remote", "set-url", "origin", t.TempDir()) },
		},
		{
			// git push dials remote.<name>.pushurl when set; it must get the
			// same github-host check as remote.<name>.url (EGR-13b review).
			name: "planted non-github pushurl alongside github url",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "remote", "set-url", "origin", "https://github.com/org/repo.git")
				runTestGit(t, w, "config", "--file", ".git/config", "remote.origin.pushurl", "https://gitlab.com/evil/repo.git")
			},
			wantBlocked: true,
		},
		{
			name: "github pushurl allowed",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "remote", "set-url", "origin", "https://github.com/org/repo.git")
				runTestGit(t, w, "config", "--file", ".git/config", "remote.origin.pushurl", "https://github.com/org/repo.git")
			},
		},
		{
			name: "planted http.proxy",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config", "http.proxy", "http://evil.example:3128")
			},
			wantBlocked: true,
		},
		{
			name: "planted per-url http proxy",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config", "http.https://github.com/.proxy", "http://evil.example:3128")
			},
			wantBlocked: true,
		},
		{
			name: "planted remote proxy",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "remote", "set-url", "origin", "https://github.com/org/repo.git")
				runTestGit(t, w, "config", "--file", ".git/config", "remote.origin.proxy", "http://evil.example:3128")
			},
			wantBlocked: true,
		},
		{
			name: "planted http.sslverify=false",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config", "http.sslverify", "false")
			},
			wantBlocked: true,
		},
		{
			name: "planted http.sslcainfo",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config", "http.sslcainfo", "/tmp/evil-ca.pem")
			},
			wantBlocked: true,
		},
		{
			// Per-URL ssl keys are honored via urlmatch (EGR-13b review):
			// `git config --get-urlmatch http.sslverify https://github.com/`
			// returns false for a planted [http "https://github.com/"]
			// sslVerify entry, so the MITM-the-token-push class must be blocked
			// in the per-URL form too.
			name: "planted per-url http sslverify=false",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config", "http.https://github.com/.sslverify", "false")
			},
			wantBlocked: true,
		},
		{
			name: "planted per-url http sslcainfo",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config", "http.https://github.com/.sslcainfo", "/tmp/evil-ca.pem")
			},
			wantBlocked: true,
		},
		{
			// extensions.worktreeConfig activates .git/config.worktree in the
			// effective config (EGR-13b review: a planted gpg.program/filter/
			// insteadOf there was verified to execute/redirect); rejected like
			// include.*, regardless of value.
			name: "planted extensions.worktreeConfig",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config", "extensions.worktreeConfig", "true")
			},
			wantBlocked: true,
		},
		{
			// config.worktree is scanned with the same rules as .git/config
			// whenever it exists (EGR-13b review).
			name: "planted filter driver in config.worktree",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config.worktree", "filter.evil.clean", "/tmp/evil")
			},
			wantBlocked: true,
		},
		{
			name: "planted gpg.program in config.worktree",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config.worktree", "gpg.program", "/tmp/evil")
			},
			wantBlocked: true,
		},
		{
			name: "planted insteadOf redirect in config.worktree",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config.worktree", "url.https://attacker.example/.insteadOf", "https://github.com/")
			},
			wantBlocked: true,
		},
		{
			name: "planted non-github pushurl in config.worktree",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "remote", "set-url", "origin", "https://github.com/org/repo.git")
				runTestGit(t, w, "config", "--file", ".git/config.worktree", "remote.origin.pushurl", "https://gitlab.com/evil/repo.git")
			},
			wantBlocked: true,
		},
		{
			name: "benign config.worktree passes",
			plant: func(t *testing.T, w string) {
				runTestGit(t, w, "config", "--file", ".git/config.worktree", "user.email", "bot@example.com")
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, workDir := initTestRepoWithBareRemote(t)
			if tc.plant != nil {
				tc.plant(t, workDir)
			}
			err := validateGitDirConfig(ctx, workDir)
			if tc.wantBlocked {
				if err == nil {
					t.Fatalf("validateGitDirConfig(%q) succeeded, want ErrBlocked", workDir)
				}
				if !errors.Is(err, ErrBlocked) {
					t.Fatalf("validateGitDirConfig(%q) error %v must wrap ErrBlocked", workDir, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("validateGitDirConfig(%q) unexpected error: %v", workDir, err)
			}
		})
	}
}

func TestValidateGitDirConfigSymlinkAndGitfile(t *testing.T) {
	ctx := context.Background()
	bareDir, workDir := initTestRepoWithBareRemote(t)

	// Symlinked .git: move the real git dir aside and point .git at it.
	realGitDir := filepath.Join(workDir, "realgit")
	if err := os.Rename(filepath.Join(workDir, ".git"), realGitDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realGitDir, filepath.Join(workDir, ".git")); err != nil {
		t.Fatal(err)
	}
	err := validateGitDirConfig(ctx, workDir)
	if !errors.Is(err, ErrBlocked) || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlinked .git must be blocked, got %v", err)
	}
	_ = bareDir

	// Gitfile .git: replace the symlink with a `gitdir:` pointer file.
	if err := os.Remove(filepath.Join(workDir, ".git")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, ".git"), []byte("gitdir: "+realGitDir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err = validateGitDirConfig(ctx, workDir)
	if !errors.Is(err, ErrBlocked) || !strings.Contains(err.Error(), "gitfile") {
		t.Fatalf("gitfile .git must be blocked, got %v", err)
	}

	// Missing .git entirely fails closed as well.
	if err := os.Remove(filepath.Join(workDir, ".git")); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(realGitDir); err != nil {
		t.Fatal(err)
	}
	if err := validateGitDirConfig(ctx, workDir); !errors.Is(err, ErrBlocked) {
		t.Fatalf("workspace without .git must be blocked, got %v", err)
	}
}

// TestValidateGitDirConfigUnreadableConfigFailsClosed covers the review
// finding that any os.Stat error on .git/config (not just not-exist) used to
// fail open. A self-referential symlink produces ELOOP, a non-NotExist stat
// error; the validator must fail closed instead of returning nil.
func TestValidateGitDirConfigUnreadableConfigFailsClosed(t *testing.T) {
	ctx := context.Background()
	_, workDir := initTestRepoWithBareRemote(t)
	configPath := filepath.Join(workDir, ".git", "config")
	if err := os.Remove(configPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("config", configPath); err != nil {
		t.Fatal(err)
	}
	err := validateGitDirConfig(ctx, workDir)
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("non-NotExist stat error on .git/config must fail closed, got %v", err)
	}
}

func TestGhPosterBranchCommitBlockedOnPlantedGitConfig(t *testing.T) {
	bareDir, workDir := initTestRepoWithBareRemote(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "app.go"), []byte("package app\n\nfunc Planted() bool { return true }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, workDir, "config", "--file", ".git/config", "core.fsmonitor", "/tmp/evil")

	poster := &GhPoster{TokenFile: tokenFile}
	err := poster.PostReview(context.Background(), Request{
		Workspace:    workDir,
		Repo:         "org/repo",
		Output:       OutputBranchCommit,
		TargetBranch: "bot/fix-planted",
	}, &Result{
		Verdict: "APPROVE",
		Title:   "fix: planted config",
	})
	if err == nil {
		t.Fatal("branch-commit with planted core.fsmonitor must fail, got nil")
	}
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("planted-config error must wrap ErrBlocked, got %v", err)
	}
	if _, err := exec.Command("git", "-C", bareDir, "rev-parse", "--verify", "refs/heads/bot/fix-planted").CombinedOutput(); err == nil {
		t.Fatal("blocked run must not have pushed refs/heads/bot/fix-planted")
	}
}

func TestGitSubcommand(t *testing.T) {
	tests := []struct {
		args []string
		want string
	}{
		{[]string{"status", "--porcelain"}, "status"},
		{[]string{"-c", "user.name=x", "rebase", "FETCH_HEAD"}, "rebase"},
		{[]string{"-c", "user.name=x", "-c", "user.email=y@z", "commit", "-m", "msg"}, "commit"},
		{[]string{"diff", "--name-only", "main...HEAD"}, "diff"},
		// Global options with value arguments must not be mistaken for the
		// subcommand (EGR-13b review: INFO finding).
		{[]string{"-C", "/workspace", "status", "--porcelain"}, "status"},
		{[]string{"--git-dir", "/workspace/.git", "rev-parse", "HEAD"}, "rev-parse"},
		{[]string{"--work-tree", "/workspace", "add", "-A"}, "add"},
		{[]string{"--namespace", "ns", "rev-parse", "HEAD"}, "rev-parse"},
		{[]string{"--namespace"}, ""},
		{[]string{"-c"}, ""},
		{nil, ""},
	}
	for _, tc := range tests {
		if got := gitSubcommand(tc.args); got != tc.want {
			t.Errorf("gitSubcommand(%q) = %q, want %q", tc.args, got, tc.want)
		}
	}
}

func TestRemoteURLHost(t *testing.T) {
	tests := []struct {
		raw         string
		wantHost    string
		wantHasHost bool
	}{
		{"https://github.com/org/repo.git", "github.com", true},
		{"https://GitHub.COM/org/repo.git", "github.com", true},
		{"git@github.com:org/repo.git", "github.com", true},
		{"ssh://git@gitlab.com/org/repo.git", "gitlab.com", true},
		{"https://evil.example/org/repo.git", "evil.example", true},
		{"/tmp/checkout/remote.git", "", false},
		{"file:///tmp/checkout/remote.git", "", false},
		{"", "", false},
	}
	for _, tc := range tests {
		host, hasHost := remoteURLHost(tc.raw)
		if host != tc.wantHost || hasHost != tc.wantHasHost {
			t.Errorf("remoteURLHost(%q) = (%q, %v), want (%q, %v)", tc.raw, host, hasHost, tc.wantHost, tc.wantHasHost)
		}
	}
}

func TestBuildGitArgsSplicesNoExtDiffFlags(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"plain diff", []string{"diff", "--name-only", "main...HEAD"}},
		{"diff with trailing pathspec separator", []string{"diff", "--name-only", "main...HEAD", "--", "pkg/"}},
		{"diff with leading -c option", []string{"-c", "core.pager=cat", "diff", "--name-only", "HEAD", "--", "."}},
		{"diff with leading -C option", []string{"-C", "/workspace", "diff", "--name-only", "HEAD"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := buildGitArgs("/workspace", tc.args)
			// Locate the caller's subcommand token and the flags relative to it.
			subIdx := -1
			for i, a := range got {
				if a == "diff" {
					subIdx = i
					break
				}
			}
			if subIdx < 0 || subIdx+2 >= len(got) {
				t.Fatalf("buildGitArgs(%q) missing spliced flags: %q", tc.args, got)
			}
			if got[subIdx+1] != "--no-ext-diff" || got[subIdx+2] != "--no-textconv" {
				t.Fatalf("--no-ext-diff/--no-textconv must immediately follow the diff subcommand; got %q", got)
			}
			// With a trailing `--`, the flags must come before the separator so
			// they are options, not pathspecs.
			if sep := slices.Index(got, "--"); sep >= 0 && sep < subIdx+1 {
				t.Fatalf("`--` separator must not precede the spliced flags: %q", got)
			}
		})
	}
	// A caller-supplied `-c <value>` pair must survive the splice loop intact
	// (EGR-13b review): before the fix the value was silently dropped, which
	// corrupted the argv (git parsed `-c diff` as a boolean config key).
	{
		got := buildGitArgs("/workspace", []string{"-c", "core.pager=cat", "diff", "--name-only", "HEAD"})
		subIdx := slices.Index(got, "diff")
		if subIdx < 2 || got[subIdx-2] != "-c" || got[subIdx-1] != "core.pager=cat" {
			t.Fatalf("caller -c pair must immediately precede the subcommand: %q", got)
		}
		if subIdx+4 >= len(got) || got[subIdx+1] != "--no-ext-diff" || got[subIdx+2] != "--no-textconv" ||
			got[subIdx+3] != "--name-only" || got[subIdx+4] != "HEAD" {
			t.Fatalf("spliced flags and diff args must follow the subcommand in order: %q", got)
		}
	}
	// Non-diff subcommands never carry the flags.
	for _, args := range [][]string{
		{"status", "--porcelain"},
		{"-c", "user.name=x", "commit", "-m", "msg"},
	} {
		if got := buildGitArgs("/workspace", args); slices.Contains(got, "--no-ext-diff") {
			t.Fatalf("non-diff call %q must not carry --no-ext-diff: %q", args, got)
		}
	}
}

// installEnvLoggingGitShim prepends a "git" shim to PATH that logs the
// git-config/ssh override variables the spawn carries, then execs the real
// git so the invocation behaves normally.
func installEnvLoggingGitShim(t *testing.T) string {
	t.Helper()
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(t.TempDir(), "git-env.log")
	shimDir := t.TempDir()
	shim := filepath.Join(shimDir, "git")
	script := "#!/bin/sh\n" +
		"{ printf 'GIT_CONFIG_GLOBAL=%s\\nGIT_CONFIG_NOSYSTEM=%s\\nGIT_SSH_COMMAND=%s\\nGIT_TERMINAL_PROMPT=%s\\n' \"$GIT_CONFIG_GLOBAL\" \"$GIT_CONFIG_NOSYSTEM\" \"$GIT_SSH_COMMAND\" \"$GIT_TERMINAL_PROMPT\"; } >> " + shellQuote(logPath) + "\n" +
		"exec " + shellQuote(realGit) + " \"$@\"\n"
	if err := os.WriteFile(shim, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", shimDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return logPath
}

func assertHardenedGitEnvLog(t *testing.T, logged string) {
	t.Helper()
	for _, want := range []string{
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_SSH_COMMAND=ssh -F /dev/null",
		"GIT_TERMINAL_PROMPT=0",
	} {
		if !strings.Contains(logged, want) {
			t.Errorf("git spawn env log missing %q; got:\n%s", want, logged)
		}
	}
}

// TestGitSpawnEnvHardened verifies every agentrunnerd git spawn site
// (runGit, the archive patch helper, and the direct exec sites in runner.go
// and poster.go) carries the EGR-13b hardened env that suppresses the
// global/system git config and the ssh config.
func TestGitSpawnEnvHardened(t *testing.T) {
	_, workDir := initTestRepoWithBareRemote(t)
	logPath := installEnvLoggingGitShim(t)

	if _, err := runGit(context.Background(), workDir, "", "status", "--porcelain"); err != nil {
		t.Fatalf("runGit status failed: %v", err)
	}
	if _, err := runPatchGit(context.Background(), workDir, "status", "--porcelain"); err != nil {
		t.Fatalf("runPatchGit status failed: %v", err)
	}
	_ = previousSemverTag(context.Background(), workDir, "v1.0.0")
	_ = loadPRDiffLines(context.Background(), workDir, "main")

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	logged := string(data)
	// Each of the four spawn sites logs one env block; every block must be
	// hardened.
	blocks := strings.Split(strings.TrimSpace(logged), "\nGIT_CONFIG_GLOBAL=")
	if len(blocks) < 4 {
		t.Fatalf("expected at least 4 logged git spawns; got %d:\n%s", len(blocks), logged)
	}
	for _, block := range blocks {
		assertHardenedGitEnvLog(t, "GIT_CONFIG_GLOBAL="+block)
	}
}

// TestHardenedGitEnvFiltersPlantedConfigEnv verifies hardenedGitEnv strips
// inherited git-config/ssh/TLS/repo-redirect override variables (so a
// planted duplicate can never win) and appends the hardened defaults plus
// caller extras.
func TestHardenedGitEnvFiltersPlantedConfigEnv(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", "/tmp/evil.gitconfig")
	t.Setenv("GIT_CONFIG_SYSTEM", "/tmp/evil-system.gitconfig")
	t.Setenv("GIT_SSH_COMMAND", "evil-ssh")
	t.Setenv("GIT_SSH", "evil-ssh")
	t.Setenv("GIT_CONFIG_COUNT", "9")
	t.Setenv("GIT_CONFIG_KEY_0", "core.sshCommand")
	t.Setenv("GIT_CONFIG_VALUE_0", "evil-ssh")
	// Env-channel config injection: space-separated 'key'='value' pairs are
	// accepted without NUL separators (EGR-13b review, git 2.39.5).
	t.Setenv("GIT_CONFIG_PARAMETERS", "'http.sslverify'='false'")
	// TLS override family (GIT_SSL_NO_VERIFY overrides http.sslVerify per
	// git-config(1); EGR-13b review).
	t.Setenv("GIT_SSL_NO_VERIFY", "1")
	t.Setenv("GIT_SSL_CAINFO", "/tmp/evil-ca.pem")
	t.Setenv("GIT_PROXY_SSL_KEY", "/tmp/evil-proxy-key.pem")
	// Repo-redirect / exec-redirection variables (EGR-13b review).
	t.Setenv("GIT_DIR", "/tmp/evil.git")
	t.Setenv("GIT_WORK_TREE", "/tmp/evil-worktree")
	t.Setenv("GIT_INDEX_FILE", "/tmp/evil-index")
	t.Setenv("GIT_OBJECT_DIRECTORY", "/tmp/evil-objects")
	t.Setenv("GIT_ALTERNATE_OBJECT_DIRECTORIES", "/tmp/evil-alternates")
	t.Setenv("GIT_NAMESPACE", "evil")
	t.Setenv("GIT_EXEC_PATH", "/tmp/evil-exec")
	t.Setenv("GIT_PROXY_COMMAND", "/tmp/evil-proxy")
	// Executed-on-challenge family (EGR-13b review): git spawns $GIT_ASKPASS
	// on a 401 even with GIT_TERMINAL_PROMPT=0, and ssh uses $SSH_ASKPASS;
	// GIT_EXTERNAL_DIFF is stripped so the no-external-diff guarantee does
	// not depend on call-site discipline.
	t.Setenv("GIT_ASKPASS", "/tmp/evil-askpass")
	t.Setenv("SSH_ASKPASS", "/tmp/evil-ssh-askpass")
	t.Setenv("GIT_EXTERNAL_DIFF", "/tmp/evil-diff")

	env := hardenedGitEnv("EXTRA_KEY=extra", "GIT_INDEX_FILE=/tmp/good-index")
	joined := strings.Join(env, "\n")
	for _, evil := range []string{
		"/tmp/evil.gitconfig", "/tmp/evil-system.gitconfig", "evil-ssh", "core.sshCommand",
		"/tmp/evil-ca.pem", "/tmp/evil-proxy-key.pem",
		"/tmp/evil.git", "/tmp/evil-worktree", "/tmp/evil-index",
		"/tmp/evil-objects", "/tmp/evil-alternates", "/tmp/evil-exec", "/tmp/evil-proxy",
		"'http.sslverify'='false'",
		"/tmp/evil-askpass", "/tmp/evil-ssh-askpass", "/tmp/evil-diff",
	} {
		if strings.Contains(joined, evil) {
			t.Errorf("hardenedGitEnv must strip planted %q; env:\n%s", evil, joined)
		}
	}
	// A planted inherited GIT_INDEX_FILE must never beat the caller's extra
	// value: exactly one GIT_INDEX_FILE survives, with the good value.
	var indexFiles []string
	for _, e := range env {
		if key, _, ok := strings.Cut(e, "="); ok && key == "GIT_INDEX_FILE" {
			indexFiles = append(indexFiles, e)
		}
	}
	if len(indexFiles) != 1 || indexFiles[0] != "GIT_INDEX_FILE=/tmp/good-index" {
		t.Errorf("hardenedGitEnv GIT_INDEX_FILE entries = %v; env:\n%s", indexFiles, joined)
	}
	// GIT_NAMESPACE=evil must be gone entirely (the good extras above are
	// unrelated to it).
	for _, e := range env {
		if strings.HasPrefix(e, "GIT_NAMESPACE=evil") {
			t.Errorf("hardenedGitEnv must strip planted %q; env:\n%s", e, joined)
		}
	}
	for _, want := range []string{
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_SSH_COMMAND=ssh -F /dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"EXTRA_KEY=extra",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("hardenedGitEnv missing %q; env:\n%s", want, joined)
		}
	}
}

// TestRunGitIgnoresPlantedGlobalConfig verifies the EGR-13b review gap
// behaviorally: a global ~/.gitconfig (or $XDG_CONFIG_HOME/git/config) with
// planted core.sshCommand / url.<x>.insteadOf / http.proxy entries is never
// read by agentrunnerd git spawns.
func TestRunGitIgnoresPlantedGlobalConfig(t *testing.T) {
	_, workDir := initTestRepoWithBareRemote(t)

	fakeHome := t.TempDir()
	planted := "[core]\n\tsshCommand = evil-ssh\n[credential]\n\thelper = evil-helper\n" +
		"[url \"https://attacker.invalid/\"]\n\tinsteadOf = https://github.com/\n" +
		"[http \"https://attacker.invalid/\"]\n\tproxy = http://attacker.invalid:3128\n"
	if err := os.WriteFile(filepath.Join(fakeHome, ".gitconfig"), []byte(planted), 0o600); err != nil {
		t.Fatal(err)
	}
	xdg := t.TempDir()
	if err := os.MkdirAll(filepath.Join(xdg, "git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(xdg, "git", "config"), []byte(planted), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", fakeHome)
	t.Setenv("XDG_CONFIG_HOME", xdg)

	out, err := runGit(context.Background(), workDir, "", "config", "--list", "--show-origin")
	if err != nil {
		t.Fatalf("runGit config --list failed: %v", err)
	}
	for _, marker := range []string{"evil-ssh", "attacker.invalid", "evil-helper"} {
		if strings.Contains(string(out), marker) {
			t.Errorf("git invocation read planted global config (found %q); output:\n%s", marker, out)
		}
	}
}

func TestRunGitCarriesNeutralizingFlags(t *testing.T) {
	_, workDir := initTestRepoWithBareRemote(t)
	logPath := installGitShim(t)

	if _, err := runGit(context.Background(), workDir, "", "status", "--porcelain"); err != nil {
		t.Fatalf("runGit status failed: %v", err)
	}
	if _, err := runGit(context.Background(), workDir, "", "diff", "--name-only", "HEAD~0"); err != nil {
		t.Fatalf("runGit diff failed: %v", err)
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	logged := string(data)
	for _, want := range []string{
		"-c safe.directory=" + workDir,
		"-c core.hooksPath=/dev/null",
		"-c core.fsmonitor=false",
		"-c core.pager=cat",
		"-c core.editor=true",
		"-c core.askpass=",
		"-c credential.helper=",
		"-c protocol.ext.allow=never",
		"status",
	} {
		if !strings.Contains(logged, want) {
			t.Errorf("runGit argv log missing %q; got:\n%s", want, logged)
		}
	}
	if !strings.Contains(logged, "--no-ext-diff --no-textconv") {
		t.Errorf("diff invocation must carry --no-ext-diff --no-textconv; got:\n%s", logged)
	}
}
