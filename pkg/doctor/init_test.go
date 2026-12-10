package doctor

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func initFullMock() *mockRunner {
	m := healthyMockRunner()
	// Reset the default meta so allow_auto_merge / delete_branch_on_merge are disabled.
	m.responses["gh api repos/acme/demo"] = mockResp{
		stdout: `{"default_branch":"main","allow_auto_merge":false,"delete_branch_on_merge":false,"html_url":"https://github.com/acme/demo"}`,
	}
	// Labels: only automerge and needs-human exist.
	m.responses["gh label list --repo acme/demo --json name"] = mockResp{
		stdout: `[{"name":"automerge"},{"name":"needs-human"}]`,
	}
	// Variables: review login matches, merge-bot app id differs.
	m.responses["gh api repos/acme/demo/actions/variables?per_page=100"] = mockResp{
		stdout: `{"variables":[{"name":"AGENT_REVIEW_BOT_LOGIN","value":"acme-review[bot]"},{"name":"MERGE_BOT_APP_ID","value":"999999"}]}`,
	}
	// Secrets in the apply path is only consulted for the MERGE_BOT_PRIVATE_KEY hint.
	return m
}

func TestValidateWorkflowRef(t *testing.T) {
	valid := []string{"v0", "v0.1.5", "v1.2.3", "refs/heads/main", "feature-x_y", "sha-abcdef"}
	for _, v := range valid {
		if err := ValidateWorkflowRef(v); err != nil {
			t.Errorf("expected %q to be valid: %v", v, err)
		}
	}
	invalid := []string{"", "../bad", "a..b", "refs/heads/.lock", "bad ref", "v0@{ref}", "@v0", "/leading", "trailing/", "double//slash", strings.Repeat("a", 129), "refs/heads/branch.", "refs/heads/.v0", "refs/heads/.lock.v1", "ref.", "head..side", "foo/./bar", "a/b../c"}
	for _, v := range invalid {
		if err := ValidateWorkflowRef(v); err == nil {
			t.Errorf("expected %q to be rejected", v)
		}
	}
}

func TestApplyWithoutInitRejected(t *testing.T) {
	m := healthyMockRunner()
	_, err := RunInit(context.Background(), m, InitOptions{
		Repo:  "acme/demo",
		Init:  false,
		Apply: true,
	})
	if err == nil {
		t.Fatal("expected error for --apply without --init")
	}
	if !strings.Contains(err.Error(), "--apply requires --init") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestInitDryRunZeroMutations(t *testing.T) {
	dir := t.TempDir()
	m := initFullMock()
	result, err := RunInit(context.Background(), m, InitOptions{
		Repo:              "acme/demo",
		Init:              true,
		Apply:             false,
		WorkflowRef:       "v0",
		ReviewBotLogin:    "acme-review[bot]",
		MergeBotAppID:     "333333",
		WriteWorkflowsDir: dir,
		SkipK8s:           true,
	})
	if err != nil {
		t.Fatalf("RunInit failed: %v", err)
	}
	if result.Apply {
		t.Fatal("result.Apply should be false in dry-run")
	}

	// Repo settings planned (both disabled in fixture).
	settings := findAction(t, result, "repo.settings")
	if settings.Status != "planned" {
		t.Fatalf("repo.settings status = %q (want planned)", settings.Status)
	}
	if !strings.Contains(settings.Description, "allow_auto_merge") || !strings.Contains(settings.Description, "delete_branch_on_merge") {
		t.Fatalf("unexpected settings description %q", settings.Description)
	}

	// Labels: automerge and needs-human skipped; other 5 planned.
	assert := func(id string, want string) {
		t.Helper()
		a := findAction(t, result, id)
		if a.Status != want {
			t.Fatalf("action %s status = %q (want %q)", id, a.Status, want)
		}
	}
	assert("label.automerge", "skipped")
	assert("label.needs-human", "skipped")
	assert("label.do-not-merge", "planned")
	assert("label.skip-automerge", "planned")
	assert("label.agent-autoloop", "planned")
	assert("label.skip-agent-review", "planned")
	assert("label.skip-agent-fix", "planned")

	// Variables: review login matches existing → skipped; merge-bot differs → planned.
	assert("actions.var.AGENT_REVIEW_BOT_LOGIN", "skipped")
	assert("actions.var.MERGE_BOT_APP_ID", "planned")

	// Scaffold action planned.
	assert("files.scaffold", "planned")

	// No mutating commands.
	for _, call := range m.calls {
		if strings.Contains(call, "PATCH") || strings.Contains(call, "label create") || strings.Contains(call, "variable set") {
			t.Fatalf("dry-run executed mutating command: %s", call)
		}
	}

	// No files written.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("dry-run wrote files: %v", entries)
	}
}

func findAction(t *testing.T, result *InitResult, id string) InitAction {
	t.Helper()
	for _, a := range result.Actions {
		if a.ID == id {
			return a
		}
	}
	t.Fatalf("missing action %q (have %d)", id, len(result.Actions))
	return InitAction{}
}

func TestInitApply(t *testing.T) {
	dir := t.TempDir()
	m := initFullMock()
	m.responses["gh api -X PATCH repos/acme/demo -f allow_auto_merge=true -f delete_branch_on_merge=true"] = mockResp{stdout: "{}"}
	for _, label := range []string{"do-not-merge", "skip-automerge", "agent-autoloop", "skip-agent-review", "skip-agent-fix"} {
		m.responses["gh label create --repo acme/demo --force "+label] = mockResp{stdout: "{}"}
	}
	m.responses["gh variable set MERGE_BOT_APP_ID --repo acme/demo --body 333333"] = mockResp{stdout: ""}

	result, err := RunInit(context.Background(), m, InitOptions{
		Repo:              "acme/demo",
		Init:              true,
		Apply:             true,
		WorkflowRef:       "v0",
		ReviewBotLogin:    "acme-review[bot]", // already configured
		MergeBotAppID:     "333333",           // differs from existing 999999
		WriteWorkflowsDir: dir,
		SkipK8s:           true,
	})
	if err != nil {
		t.Fatalf("RunInit failed: %v", err)
	}
	if !result.Apply {
		t.Fatal("result.Apply should be true")
	}

	assert := func(id string, want string) {
		t.Helper()
		a := findAction(t, result, id)
		if a.Status != want {
			t.Fatalf("action %s status = %q (want %q), detail=%q", id, a.Status, want, a.Detail)
		}
	}
	assert("repo.settings", "applied")
	assert("label.automerge", "skipped")
	assert("label.do-not-merge", "applied")
	assert("label.skip-agent-fix", "applied")
	assert("actions.var.AGENT_REVIEW_BOT_LOGIN", "skipped")
	assert("actions.var.MERGE_BOT_APP_ID", "applied")
	assert("files.scaffold", "applied")

	// Exactly one PATCH call, label creation for the 5 missing labels only, one variable set.
	var patchCalls, labelCreates, varSets int
	for _, call := range m.calls {
		if strings.Contains(call, "-X PATCH") {
			patchCalls++
		}
		if strings.HasPrefix(call, "gh label create ") {
			labelCreates++
		}
		if strings.HasPrefix(call, "gh variable set ") {
			varSets++
		}
	}
	if patchCalls != 1 {
		t.Fatalf("patch calls = %d (want 1)", patchCalls)
	}
	if labelCreates != 5 {
		t.Fatalf("label creates = %d (want 5)", labelCreates)
	}
	if varSets != 1 {
		t.Fatalf("variable sets = %d (want 1)", varSets)
	}

	// Files written.
	for _, rel := range []string{
		".github/workflows/agent-review.yml",
		".github/workflows/agent-solve-issue.yml",
		".github/workflows/agent-fix-pr.yml",
		".github/workflows/agent-automerge.yml",
		".github/workflows/agent-sync-prs.yml",
		".github/automerge-policy.json",
	} {
		if _, err := os.Stat(filepath.Join(dir, rel)); err != nil {
			t.Fatalf("expected %s to exist: %v", rel, err)
		}
	}

	// The final verification report ran.
	if result.Report == nil {
		t.Fatal("expected verification report in apply mode")
	}
}

// TestInitApplyEgressStrictPrivateBlockPlumbing verifies that
// InitOptions.EgressStrictPrivateBlock reaches the final verification
// report: with the flag enabled (the default-on posture) the EGR-05b warning
// must not fire, and with an explicit disable (opt-out) the warning appears
// (and never flips the report to FAIL).
func TestInitApplyEgressStrictPrivateBlockPlumbing(t *testing.T) {
	dir := t.TempDir()

	newMock := func() *mockRunner {
		m := initFullMock()
		m.responses["gh api -X PATCH repos/acme/demo -f allow_auto_merge=true -f delete_branch_on_merge=true"] = mockResp{stdout: "{}"}
		for _, label := range []string{"do-not-merge", "skip-automerge", "agent-autoloop", "skip-agent-review", "skip-agent-fix"} {
			m.responses["gh label create --repo acme/demo --force "+label] = mockResp{stdout: "{}"}
		}
		m.responses["gh variable set MERGE_BOT_APP_ID --repo acme/demo --body 333333"] = mockResp{stdout: ""}
		return m
	}

	runInit := func(t *testing.T, strict bool) *InitResult {
		t.Helper()
		result, err := RunInit(context.Background(), newMock(), InitOptions{
			Repo:                     "acme/demo",
			Init:                     true,
			Apply:                    true,
			WorkflowRef:              "v0",
			ReviewBotLogin:           "acme-review[bot]",
			MergeBotAppID:            "333333",
			WriteWorkflowsDir:        dir,
			EgressStrictPrivateBlock: strict,
		})
		if err != nil {
			t.Fatalf("RunInit failed: %v", err)
		}
		if result.Report == nil {
			t.Fatal("expected verification report in apply mode")
		}
		return result
	}

	strict := runInit(t, true)
	if hasCheck(strict.Report, "k8s.egress_strict_private_block") {
		t.Fatal("expected no k8s.egress_strict_private_block warning when the init flag is enabled (the default)")
	}

	loose := runInit(t, false)
	got := findCheck(t, loose.Report, "k8s.egress_strict_private_block")
	if got.Status != StatusWarn {
		t.Fatalf("expected k8s.egress_strict_private_block WARN on the explicit init opt-out, got %s (msg=%q)", got.Status, got.Message)
	}
	if !strings.Contains(got.Message, "EGR-05b") {
		t.Fatalf("expected EGR-05b reference in warning, got %q", got.Message)
	}
	// The warning itself must not register as a failure (the mock leaves
	// repo.allow_auto_merge stale after apply, so HasFailures is not
	// meaningful here; only the warning check status matters).
	if got.Status == StatusFail {
		t.Fatal("k8s.egress_strict_private_block must be a WARN, not a FAIL")
	}
}

func TestScaffoldRefusesOverwriteWithoutForce(t *testing.T) {
	dir := t.TempDir()
	sentinel := "sentinel\n"
	p := filepath.Join(dir, ".github", "workflows", "agent-review.yml")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(sentinel), 0o644); err != nil {
		t.Fatal(err)
	}

	m := initFullMock()
	m.responses["gh api -X PATCH repos/acme/demo -f allow_auto_merge=true -f delete_branch_on_merge=true"] = mockResp{stdout: "{}"}
	for _, label := range []string{"do-not-merge", "skip-automerge", "agent-autoloop", "skip-agent-review", "skip-agent-fix"} {
		m.responses["gh label create --repo acme/demo --force "+label] = mockResp{stdout: "{}"}
	}
	m.responses["gh variable set MERGE_BOT_APP_ID --repo acme/demo --body 333333"] = mockResp{stdout: ""}

	result, err := RunInit(context.Background(), m, InitOptions{
		Repo:              "acme/demo",
		Init:              true,
		Apply:             true,
		WorkflowRef:       "v0",
		WriteWorkflowsDir: dir,
		SkipK8s:           true,
	})
	if err != nil {
		t.Fatalf("RunInit failed: %v", err)
	}
	// 5 files: 4 new, 1 skipped (sentinel preserved).
	got, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != sentinel {
		t.Fatalf("existing file was overwritten: %q", got)
	}
	scaffold := findAction(t, result, "files.scaffold")
	if !strings.Contains(scaffold.Detail, "skip .github/workflows/agent-review.yml") {
		t.Fatalf("scaffold detail = %q (want skip for existing)", scaffold.Detail)
	}

	// Second run with --force overwrites.
	m2 := initFullMock()
	m2.responses["gh api -X PATCH repos/acme/demo -f allow_auto_merge=true -f delete_branch_on_merge=true"] = mockResp{stdout: "{}"}
	for _, label := range []string{"do-not-merge", "skip-automerge", "agent-autoloop", "skip-agent-review", "skip-agent-fix"} {
		m2.responses["gh label create --repo acme/demo --force "+label] = mockResp{stdout: "{}"}
	}
	result2, err := RunInit(context.Background(), m2, InitOptions{
		Repo:              "acme/demo",
		Init:              true,
		Apply:             true,
		WorkflowRef:       "v0",
		WriteWorkflowsDir: dir,
		Force:             true,
		SkipK8s:           true,
	})
	if err != nil {
		t.Fatalf("RunInit with --force failed: %v", err)
	}
	got2, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(got2) == sentinel {
		t.Fatal("--force did not overwrite existing file")
	}
	scaffold2 := findAction(t, result2, "files.scaffold")
	if !strings.Contains(scaffold2.Detail, "overwrote .github/workflows/agent-review.yml") {
		t.Fatalf("force scaffold detail = %q", scaffold2.Detail)
	}
}

func TestGeneratedWorkflowsPassDoctorChecks(t *testing.T) {
	for _, resolveThreads := range []bool{false, true} {
		opts := InitOptions{
			Repo:              "acme/demo",
			WorkflowRef:       "v0",
			ReviewRunner:      "demo-review",
			AuthorRunner:      "demo-author",
			ResolveThreads:    resolveThreads,
			WriteWorkflowsDir: t.TempDir(),
		}
		files := renderWorkflowScaffolds(opts)
		if len(files) != 6 {
			t.Fatalf("expected 6 scaffold files, got %d", len(files))
		}
		allCallers := append(append([]string{}, expectedWorkflows...), "agent-sync-prs.yml")
		for _, name := range allCallers {
			raw, ok := files[".github/workflows/"+name]
			if !ok {
				t.Fatalf("missing scaffold for %s", name)
			}
			_, _, parsed, err := inspectWorkflowYAML(name, []byte(raw))
			if err != nil {
				t.Fatalf("parse %s (resolve=%v): %v", name, resolveThreads, err)
			}
			report := &Report{Repo: "acme/demo", Branch: "main"}
			checkCallerWorkflowPermissions(name, parsed, report)
			if name == "agent-review.yml" {
				checkResolveThreadsJob(name, parsed, report)
			}
			for _, c := range report.Checks {
				if c.Status == StatusWarn || c.Status == StatusFail {
					t.Fatalf("%s (resolve=%v): unexpected %s check: %s (%s)", name, resolveThreads, c.Status, c.ID, c.Message)
				}
			}
		}
		if resolveThreads {
			raw := files[".github/workflows/agent-review.yml"]
			if !strings.Contains(raw, "resolve_threads") {
				t.Fatal("resolve-threads variant must contain a resolve_threads job")
			}
			if !strings.Contains(raw, "permissions: {}") {
				t.Fatal("resolve-threads variant must use permissions: {}")
			}
		} else {
			raw := files[".github/workflows/agent-review.yml"]
			if strings.Contains(raw, "resolve_threads") {
				t.Fatal("default variant must not contain resolve_threads")
			}
			if !strings.Contains(raw, "pull-requests: write") {
				t.Fatal("default variant must grant pull-requests: write")
			}
		}

		// Policy JSON must parse and be dry-run by default.
		raw := files[".github/automerge-policy.json"]
		var policy automergePolicy
		if err := json.Unmarshal([]byte(raw), &policy); err != nil {
			t.Fatalf("policy JSON invalid: %v", err)
		}
		if !policy.DryRun {
			t.Fatal("policy must default to dryRun=true")
		}
		if policy.OptInLabel != "automerge" {
			t.Fatalf("policy optInLabel = %q", policy.OptInLabel)
		}
	}
}

func TestGeneratedWorkflowRefsEmbedRef(t *testing.T) {
	opts := InitOptions{
		Repo:         "acme/demo",
		WorkflowRef:  "v1.2.3",
		ReviewRunner: "demo-review",
		AuthorRunner: "demo-author",
	}
	files := renderWorkflowScaffolds(opts)
	for rel, raw := range files {
		if strings.HasSuffix(rel, ".yml") {
			if !strings.Contains(raw, "@v1.2.3") {
				t.Errorf("%s does not embed ref v1.2.3", rel)
			}
		}
	}
}

func TestReviewBotLoginWarnsWithoutBotSuffix(t *testing.T) {
	m := initFullMock()
	m.responses["gh label list --repo acme/demo --json name"] = mockResp{
		stdout: `[{"name":"automerge"},{"name":"needs-human"},{"name":"do-not-merge"},{"name":"skip-automerge"},{"name":"agent-autoloop"},{"name":"skip-agent-review"},{"name":"skip-agent-fix"}]`,
	}
	result, err := RunInit(context.Background(), m, InitOptions{
		Repo:           "acme/demo",
		Init:           true,
		Apply:          false,
		WorkflowRef:    "v0",
		ReviewBotLogin: "acme-review",
		SkipK8s:        true,
	})
	if err != nil {
		t.Fatalf("RunInit failed: %v", err)
	}
	found := false
	for _, w := range result.Warnings {
		if strings.Contains(w, "[bot]") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected [bot] suffix warning, got %v", result.Warnings)
	}
}

func TestInitReportFormats(t *testing.T) {
	dir := t.TempDir()
	m := initFullMock()
	result, err := RunInit(context.Background(), m, InitOptions{
		Repo:              "acme/demo",
		Init:              true,
		WorkflowRef:       "v0",
		WriteWorkflowsDir: dir,
	})
	if err != nil {
		t.Fatalf("RunInit failed: %v", err)
	}
	var buf bytes.Buffer
	if err := result.FormatText(&buf); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "agentrunner-doctor --init: acme/demo") {
		t.Fatalf("text output missing header: %s", out)
	}
	if !strings.Contains(out, "[planned] repo.settings") {
		t.Fatalf("text output missing planned settings: %s", out)
	}
	var jbuf bytes.Buffer
	if err := result.FormatJSON(&jbuf); err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(jbuf.Bytes(), &decoded); err != nil {
		t.Fatalf("JSON output invalid: %v", err)
	}
	if decoded["repo"] != "acme/demo" {
		t.Fatalf("JSON repo = %v", decoded["repo"])
	}
}

func TestGeneratedSolveIssueWorkflowInputs(t *testing.T) {
	opts := InitOptions{
		Repo:         "acme/demo",
		WorkflowRef:  "v0",
		ReviewRunner: "demo-review",
		AuthorRunner: "demo-author",
	}
	raw := renderSolveIssueWorkflow(opts)
	for _, want := range []string{
		"issue-number: ${{ inputs.issue_number || github.event.issue.number }}",
		"event-name: ${{ github.event_name }}",
		"comment-body: ${{ github.event.comment.body }}",
		"resume-run-id: ${{ inputs.resume_run_id }}",
	} {
		if !strings.Contains(raw, want) {
			t.Errorf("agent-solve-issue.yml missing input line %q", want)
		}
	}
}

func TestGeneratedFixPrWorkflowInputs(t *testing.T) {
	opts := InitOptions{
		Repo:         "acme/demo",
		WorkflowRef:  "v0",
		ReviewRunner: "demo-review",
		AuthorRunner: "demo-author",
	}
	raw := renderFixPrWorkflow(opts)
	for _, want := range []string{
		"pr-number: ${{ inputs.pr_number || github.event.pull_request.number || github.event.issue.number }}",
		"event-name: ${{ github.event_name }}",
		"review-id: ${{ github.event.review.id }}",
		"review-state: ${{ github.event.review.state }}",
		"review-user: ${{ github.event.review.user.login }}",
		"review-body: ${{ github.event.review.body }}",
		"comment-body: ${{ github.event.comment.body }}",
		"resume-run-id: ${{ inputs.resume_run_id }}",
		"fix-mode: ${{ inputs.fix_mode || 'review' }}",
		"max-conflict-rounds: ${{ inputs.max_conflict_rounds || '2' }}",
	} {
		if !strings.Contains(raw, want) {
			t.Errorf("agent-fix-pr.yml missing input line %q", want)
		}
	}
}

func TestGeneratedAutomergeWorkflowInputs(t *testing.T) {
	opts := InitOptions{
		Repo:         "acme/demo",
		WorkflowRef:  "v0",
		ReviewRunner: "demo-review",
		AuthorRunner: "demo-author",
	}
	raw := renderAutomergeWorkflow(opts)
	for _, want := range []string{
		"review-login: ${{ github.event.review.user.login }}",
		"review-commit-id: ${{ github.event.review.commit_id }}",
		"review-bot-login: ${{ vars.AGENT_REVIEW_BOT_LOGIN }}",
		"event-name: ${{ github.event_name }}",
	} {
		if !strings.Contains(raw, want) {
			t.Errorf("agent-automerge.yml missing input line %q", want)
		}
	}
}

func TestGeneratedWorkflowsHaveTriggerGuards(t *testing.T) {
	opts := InitOptions{
		Repo:         "acme/demo",
		WorkflowRef:  "v0",
		ReviewRunner: "demo-review",
		AuthorRunner: "demo-author",
	}
	guards := map[string][]string{
		"agent-review.yml": {
			"paths-ignore:",
			"if: >-",
			"!github.event.pull_request.draft",
			"dependabot[bot]",
			"renovate[bot]",
			"skip-agent-review",
			"[skip review]",
		},
		"agent-solve-issue.yml": {
			"if: >-",
			"github.event_name == 'issue_comment'",
			"!github.event.issue.pull_request",
			"startsWith(github.event.comment.body, '/solve')",
			"OWNER",
		},
		"agent-fix-pr.yml": {
			"if: >-",
			"github.event_name == 'issue_comment'",
			"startsWith(github.event.comment.body, '/fix')",
			"github.event_name == 'pull_request_review'",
			"needs-human",
			"skip-agent-fix",
			"'changes_requested'",
		},
		"agent-automerge.yml": {
			"if: >-",
			"github.event.review.state == 'approved'",
			"!github.event.pull_request.draft",
			"Approved by merge-bot:",
			"OWNER",
		},
	}
	files := renderWorkflowScaffolds(opts)
	for name, wants := range guards {
		raw := files[".github/workflows/"+name]
		for _, want := range wants {
			if !strings.Contains(raw, want) {
				t.Errorf("%s missing guard marker %q", name, want)
			}
		}
	}
}

func TestGeneratedSyncPrsWorkflowInputs(t *testing.T) {
	opts := InitOptions{
		Repo:         "acme/demo",
		WorkflowRef:  "v0",
		ReviewRunner: "demo-review",
		AuthorRunner: "demo-author",
	}
	raw := renderSyncPrsWorkflow(opts)
	for _, want := range []string{
		"reusable-sync-prs.yml@v0",
		"author-runner: demo-author",
		"merge-bot-app-id: ${{ vars.MERGE_BOT_APP_ID }}",
		"dry-run: ${{ github.event_name == 'workflow_dispatch' && inputs.dry_run }}",
		"auto-conflict-fix: ${{ github.event_name != 'workflow_dispatch' || inputs.auto_conflict_fix }}",
		"MERGE_BOT_PRIVATE_KEY: ${{ secrets.MERGE_BOT_PRIVATE_KEY }}",
	} {
		if !strings.Contains(raw, want) {
			t.Errorf("agent-sync-prs.yml missing expected line %q", want)
		}
	}
	mode, refs, _, err := inspectWorkflowYAML("agent-sync-prs.yml", []byte(raw))
	if err != nil {
		t.Fatalf("inspectWorkflowYAML failed: %v", err)
	}
	if mode != "reusable" {
		t.Fatalf("mode = %q (want reusable)", mode)
	}
	foundAuthor := false
	for _, ref := range refs {
		if ref.Name == "demo-author" && ref.Role == "author" {
			foundAuthor = true
		}
	}
	if !foundAuthor {
		t.Fatalf("expected demo-author (author) ref in %+v", refs)
	}
}
