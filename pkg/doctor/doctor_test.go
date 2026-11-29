package doctor

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

type mockResp struct {
	stdout string
	stderr string
	err    error
}

type mockRunner struct {
	responses map[string]mockResp
	calls     []string
}

func (m *mockRunner) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	key := name + " " + strings.Join(args, " ")
	m.calls = append(m.calls, key)
	resp, ok := m.responses[key]
	if !ok {
		return nil, []byte("unexpected command: " + key), errors.New("exit status 1")
	}
	return []byte(resp.stdout), []byte(resp.stderr), resp.err
}

func b64JSONContent(raw string) string {
	enc := base64.StdEncoding.EncodeToString([]byte(raw))
	b, _ := json.Marshal(map[string]string{"content": enc})
	return string(b)
}

func healthyMockRunner() *mockRunner {
	wfReview := `name: Agent Review
jobs:
  review:
    uses: ./.github/workflows/reusable-review.yml
    with:
      runner: github-agent-runner-review
`
	wfSolve := `name: Agent Solve Issue
jobs:
  solve:
    uses: ./.github/workflows/reusable-solve-issue.yml
    with:
      runner: github-agent-runner-author
`
	wfFix := `name: Agent Fix PR
jobs:
  fix:
    uses: ./.github/workflows/reusable-fix-pr.yml
    with:
      runner: github-agent-runner-author
`
	wfAutomerge := `name: Agent Automerge
jobs:
  automerge:
    uses: ./.github/workflows/reusable-automerge.yml
    with:
      review-runner: github-agent-runner-review
`
	policyJSON := `{
  "dryRun": false,
  "requireAgentAudit": true,
  "allowedBranchPrefixes": ["bot/"],
  "optInLabel": "automerge",
  "blockLabels": ["needs-human"],
  "maxChangedFiles": 10,
  "maxChangedLines": 500,
  "blockedPaths": [".github/**", "**/CODEOWNERS"]
}`
	depsJSON := `{
  "items": [
    {
      "metadata": {"name": "review-runner", "namespace": "actions-runners"},
      "spec": {
        "runner": {
          "githubConfigUrl": "https://github.com/acme/demo",
          "githubConfigSecret": "arc-app-secret",
          "runnerScaleSetName": "github-agent-runner-review"
        },
        "toolchainRef": {"name": "go-toolchain"},
        "agent": {
          "mode": "read-only",
          "model": "claude-sonnet",
          "gateway": {"endpoint": "http://router:8080", "authSecretRef": {"name": "gateway-auth"}},
          "sessionSink": {"endpoint": "http://sink:8080", "authSecretRef": {"name": "sink-auth"}},
          "mcpServerRefs": [{"name": "session-history"}],
          "githubAppId": "111111",
          "githubAppSecretRef": {"name": "review-app-pem"}
        }
      }
    },
    {
      "metadata": {"name": "author-runner", "namespace": "actions-runners"},
      "spec": {
        "runner": {
          "githubConfigUrl": "https://github.com/acme/demo",
          "githubConfigSecret": "arc-app-secret",
          "runnerScaleSetName": "github-agent-runner-author"
        },
        "toolchainRef": {"name": "go-toolchain"},
        "agent": {
          "mode": "write-branch",
          "model": "claude-sonnet",
          "gateway": {"endpoint": "http://router:8080", "authSecretRef": {"name": "gateway-auth"}},
          "limits": {"maxTokens": 32768},
          "protectedBranches": ["main"],
          "githubAppId": "222222",
          "githubAppSecretRef": {"name": "author-app-pem"}
        }
      }
    }
  ]
}`
	arsJSON := `{
  "items": [
    {"metadata": {"name": "github-agent-runner-review", "namespace": "actions-runners"}},
    {"metadata": {"name": "github-agent-runner-author", "namespace": "actions-runners"}}
  ]
}`

	return &mockRunner{
		responses: map[string]mockResp{
			"gh repo view --json nameWithOwner -q .nameWithOwner": {stdout: "acme/demo\n"},
			"gh api repos/acme/demo":                              {stdout: `{"default_branch":"main","allow_auto_merge":true,"delete_branch_on_merge":true,"html_url":"https://github.com/acme/demo"}`},
			"gh api repos/acme/demo/rulesets?includes_parents=true": {
				stdout: `[{"id":1,"name":"protect-main","target":"branch","enforcement":"active"}]`,
			},
			"gh api repos/acme/demo/rulesets/1": {
				stdout: `{"id":1,"name":"protect-main","target":"branch","enforcement":"active","conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"],"exclude":[]}},"rules":[{"type":"pull_request","parameters":{"required_approving_review_count":1,"dismiss_stale_reviews_on_push":true}}]}`,
			},
			"gh api repos/acme/demo/contents/.github/workflows?ref=main": {
				stdout: `[{"name":"agent-review.yml"},{"name":"agent-solve-issue.yml"},{"name":"agent-fix-pr.yml"},{"name":"agent-automerge.yml"}]`,
			},
			"gh api repos/acme/demo/contents/.github/workflows/agent-review.yml?ref=main":      {stdout: b64JSONContent(wfReview)},
			"gh api repos/acme/demo/contents/.github/workflows/agent-solve-issue.yml?ref=main": {stdout: b64JSONContent(wfSolve)},
			"gh api repos/acme/demo/contents/.github/workflows/agent-fix-pr.yml?ref=main":      {stdout: b64JSONContent(wfFix)},
			"gh api repos/acme/demo/contents/.github/workflows/agent-automerge.yml?ref=main":   {stdout: b64JSONContent(wfAutomerge)},
			"gh api repos/acme/demo/contents/.github/automerge-policy.json?ref=main":           {stdout: b64JSONContent(policyJSON)},
			"gh api repos/acme/demo/actions/variables?per_page=100": {
				stdout: `{"variables":[{"name":"AGENT_REVIEW_BOT_LOGIN","value":"acme-review[bot]"},{"name":"MERGE_BOT_APP_ID","value":"333333"}]}`,
			},
			"gh api repos/acme/demo/actions/secrets?per_page=100": {
				stdout: `{"secrets":[{"name":"MERGE_BOT_PRIVATE_KEY"}]}`,
			},
			"kubectl get agenticrunnerdeployments -A -o json":                               {stdout: depsJSON},
			"kubectl get autoscalingrunnersets -n actions-runners -o json":                  {stdout: arsJSON},
			"kubectl get agenticrunnertoolchain go-toolchain -o name":                       {stdout: "agenticrunnertoolchain.agentic.example.io/go-toolchain\n"},
			"kubectl get secret gateway-auth -n actions-runners -o name":                    {stdout: "secret/gateway-auth\n"},
			"kubectl get secret review-app-pem -n actions-runners -o name":                  {stdout: "secret/review-app-pem\n"},
			"kubectl get secret author-app-pem -n actions-runners -o name":                  {stdout: "secret/author-app-pem\n"},
			"kubectl get secret arc-app-secret -n actions-runners -o name":                  {stdout: "secret/arc-app-secret\n"},
			"kubectl get secret sink-auth -n actions-runners -o name":                       {stdout: "secret/sink-auth\n"},
			"kubectl get agenticrunnermcpserver session-history -n actions-runners -o name": {stdout: "agenticrunnermcpserver.agentic.example.io/session-history\n"},
		},
	}
}

func findCheck(t *testing.T, report *Report, id string) Check {
	t.Helper()
	for _, c := range report.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("missing check %q in report", id)
	return Check{}
}

func TestRunHealthyRepo(t *testing.T) {
	m := healthyMockRunner()
	report, err := Run(context.Background(), m, Options{})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if report.Repo != "acme/demo" || report.Branch != "main" {
		t.Fatalf("unexpected repo/branch: %s / %s", report.Repo, report.Branch)
	}
	if report.Summary.Fail != 0 || report.Summary.Warn != 0 {
		var buf bytes.Buffer
		_ = report.FormatText(&buf)
		t.Fatalf("expected 0 FAIL and 0 WARN, got fail=%d warn=%d:\n%s",
			report.Summary.Fail, report.Summary.Warn, buf.String())
	}
	if got := findCheck(t, report, "workflow.agent-review.yml"); !strings.Contains(got.Message, "reusable") {
		t.Fatalf("expected reusable workflow detection, got %q", got.Message)
	}
}

func TestRunBrokenGitHubConfig(t *testing.T) {
	m := healthyMockRunner()
	m.responses["gh api repos/acme/demo"] = mockResp{
		stdout: `{"default_branch":"main","allow_auto_merge":false,"delete_branch_on_merge":false}`,
	}
	m.responses["gh api repos/acme/demo/rulesets/1"] = mockResp{
		stdout: `{"id":1,"name":"protect-main","target":"branch","enforcement":"active","conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"],"exclude":[]}},"rules":[{"type":"pull_request","parameters":{"required_approving_review_count":0}}]}`,
	}
	m.responses["gh api repos/acme/demo/contents/.github/automerge-policy.json?ref=main"] = mockResp{
		stdout: b64JSONContent(`{"dryRun":false,"requireAgentAudit":true,"allowedBranchPrefixes":[],"blockedPaths":[".github/**"]}`),
	}
	m.responses["gh api repos/acme/demo/actions/variables?per_page=100"] = mockResp{
		stdout: `{"variables":[{"name":"MERGE_BOT_APP_ID","value":"333333"}]}`,
	}
	m.responses["gh api repos/acme/demo/actions/secrets?per_page=100"] = mockResp{
		stdout: `{"secrets":[]}`,
	}

	report, err := Run(context.Background(), m, Options{Repo: "acme/demo", SkipK8s: true})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	expected := map[string]Status{
		"repo.allow_auto_merge":                StatusFail,
		"repo.delete_branch_on_merge":          StatusWarn,
		"repo.ruleset_pr_protection":           StatusWarn,
		"policy.branch_prefixes":               StatusFail,
		"policy.blocked_paths":                 StatusWarn,
		"actions.var.agent_review_bot_login":   StatusFail,
		"actions.secret.merge_bot_private_key": StatusFail,
		"k8s.skipped":                          StatusSkip,
	}
	for id, want := range expected {
		if got := findCheck(t, report, id); got.Status != want {
			t.Errorf("check %s: got %s, want %s (msg=%q)", id, got.Status, want, got.Message)
		}
	}
}

func TestRunK8sSeparationAndModeViolations(t *testing.T) {
	m := healthyMockRunner()
	m.responses["kubectl get agenticrunnerdeployments -A -o json"] = mockResp{
		stdout: `{
  "items": [
    {
      "metadata": {"name": "review-runner", "namespace": "actions-runners"},
      "spec": {
        "runner": {
          "githubConfigUrl": "https://github.com/acme/demo",
          "runnerScaleSetName": "github-agent-runner-review"
        },
        "toolchainRef": {"name": "go-toolchain"},
        "agent": {
          "mode": "write-branch",
          "model": "claude-sonnet",
          "gateway": {"endpoint": "http://router:8080"},
          "githubAppId": "999999"
        }
      }
    },
    {
      "metadata": {"name": "author-runner", "namespace": "actions-runners"},
      "spec": {
        "runner": {
          "githubConfigUrl": "https://github.com/acme/demo",
          "runnerScaleSetName": "github-agent-runner-author"
        },
        "toolchainRef": {"name": "go-toolchain"},
        "agent": {
          "mode": "write-branch",
          "model": "claude-sonnet",
          "gateway": {"endpoint": "http://router:8080"},
          "githubAppId": "999999"
        }
      }
    }
  ]
}`,
	}

	report, err := Run(context.Background(), m, Options{Repo: "acme/demo"})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	if got := findCheck(t, report, "k8s.runner.github-agent-runner-review"); got.Status != StatusFail {
		t.Fatalf("expected review runner mode mismatch FAIL, got %s (%s)", got.Status, got.Message)
	}

	// Now make review-runner read-only while keeping the shared githubAppId to verify k8s.separation_of_powers FAIL.
	m.responses["kubectl get agenticrunnerdeployments -A -o json"] = mockResp{
		stdout: strings.Replace(m.responses["kubectl get agenticrunnerdeployments -A -o json"].stdout,
			`"mode": "write-branch"`, `"mode": "read-only"`, 1),
	}
	report2, err := Run(context.Background(), m, Options{Repo: "acme/demo"})
	if err != nil {
		t.Fatalf("Run 2 failed: %v", err)
	}
	if got := findCheck(t, report2, "k8s.separation_of_powers"); got.Status != StatusFail {
		t.Fatalf("expected separation_of_powers FAIL, got %s (%s)", got.Status, got.Message)
	}
}

func TestRunMissingK8sRefs(t *testing.T) {
	m := healthyMockRunner()
	m.responses["kubectl get secret review-app-pem -n actions-runners -o name"] = mockResp{
		stderr: `Error from server (NotFound): secrets "review-app-pem" not found`,
		err:    errors.New("exit status 1"),
	}
	m.responses["kubectl get agenticrunnermcpserver session-history -n actions-runners -o name"] = mockResp{
		stderr: `Error from server (NotFound): agenticrunnermcpservers "session-history" not found`,
		err:    errors.New("exit status 1"),
	}

	report, err := Run(context.Background(), m, Options{Repo: "acme/demo"})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	got := findCheck(t, report, "k8s.refs.review-runner")
	if got.Status != StatusFail {
		t.Fatalf("expected k8s.refs.review-runner FAIL, got %s (%s)", got.Status, got.Message)
	}
	if !strings.Contains(got.Message, "Secret/review-app-pem") || !strings.Contains(got.Message, "AgenticRunnerMCPServer/session-history") {
		t.Fatalf("expected missing secret and MCP server in message, got %q", got.Message)
	}
}

func TestRunLowAuthorMaxTokensWarning(t *testing.T) {
	m := healthyMockRunner()
	m.responses["kubectl get agenticrunnerdeployments -A -o json"] = mockResp{
		stdout: strings.ReplaceAll(m.responses["kubectl get agenticrunnerdeployments -A -o json"].stdout,
			`"maxTokens": 32768`, `"maxTokens": 8192`),
	}

	report, err := Run(context.Background(), m, Options{Repo: "acme/demo"})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	got := findCheck(t, report, "k8s.guardrails.author-runner")
	if got.Status != StatusWarn {
		t.Fatalf("expected WARN for low maxTokens, got %s (%s)", got.Status, got.Message)
	}
	if !report.HasFailures(true) {
		t.Fatal("expected HasFailures(strict=true) to be true when warning present")
	}
	if report.HasFailures(false) {
		t.Fatal("expected HasFailures(strict=false) to be false when only warning present")
	}
}

func TestRunSkipK8sAvoidsKubectl(t *testing.T) {
	m := healthyMockRunner()
	report, err := Run(context.Background(), m, Options{Repo: "acme/demo", SkipK8s: true})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	if got := findCheck(t, report, "k8s.skipped"); got.Status != StatusSkip {
		t.Fatalf("expected k8s.skipped SKIP, got %s", got.Status)
	}
	for _, call := range m.calls {
		if strings.HasPrefix(call, "kubectl ") {
			t.Fatalf("expected no kubectl calls when SkipK8s=true, saw %q", call)
		}
	}
}

func TestFormatTextAndJSON(t *testing.T) {
	m := healthyMockRunner()
	report, err := Run(context.Background(), m, Options{Repo: "acme/demo"})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	var textBuf bytes.Buffer
	if err := report.FormatText(&textBuf); err != nil {
		t.Fatalf("FormatText failed: %v", err)
	}
	text := textBuf.String()
	for _, want := range []string{
		"agentrunner-doctor: acme/demo (branch: main)",
		"[github-repo]",
		"[workflows]",
		"[policy]",
		"[github-actions]",
		"[kubernetes]",
		"Summary:",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("FormatText output missing %q:\n%s", want, text)
		}
	}

	var jsonBuf bytes.Buffer
	if err := report.FormatJSON(&jsonBuf); err != nil {
		t.Fatalf("FormatJSON failed: %v", err)
	}
	var decoded Report
	if err := json.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil {
		t.Fatalf("FormatJSON output is invalid JSON: %v", err)
	}
	if decoded.Repo != "acme/demo" || decoded.Summary.Pass != report.Summary.Pass || len(decoded.Checks) != len(report.Checks) {
		t.Fatalf("decoded JSON mismatch: %+v vs %+v", decoded.Summary, report.Summary)
	}
}
