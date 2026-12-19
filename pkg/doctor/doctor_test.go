package doctor

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/wrossmorrow/github-agent-runner/api/v1alpha1"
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
          "gateway": {"endpoint": "http://router.actions-runners.svc.cluster.local:8080", "authSecretRef": {"name": "gateway-auth"}},
          "sessionSink": {"endpoint": "http://sink.actions-runners.svc.cluster.local:8080", "authSecretRef": {"name": "sink-auth"}},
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
          "gateway": {"endpoint": "http://router.actions-runners.svc.cluster.local:8080", "authSecretRef": {"name": "gateway-auth"}},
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
    {
      "metadata": {"name": "github-agent-runner-review", "namespace": "actions-runners"},
      "spec": {
        "template": {
          "spec": {
            "dnsPolicy": "None",
            "dnsConfig": {
              "nameservers": ["169.254.20.10"],
              "searches": [
                "actions-runners.svc.cluster.local",
                "svc.cluster.local",
                "cluster.local"
              ],
              "options": [{"name": "ndots", "value": "5"}]
            }
          }
        }
      }
    },
    {
      "metadata": {"name": "github-agent-runner-author", "namespace": "actions-runners"},
      "spec": {
        "template": {
          "spec": {
            "dnsPolicy": "None",
            "dnsConfig": {
              "nameservers": ["169.254.20.10"],
              "searches": [
                "actions-runners.svc.cluster.local",
                "svc.cluster.local",
                "cluster.local"
              ],
              "options": [{"name": "ndots", "value": "5"}]
            }
          }
        }
      }
    }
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
			"kubectl get agenticrunnertoolchain go-toolchain -o name":                       {stdout: "agenticrunnertoolchain.agentrunner.wrossmorrow.org/go-toolchain\n"},
			"kubectl get secret gateway-auth -n actions-runners -o name":                    {stdout: "secret/gateway-auth\n"},
			"kubectl get secret review-app-pem -n actions-runners -o name":                  {stdout: "secret/review-app-pem\n"},
			"kubectl get secret author-app-pem -n actions-runners -o name":                  {stdout: "secret/author-app-pem\n"},
			"kubectl get secret arc-app-secret -n actions-runners -o name":                  {stdout: "secret/arc-app-secret\n"},
			"kubectl get secret sink-auth -n actions-runners -o name":                       {stdout: "secret/sink-auth\n"},
			"kubectl get agenticrunnermcpserver session-history -n actions-runners -o name": {stdout: "agenticrunnermcpserver.agentrunner.wrossmorrow.org/session-history\n"},
			"kubectl get networkpolicy review-runner-egress -n actions-runners -o name":     {stdout: "networkpolicy.networking.k8s.io/review-runner-egress\n"},
			"kubectl get networkpolicy author-runner-egress -n actions-runners -o name":     {stdout: "networkpolicy.networking.k8s.io/author-runner-egress\n"},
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
	// Strict private block is on so the EGR-05b warning is not emitted here;
	// the warning path is covered by TestRunEgressStrictPrivateBlockWarning.
	report, err := Run(context.Background(), m, Options{EgressStrictPrivateBlock: true})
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
		"actions.var.agent_review_bot_login":   StatusWarn,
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

func TestRunNonAdminRepoOmitsBoolFields(t *testing.T) {
	m := healthyMockRunner()
	// GitHub /repos omits allow_auto_merge and delete_branch_on_merge when the token lacks admin rights.
	m.responses["gh api repos/acme/demo"] = mockResp{
		stdout: `{"default_branch":"main","html_url":"https://github.com/acme/demo"}`,
	}

	report, err := Run(context.Background(), m, Options{Repo: "acme/demo", SkipK8s: true})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	for _, id := range []string{"repo.allow_auto_merge", "repo.delete_branch_on_merge"} {
		got := findCheck(t, report, id)
		if got.Status != StatusWarn {
			t.Errorf("%s: got %s, want WARN when field omitted by non-admin API (%s)", id, got.Status, got.Message)
		}
		if !strings.Contains(got.Message, "unable to verify") {
			t.Errorf("%s: expected 'unable to verify' in message, got %q", id, got.Message)
		}
	}
	if report.HasFailures(false) {
		t.Fatal("expected HasFailures(strict=false) to be false when non-admin fields are omitted")
	}
}

func TestRunNonDefaultBranchPolicyAndRulesets(t *testing.T) {
	m := healthyMockRunner()
	// Workflows checked on develop, but policy must still be fetched from default_branch (main).
	m.responses["gh api repos/acme/demo/contents/.github/workflows?ref=develop"] = m.responses["gh api repos/acme/demo/contents/.github/workflows?ref=main"]
	m.responses["gh api repos/acme/demo/contents/.github/workflows/agent-review.yml?ref=develop"] = m.responses["gh api repos/acme/demo/contents/.github/workflows/agent-review.yml?ref=main"]
	m.responses["gh api repos/acme/demo/contents/.github/workflows/agent-solve-issue.yml?ref=develop"] = m.responses["gh api repos/acme/demo/contents/.github/workflows/agent-solve-issue.yml?ref=main"]
	m.responses["gh api repos/acme/demo/contents/.github/workflows/agent-fix-pr.yml?ref=develop"] = m.responses["gh api repos/acme/demo/contents/.github/workflows/agent-fix-pr.yml?ref=main"]
	m.responses["gh api repos/acme/demo/contents/.github/workflows/agent-automerge.yml?ref=develop"] = m.responses["gh api repos/acme/demo/contents/.github/workflows/agent-automerge.yml?ref=main"]

	report, err := Run(context.Background(), m, Options{Repo: "acme/demo", Branch: "develop", SkipK8s: true})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	// Ruleset only includes ~DEFAULT_BRANCH, so targeting --branch develop must WARN instead of false-PASS.
	if got := findCheck(t, report, "repo.ruleset_pr_protection"); got.Status != StatusWarn {
		t.Errorf("repo.ruleset_pr_protection on non-default branch: got %s, want WARN (%s)", got.Status, got.Message)
	}
	// Policy must still be checked against main (the default branch), not develop.
	if got := findCheck(t, report, "policy.valid_json"); got.Status != StatusPass || !strings.Contains(got.Message, "on main") {
		t.Errorf("policy.valid_json: expected PASS on main, got %s (%q)", got.Status, got.Message)
	}

	if rulesetTargetsBranch([]string{"~DEFAULT_BRANCH"}, nil, "develop", "main") {
		t.Error("~DEFAULT_BRANCH must not match develop when defaultBranch is main")
	}
	if !rulesetTargetsBranch([]string{"~DEFAULT_BRANCH"}, nil, "main", "main") {
		t.Error("~DEFAULT_BRANCH must match main when defaultBranch is main")
	}
	if rulesetTargetsBranch([]string{"refs/heads/*"}, []string{"refs/heads/bot/*"}, "bot/foo", "main") {
		t.Error("glob exclude refs/heads/bot/* must exclude bot/foo")
	}
	if !rulesetTargetsBranch([]string{"refs/heads/*"}, []string{"refs/heads/bot/*"}, "develop", "main") {
		t.Error("refs/heads/* without matching exclude must match develop")
	}
}

func TestRunOmittedAllowedBranchPrefixesDefaultsPass(t *testing.T) {
	m := healthyMockRunner()
	m.responses["gh api repos/acme/demo/contents/.github/automerge-policy.json?ref=main"] = mockResp{
		stdout: b64JSONContent(`{"dryRun":false,"requireAgentAudit":true,"blockedPaths":[".github/**","**/CODEOWNERS"]}`),
	}

	report, err := Run(context.Background(), m, Options{Repo: "acme/demo", SkipK8s: true})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	got := findCheck(t, report, "policy.branch_prefixes")
	if got.Status != StatusPass {
		t.Fatalf("expected omitted allowedBranchPrefixes to PASS with default, got %s (%s)", got.Status, got.Message)
	}
}

func TestRunMissingInlineMCPAuthSecret(t *testing.T) {
	m := healthyMockRunner()
	m.responses["kubectl get agenticrunnerdeployments -A -o json"] = mockResp{
		stdout: `{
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
          "mcpServers": [
            {"name": "inline-mcp", "url": "https://mcp.example.com", "authSecretRef": {"name": "inline-mcp-secret"}}
          ],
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
}`,
	}
	m.responses["kubectl get secret inline-mcp-secret -n actions-runners -o name"] = mockResp{
		stderr: `Error from server (NotFound): secrets "inline-mcp-secret" not found`,
		err:    errors.New("exit status 1"),
	}

	report, err := Run(context.Background(), m, Options{Repo: "acme/demo"})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	got := findCheck(t, report, "k8s.refs.review-runner")
	if got.Status != StatusFail {
		t.Fatalf("expected k8s.refs.review-runner FAIL for missing inline MCP secret, got %s (%s)", got.Status, got.Message)
	}
	if !strings.Contains(got.Message, "Secret/inline-mcp-secret (mcpServers[inline-mcp].authSecretRef)") {
		t.Fatalf("expected missing inline MCP auth secret in message, got %q", got.Message)
	}
}

func TestRunMissingRunAuthSecret(t *testing.T) {
	m := healthyMockRunner()
	m.responses["kubectl get agenticrunnerdeployments -A -o json"] = mockResp{
		stdout: `{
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
          "runAuthSecretRef": {"name": "run-auth-secret"}
        }
      }
    }
  ]
}`,
	}
	m.responses["kubectl get secret run-auth-secret -n actions-runners -o name"] = mockResp{
		stderr: `Error from server (NotFound): secrets "run-auth-secret" not found`,
		err:    errors.New("exit status 1"),
	}

	report, err := Run(context.Background(), m, Options{Repo: "acme/demo"})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	got := findCheck(t, report, "k8s.refs.review-runner")
	if got.Status != StatusFail {
		t.Fatalf("expected k8s.refs.review-runner FAIL for missing run-token secret, got %s (%s)", got.Status, got.Message)
	}
	if !strings.Contains(got.Message, "Secret/run-auth-secret (runAuthSecretRef)") {
		t.Fatalf("expected missing run-token secret in message, got %q", got.Message)
	}
}

func TestRunOptionalActionsVarsWithoutMergeBot(t *testing.T) {
	m := healthyMockRunner()
	m.responses["gh api repos/acme/demo/actions/variables?per_page=100"] = mockResp{
		stdout: `{"variables":[]}`,
	}
	m.responses["gh api repos/acme/demo/actions/secrets?per_page=100"] = mockResp{
		stdout: `{"secrets":[]}`,
	}

	report, err := Run(context.Background(), m, Options{Repo: "acme/demo", SkipK8s: true})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	for _, id := range []string{
		"actions.var.agent_review_bot_login",
		"actions.var.merge_bot_app_id",
		"actions.secret.merge_bot_private_key",
	} {
		if got := findCheck(t, report, id); got.Status != StatusWarn {
			t.Errorf("%s: got %s, want WARN (%s)", id, got.Status, got.Message)
		}
	}
	if report.HasFailures(false) {
		t.Fatal("expected HasFailures(strict=false) to be false when optional Actions vars/secret are unset")
	}
	if got := effectiveMode(""); got != v1alpha1.AgentModeReadOnly {
		t.Fatalf("effectiveMode(\"\") = %q, want %q", got, v1alpha1.AgentModeReadOnly)
	}
}

func TestRunMalformedActionsJSON(t *testing.T) {
	m := healthyMockRunner()
	m.responses["gh api repos/acme/demo/actions/variables?per_page=100"] = mockResp{
		stdout: `{not valid json`,
	}
	m.responses["gh api repos/acme/demo/actions/secrets?per_page=100"] = mockResp{
		stdout: `{not valid json`,
	}

	report, err := Run(context.Background(), m, Options{Repo: "acme/demo", SkipK8s: true})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	if got := findCheck(t, report, "actions.variables_access"); got.Status != StatusWarn {
		t.Errorf("actions.variables_access: got %s, want WARN (%s)", got.Status, got.Message)
	}
	if got := findCheck(t, report, "actions.secrets_access"); got.Status != StatusWarn {
		t.Errorf("actions.secrets_access: got %s, want WARN (%s)", got.Status, got.Message)
	}
	if report.HasFailures(false) {
		t.Fatalf("expected no FAILs when Actions JSON decode fails, got fail=%d", report.Summary.Fail)
	}
}

// ---- Caller permission checks ----

func permissionReport(t *testing.T, reviewWF, solveWF, fixWF, automergeWF string) *Report {
	t.Helper()
	m := healthyMockRunner()
	if reviewWF != "" {
		m.responses["gh api repos/acme/demo/contents/.github/workflows/agent-review.yml?ref=main"] = mockResp{stdout: b64JSONContent(reviewWF)}
	}
	if solveWF != "" {
		m.responses["gh api repos/acme/demo/contents/.github/workflows/agent-solve-issue.yml?ref=main"] = mockResp{stdout: b64JSONContent(solveWF)}
	}
	if fixWF != "" {
		m.responses["gh api repos/acme/demo/contents/.github/workflows/agent-fix-pr.yml?ref=main"] = mockResp{stdout: b64JSONContent(fixWF)}
	}
	if automergeWF != "" {
		m.responses["gh api repos/acme/demo/contents/.github/workflows/agent-automerge.yml?ref=main"] = mockResp{stdout: b64JSONContent(automergeWF)}
	}
	report, err := Run(context.Background(), m, Options{Repo: "acme/demo", SkipK8s: true})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	return report
}

func checksByID(report *Report, id string) []Check {
	var out []Check
	for _, c := range report.Checks {
		if c.ID == id {
			out = append(out, c)
		}
	}
	return out
}

func TestPermissionsReviewCallerNarrowThenFixed(t *testing.T) {
	narrow := `name: Agent Review
permissions:
  contents: read
jobs:
  review:
    uses: ./.github/workflows/reusable-review.yml
    with:
      runner: github-agent-runner-review
`
	report := permissionReport(t, narrow, "", "", "")
	warns := checksByID(report, "workflow.agent-review.yml.permissions.pull-requests")
	if len(warns) != 1 {
		t.Fatalf("expected 1 pull-requests warning, got %d (checks=%v)", len(warns), report.Checks)
	}
	if warns[0].Status != StatusWarn {
		t.Errorf("pull-requests warning status = %s, want WARN", warns[0].Status)
	}
	// contents: read is fine on the review caller job.
	if fails := checksByID(report, "workflow.agent-review.yml.permissions"); len(fails) != 0 {
		t.Errorf("did not expect contents: write failure, got %v", fails)
	}

	fixed := strings.Replace(narrow, "contents: read\n", "contents: read\n  pull-requests: write\n", 1)
	report2 := permissionReport(t, fixed, "", "", "")
	if got := checksByID(report2, "workflow.agent-review.yml.permissions.pull-requests"); len(got) != 0 {
		t.Errorf("expected no pull-requests warning after adding pull-requests: write, got %v", got)
	}
}

func TestPermissionsReviewStatusCommentsFalseSkipsPullRequestsWarning(t *testing.T) {
	wf := `name: Agent Review
permissions:
  contents: read
jobs:
  review:
    uses: ./.github/workflows/reusable-review.yml
    with:
      runner: github-agent-runner-review
      status-comments: false
`
	report := permissionReport(t, wf, "", "", "")
	if got := checksByID(report, "workflow.agent-review.yml.permissions.pull-requests"); len(got) != 0 {
		t.Errorf("expected no pull-requests warning when status-comments: false, got %v", got)
	}
}

func TestPermissionsReviewResolveThreadsPass(t *testing.T) {
	wf := `name: Agent Review
permissions: {}
jobs:
  review:
    permissions:
      contents: read
      pull-requests: write
    uses: ./.github/workflows/reusable-review.yml
    with:
      runner: github-agent-runner-review
  resolve_threads:
    permissions:
      contents: write
      pull-requests: write
    runs-on: ubuntu-latest
    steps:
      - uses: wrossmorrow/github-agent-runner/actions/workflow-helper@main
        with:
          mode: resolve-threads
`
	report := permissionReport(t, wf, "", "", "")
	got := checksByID(report, "workflow.agent-review.yml.resolve_threads")
	if len(got) != 1 || got[0].Status != StatusPass {
		t.Fatalf("expected PASS resolve_threads check, got %v", got)
	}
	if got := checksByID(report, "workflow.agent-review.yml.permissions.pull-requests"); len(got) != 0 {
		t.Errorf("did not expect pull-requests warning, got %v", got)
	}
	if got := checksByID(report, "workflow.agent-review.yml.permissions"); len(got) != 0 {
		t.Errorf("did not expect contents: write failure, got %v", got)
	}
}

func TestPermissionsReviewContentsWriteFails(t *testing.T) {
	wf := `name: Agent Review
permissions: {}
jobs:
  review:
    permissions:
      contents: write
      pull-requests: write
    uses: ./.github/workflows/reusable-review.yml
    with:
      runner: github-agent-runner-review
`
	report := permissionReport(t, wf, "", "", "")
	got := checksByID(report, "workflow.agent-review.yml.permissions")
	if len(got) != 1 {
		t.Fatalf("expected 1 contents: write failure, got %v", got)
	}
	if got[0].Status != StatusFail {
		t.Fatalf("status = %s, want FAIL", got[0].Status)
	}
	if !strings.Contains(got[0].Message, "contents: write") {
		t.Errorf("message missing contents: write context: %q", got[0].Message)
	}
}

func TestPermissionsResolveThreadsMissingContentsWarns(t *testing.T) {
	wf := `name: Agent Review
permissions: {}
jobs:
  review:
    permissions:
      contents: read
      pull-requests: write
    uses: ./.github/workflows/reusable-review.yml
    with:
      runner: github-agent-runner-review
  resolve_threads:
    permissions:
      pull-requests: write
    runs-on: ubuntu-latest
    steps:
      - uses: wrossmorrow/github-agent-runner/actions/workflow-helper@main
        with:
          mode: resolve-threads
`
	report := permissionReport(t, wf, "", "", "")
	got := checksByID(report, "workflow.agent-review.yml.resolve_threads")
	if len(got) != 1 {
		t.Fatalf("expected 1 resolve_threads warning, got %v", got)
	}
	if got[0].Status != StatusWarn {
		t.Fatalf("status = %s, want WARN", got[0].Status)
	}
	if !strings.Contains(got[0].Message, "contents") {
		t.Errorf("message missing contents: %q", got[0].Message)
	}
	if !strings.Contains(got[0].Hint, "resolveReviewThread") {
		t.Errorf("hint missing resolveReviewThread GraphQL requirement: %q", got[0].Hint)
	}
}

func TestPermissionsResolveThreadsDetectedViaStep(t *testing.T) {
	wf := `name: Agent Review
permissions: {}
jobs:
  review:
    permissions:
      contents: read
      pull-requests: write
    uses: ./.github/workflows/reusable-review.yml
    with:
      runner: github-agent-runner-review
  threads-step:
    permissions:
      contents: write
      pull-requests: write
    runs-on: ubuntu-latest
    steps:
      - uses: wrossmorrow/github-agent-runner/actions/workflow-helper@main
        with:
          mode: resolve-threads
`
	report := permissionReport(t, wf, "", "", "")
	got := checksByID(report, "workflow.agent-review.yml.resolve_threads")
	if len(got) != 1 || got[0].Status != StatusPass {
		t.Fatalf("expected PASS resolve_threads check via workflow-helper step, got %v", got)
	}
}

func TestPermissionsSolveIssueMissingIssuesWarns(t *testing.T) {
	wf := `name: Agent Solve Issue
permissions:
  contents: read
jobs:
  solve:
    uses: ./.github/workflows/reusable-solve-issue.yml
    with:
      runner: github-agent-runner-author
`
	report := permissionReport(t, "", wf, "", "")
	got := checksByID(report, "workflow.agent-solve-issue.yml.permissions.issues")
	if len(got) != 1 || got[0].Status != StatusWarn {
		t.Fatalf("expected issues: write warning, got %v", got)
	}
}

func TestPermissionsFixPRMissingPullRequestsWarns(t *testing.T) {
	wf := `name: Agent Fix PR
permissions:
  contents: read
  pull-requests: read
jobs:
  fix:
    uses: ./.github/workflows/reusable-fix-pr.yml
    with:
      runner: github-agent-runner-author
`
	report := permissionReport(t, "", "", wf, "")
	got := checksByID(report, "workflow.agent-fix-pr.yml.permissions.pull-requests")
	if len(got) != 1 || got[0].Status != StatusWarn {
		t.Fatalf("expected pull-requests: write warning, got %v", got)
	}
}

func TestPermissionsAutomergeMissingScopesWarns(t *testing.T) {
	noContents := `name: Agent Automerge
permissions:
  pull-requests: write
jobs:
  automerge:
    uses: ./.github/workflows/reusable-automerge.yml
`
	report := permissionReport(t, "", "", "", noContents)
	if got := checksByID(report, "workflow.agent-automerge.yml.permissions.contents"); len(got) != 1 || got[0].Status != StatusWarn {
		t.Errorf("expected contents warning, got %v", got)
	}
	if got := checksByID(report, "workflow.agent-automerge.yml.permissions.pull-requests"); len(got) != 0 {
		t.Errorf("did not expect pull-requests warning, got %v", got)
	}

	noPullRequests := `name: Agent Automerge
permissions:
  contents: write
jobs:
  automerge:
    uses: ./.github/workflows/reusable-automerge.yml
`
	report2 := permissionReport(t, "", "", "", noPullRequests)
	if got := checksByID(report2, "workflow.agent-automerge.yml.permissions.pull-requests"); len(got) != 1 || got[0].Status != StatusWarn {
		t.Errorf("expected pull-requests warning, got %v", got)
	}
	if got := checksByID(report2, "workflow.agent-automerge.yml.permissions.contents"); len(got) != 0 {
		t.Errorf("did not expect contents warning, got %v", got)
	}
}

func TestPermissionsOmittedAreClean(t *testing.T) {
	m := healthyMockRunner()
	report, err := Run(context.Background(), m, Options{Repo: "acme/demo", SkipK8s: true})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	for _, id := range []string{
		"workflow.agent-review.yml.permissions",
		"workflow.agent-review.yml.permissions.pull-requests",
		"workflow.agent-review.yml.resolve_threads",
		"workflow.agent-solve-issue.yml.permissions.issues",
		"workflow.agent-fix-pr.yml.permissions.pull-requests",
		"workflow.agent-automerge.yml.permissions.contents",
		"workflow.agent-automerge.yml.permissions.pull-requests",
	} {
		if got := checksByID(report, id); len(got) != 0 {
			t.Errorf("did not expect %s when permissions are omitted, got %v", id, got)
		}
	}
}

func TestPermissionsWriteAllClean(t *testing.T) {
	solve := `name: Agent Solve Issue
permissions: write-all
jobs:
  solve:
    uses: ./.github/workflows/reusable-solve-issue.yml
    with:
      runner: github-agent-runner-author
`
	automerge := `name: Agent Automerge
permissions: write-all
jobs:
  automerge:
    uses: ./.github/workflows/reusable-automerge.yml
`
	report := permissionReport(t, "", solve, "", automerge)
	for _, id := range []string{
		"workflow.agent-solve-issue.yml.permissions.issues",
		"workflow.agent-automerge.yml.permissions.contents",
		"workflow.agent-automerge.yml.permissions.pull-requests",
	} {
		if got := checksByID(report, id); len(got) != 0 {
			t.Errorf("did not expect %s with write-all, got %v", id, got)
		}
	}
}

func TestEffectiveScopePermission(t *testing.T) {
	for _, tc := range []struct {
		name        string
		jobPerms    any
		wfPerms     any
		scope       string
		wantLevel   string
		wantDeclare bool
	}{
		{"neither declared", nil, nil, "contents", "", false},
		{"job map, scope present", map[string]any{"contents": "read"}, nil, "contents", "read", true},
		{"job map, scope omitted", map[string]any{"contents": "read"}, nil, "pull-requests", "none", true},
		{"job map empty", map[string]any{}, nil, "contents", "none", true},
		{"job raw string write-all", "write-all", nil, "pull-requests", "write", true},
		{"job raw string read-all", "read-all", nil, "contents", "read", true},
		{"job raw string none", "none", nil, "issues", "none", true},
		{"workflow map wins when job omits", nil, map[string]any{"contents": "write"}, "contents", "write", true},
		{"workflow map omitted scope", nil, map[string]any{"contents": "write"}, "issues", "none", true},
		{"job replaces workflow", map[string]any{"contents": "read"}, map[string]any{"contents": "write", "pull-requests": "write"}, "pull-requests", "none", true},
		{"workflow write-all", nil, "write-all", "issues", "write", true},
		{"workflow read-all", nil, "read-all", "pull-requests", "read", true},
		{"workflow empty map", nil, map[string]any{}, "contents", "none", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			level, declared := effectiveScopePermission(tc.jobPerms, tc.wfPerms, tc.scope)
			if declared != tc.wantDeclare || level != tc.wantLevel {
				t.Errorf("effectiveScopePermission(%v, %v, %q) = (%q, %v), want (%q, %v)",
					tc.jobPerms, tc.wfPerms, tc.scope, level, declared, tc.wantLevel, tc.wantDeclare)
			}
		})
	}
}

func envoyHealthyMockRunner() *mockRunner {
	m := healthyMockRunner()
	depsStdout := m.responses["kubectl get agenticrunnerdeployments -A -o json"].stdout
	m.responses["kubectl get agenticrunnerdeployments -A -o json"] = mockResp{
		stdout: strings.Replace(depsStdout,
			`"mode": "read-only",`,
			`"mode": "read-only",
          "egress": {"mode": "dynamic"},`, 1),
	}
	m.responses["kubectl get crd egressgrants.agentrunner.wrossmorrow.org -o name"] = mockResp{
		stdout: "customresourcedefinition.apiextensions.k8s.io/egressgrants.agentrunner.wrossmorrow.org\n",
	}
	// v0.2.0 proctor-dial prerequisite: the proctor-ca ConfigMap with ca.crt
	// distributed into the runner namespace (k8s.egress_proctor_ca).
	m.responses["kubectl get configmap proctor-ca -n actions-runners -o json"] = mockResp{
		stdout: `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"proctor-ca","namespace":"actions-runners"},"data":{"ca.crt":"-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----\n"}}`,
	}
	return m
}

func hasCheck(report *Report, id string) bool {
	for _, c := range report.Checks {
		if c.ID == id {
			return true
		}
	}
	return false
}

func TestRunEnvoyEgressHealthy(t *testing.T) {
	m := envoyHealthyMockRunner()
	report, err := Run(context.Background(), m, Options{
		Repo:                     "acme/demo",
		KubernetesAPIEgressCIDRs: []string{"10.0.0.0/32"},
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if got := findCheck(t, report, "k8s.egress_grant_crd"); got.Status != StatusPass {
		t.Fatalf("expected k8s.egress_grant_crd PASS, got %s (msg=%q)", got.Status, got.Message)
	}
	if got := findCheck(t, report, "k8s.egress_proctor_address"); got.Status != StatusPass {
		t.Fatalf("expected k8s.egress_proctor_address PASS, got %s (msg=%q)", got.Status, got.Message)
	}
	if got := findCheck(t, report, "k8s.egress_proctor_ca"); got.Status != StatusPass {
		t.Fatalf("expected k8s.egress_proctor_ca PASS, got %s (msg=%q)", got.Status, got.Message)
	}
	if hasCheck(report, "k8s.kubernetes_api_egress_cidrs") {
		t.Fatalf("expected no k8s.kubernetes_api_egress_cidrs warning when CIDRs configured:\n%+v", report.Checks)
	}
}

func TestRunEnvoyEgressMissingCRDAndCIDRs(t *testing.T) {
	m := envoyHealthyMockRunner()
	delete(m.responses, "kubectl get crd egressgrants.agentrunner.wrossmorrow.org -o name")

	report, err := Run(context.Background(), m, Options{Repo: "acme/demo"})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if got := findCheck(t, report, "k8s.egress_grant_crd"); got.Status != StatusFail {
		t.Fatalf("expected k8s.egress_grant_crd FAIL, got %s (msg=%q)", got.Status, got.Message)
	}
	got := findCheck(t, report, "k8s.kubernetes_api_egress_cidrs")
	if got.Status != StatusWarn {
		t.Fatalf("expected k8s.kubernetes_api_egress_cidrs WARN, got %s (msg=%q)", got.Status, got.Message)
	}
	if !strings.Contains(got.Message, "fail-closed") {
		t.Fatalf("expected fail-closed hint in warning message, got %q", got.Message)
	}
}

func TestRunEnvoyEgressInvalidProctorAddress(t *testing.T) {
	m := envoyHealthyMockRunner()
	report, err := Run(context.Background(), m, Options{
		Repo:                 "acme/demo",
		EgressProctorAddress: "not-a-host-port",
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if got := findCheck(t, report, "k8s.egress_proctor_address"); got.Status != StatusFail {
		t.Fatalf("expected k8s.egress_proctor_address FAIL, got %s (msg=%q)", got.Status, got.Message)
	}
}

// k8s.egress_proctor_ca mirrors the k8s.egress_proctor_address tests: the
// check FAILs when the proctor-ca ConfigMap is missing from the runner
// namespace (or lacks the ca.crt key), because a v0.2.0 decision-point fails
// at startup without the CA pin.
func TestRunEnvoyEgressMissingProctorCA(t *testing.T) {
	m := envoyHealthyMockRunner()
	delete(m.responses, "kubectl get configmap proctor-ca -n actions-runners -o json")

	report, err := Run(context.Background(), m, Options{Repo: "acme/demo"})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	got := findCheck(t, report, "k8s.egress_proctor_ca")
	if got.Status != StatusFail {
		t.Fatalf("expected k8s.egress_proctor_ca FAIL, got %s (msg=%q)", got.Status, got.Message)
	}
	if !strings.Contains(got.Message, "proctor-ca") || !strings.Contains(got.Message, "actions-runners") {
		t.Fatalf("expected the failure message to name the ConfigMap and namespace, got %q", got.Message)
	}
	if !strings.Contains(got.Hint, "TLS_DISTRIBUTION_NAMESPACES") {
		t.Fatalf("expected the hint to point at TLS_DISTRIBUTION_NAMESPACES, got %q", got.Hint)
	}
}

func TestRunEnvoyEgressProctorCAMissingCAKey(t *testing.T) {
	m := envoyHealthyMockRunner()
	// ConfigMap present but without the ca.crt key.
	m.responses["kubectl get configmap proctor-ca -n actions-runners -o json"] = mockResp{
		stdout: `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"proctor-ca","namespace":"actions-runners"},"data":{"README.md":"not a CA bundle"}}`,
	}

	report, err := Run(context.Background(), m, Options{Repo: "acme/demo"})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if got := findCheck(t, report, "k8s.egress_proctor_ca"); got.Status != StatusFail {
		t.Fatalf("expected k8s.egress_proctor_ca FAIL, got %s (msg=%q)", got.Status, got.Message)
	}
}

func TestRunEnvoyEgressProctorCAOverrideConfigMapName(t *testing.T) {
	m := envoyHealthyMockRunner()
	m.responses["kubectl get configmap custom-proctor-ca -n actions-runners -o json"] = m.responses["kubectl get configmap proctor-ca -n actions-runners -o json"]
	delete(m.responses, "kubectl get configmap proctor-ca -n actions-runners -o json")

	report, err := Run(context.Background(), m, Options{
		Repo:                     "acme/demo",
		EgressProctorCAConfigMap: "custom-proctor-ca",
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if got := findCheck(t, report, "k8s.egress_proctor_ca"); got.Status != StatusPass {
		t.Fatalf("expected k8s.egress_proctor_ca PASS with the overridden ConfigMap name, got %s (msg=%q)", got.Status, got.Message)
	}
}

func TestRunStaticEgressModeNoEnvoyChecks(t *testing.T) {
	m := healthyMockRunner()
	report, err := Run(context.Background(), m, Options{
		Repo:                     "acme/demo",
		EgressProctorAddress:     "proctor.example.com:8443",
		KubernetesAPIEgressCIDRs: []string{"10.0.0.0/32"},
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	for _, id := range []string{"k8s.egress_grant_crd", "k8s.egress_proctor_address", "k8s.egress_proctor_ca", "k8s.kubernetes_api_egress_cidrs"} {
		if hasCheck(report, id) {
			t.Fatalf("expected no %s check for static-mode deployments", id)
		}
	}
}

func TestRunOrgLevelGitHubAppTokenScopeWarning(t *testing.T) {
	m := healthyMockRunner()
	const depsKey = "kubectl get agenticrunnerdeployments -A -o json"
	deps := m.responses[depsKey]
	deps.stdout = strings.ReplaceAll(deps.stdout,
		`"githubConfigUrl": "https://github.com/acme/demo"`,
		`"githubConfigUrl": "https://github.com/acme"`)
	m.responses[depsKey] = deps

	report, err := Run(context.Background(), m, Options{Repo: "acme/demo"})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	for _, name := range []string{"review-runner", "author-runner"} {
		got := findCheck(t, report, "k8s.github_token_scope."+name)
		if got.Status != StatusWarn {
			t.Fatalf("expected k8s.github_token_scope.%s WARN, got %s (msg=%q)", name, got.Status, got.Message)
		}
		if !strings.Contains(got.Message, "installation-wide token") {
			t.Fatalf("expected installation-wide token warning for %s, got %q", name, got.Message)
		}
		if !strings.Contains(got.Hint, "repo-level githubConfigUrl") {
			t.Fatalf("expected repo-level githubConfigUrl hint for %s, got %q", name, got.Hint)
		}
	}
}

func TestRunRepoLevelGitHubAppTokenScopeNoWarning(t *testing.T) {
	m := healthyMockRunner()
	report, err := Run(context.Background(), m, Options{Repo: "acme/demo"})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	// Healthy mock deployments use repo-level githubConfigUrl with GitHub App
	// credentials: expect the aggregate PASS and no per-deployment warnings.
	if got := findCheck(t, report, "k8s.github_token_scope"); got.Status != StatusPass {
		t.Fatalf("expected k8s.github_token_scope PASS, got %s (msg=%q)", got.Status, got.Message)
	}
	for _, c := range report.Checks {
		if strings.HasPrefix(c.ID, "k8s.github_token_scope.") && c.Status == StatusWarn {
			t.Fatalf("unexpected token-scope warning %s: %s", c.ID, c.Message)
		}
	}
}

// ---- Egress NetworkPolicy checks (EGR-18) ----

func TestRunEgressNetworkPolicyPresent(t *testing.T) {
	m := healthyMockRunner()
	report, err := Run(context.Background(), m, Options{
		Repo:                     "acme/demo",
		EgressStrictPrivateBlock: true,
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	for _, name := range []string{"review-runner", "author-runner"} {
		got := findCheck(t, report, "k8s.netpol."+name)
		if got.Status != StatusPass {
			t.Fatalf("expected k8s.netpol.%s PASS, got %s (msg=%q)", name, got.Status, got.Message)
		}
		if !strings.Contains(got.Message, "-egress") {
			t.Fatalf("expected policy name in message, got %q", got.Message)
		}
	}
}

func TestRunEgressNetworkPolicyMissingFails(t *testing.T) {
	m := healthyMockRunner()
	delete(m.responses, "kubectl get networkpolicy review-runner-egress -n actions-runners -o name")

	report, err := Run(context.Background(), m, Options{
		Repo:                     "acme/demo",
		EgressStrictPrivateBlock: true,
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	got := findCheck(t, report, "k8s.netpol.review-runner")
	if got.Status != StatusFail {
		t.Fatalf("expected k8s.netpol.review-runner FAIL for missing policy, got %s (msg=%q)", got.Status, got.Message)
	}
	if !strings.Contains(got.Message, "review-runner-egress") || !strings.Contains(got.Message, "no egress restrictions") {
		t.Fatalf("expected missing policy details in message, got %q", got.Message)
	}
	if !strings.Contains(got.Hint, "pkg/render") {
		t.Fatalf("expected hint pointing at pkg/render output, got %q", got.Hint)
	}
	// author-runner still has its policy: no FAIL for it.
	if got := findCheck(t, report, "k8s.netpol.author-runner"); got.Status != StatusPass {
		t.Fatalf("expected k8s.netpol.author-runner PASS, got %s (msg=%q)", got.Status, got.Message)
	}
}

func TestRunEgressStrictPrivateBlockWarning(t *testing.T) {
	m := healthyMockRunner()
	// The block is default-on (EGR-05b): the WARN fires only on an explicit
	// opt-out (EgressStrictPrivateBlock=false mirrors --egress-strict-private-block=false).
	report, err := Run(context.Background(), m, Options{Repo: "acme/demo", EgressStrictPrivateBlock: false})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	got := findCheck(t, report, "k8s.egress_strict_private_block")
	if got.Status != StatusWarn {
		t.Fatalf("expected k8s.egress_strict_private_block WARN on explicit opt-out, got %s (msg=%q)", got.Status, got.Message)
	}
	if !strings.Contains(got.Message, "EGR-05b") || !strings.Contains(got.Message, "RFC1918") || !strings.Contains(got.Message, "opt-out") {
		t.Fatalf("expected EGR-05b RFC1918 opt-out warning details, got %q", got.Message)
	}
	if !strings.Contains(got.Hint, "egress-private-allow-cidrs") {
		t.Fatalf("expected the hint to point at --egress-private-allow-cidrs, got %q", got.Hint)
	}
	if report.HasFailures(false) {
		t.Fatal("expected no FAIL when only the strict-private-block warning is present")
	}

	report2, err := Run(context.Background(), healthyMockRunner(), Options{
		Repo:                     "acme/demo",
		EgressStrictPrivateBlock: true,
	})
	if err != nil {
		t.Fatalf("Run 2 failed: %v", err)
	}
	if hasCheck(report2, "k8s.egress_strict_private_block") {
		t.Fatal("expected no k8s.egress_strict_private_block warning when the flag is enabled (the default)")
	}
}

func TestRunKindnetEnforcementWarning(t *testing.T) {
	m := healthyMockRunner()
	m.responses["kubectl get daemonset kindnetd -n kube-system -o name"] = mockResp{
		stdout: "daemonset.apps/kindnetd\n",
	}
	report, err := Run(context.Background(), m, Options{
		Repo:                     "acme/demo",
		EgressStrictPrivateBlock: true,
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	got := findCheck(t, report, "k8s.netpol.enforcement")
	if got.Status != StatusWarn {
		t.Fatalf("expected k8s.netpol.enforcement WARN on kindnet, got %s (msg=%q)", got.Status, got.Message)
	}
	if !strings.Contains(got.Message, "kindnet") {
		t.Fatalf("expected kindnet mentioned in warning, got %q", got.Message)
	}
}

func TestRunNoEnforcementWarningWithoutKindnet(t *testing.T) {
	m := healthyMockRunner()
	report, err := Run(context.Background(), m, Options{
		Repo:                     "acme/demo",
		EgressStrictPrivateBlock: true,
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if hasCheck(report, "k8s.netpol.enforcement") {
		t.Fatal("expected no k8s.netpol.enforcement warning when kindnet is absent")
	}
}

func withBuildCacheRef(t *testing.T, m *mockRunner, cacheRef string) {
	t.Helper()
	const depsKey = "kubectl get agenticrunnerdeployments -A -o json"
	deps := m.responses[depsKey]
	// Attach the build cache ref to the read-only review-runner deployment.
	deps.stdout = strings.Replace(deps.stdout,
		`        "toolchainRef": {"name": "go-toolchain"},
        "agent": {
          "mode": "read-only",`,
		`        "toolchainRef": {"name": "go-toolchain"},
`+cacheRef+`
        "agent": {
          "mode": "read-only",`, 1)
	m.responses[depsKey] = deps
}

func TestRunReadOnlyDeploymentWritableBuildCacheWarns(t *testing.T) {
	m := healthyMockRunner()
	withBuildCacheRef(t, m, `"buildCacheRef": {"name": "shared-cache"},`)
	m.responses["kubectl get agenticrunnerbuildcache shared-cache -n actions-runners -o json"] = mockResp{
		stdout: `{
  "metadata": {"name": "shared-cache", "namespace": "actions-runners"},
  "spec": {
    "hostPath": {"path": "/var/lib/agentrunner-cache", "type": "DirectoryOrCreate"}
  }
}`,
	}

	report, err := Run(context.Background(), m, Options{Repo: "acme/demo"})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	got := findCheck(t, report, "k8s.build_cache.review-runner")
	if got.Status != StatusWarn {
		t.Fatalf("expected k8s.build_cache.review-runner WARN, got %s (msg=%q)", got.Status, got.Message)
	}
	if !strings.Contains(got.Message, "shared-cache") || !strings.Contains(got.Message, "writable") {
		t.Fatalf("expected writable-cache warning message, got %q", got.Message)
	}
	if !strings.Contains(got.Hint, "readOnly") {
		t.Fatalf("expected readOnly hint, got %q", got.Hint)
	}
}

func TestRunReadOnlyDeploymentCacheReadOnlyNoWarning(t *testing.T) {
	m := healthyMockRunner()
	withBuildCacheRef(t, m, `"buildCacheRef": {"name": "shared-cache"},`)
	m.responses["kubectl get agenticrunnerbuildcache shared-cache -n actions-runners -o json"] = mockResp{
		stdout: `{
  "metadata": {"name": "shared-cache", "namespace": "actions-runners"},
  "spec": {
    "readOnly": true,
    "persistentVolumeClaim": {"claimName": "shared-cache-pvc", "size": "10Gi"}
  }
}`,
	}

	report, err := Run(context.Background(), m, Options{Repo: "acme/demo"})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if hasCheck(report, "k8s.build_cache.review-runner") {
		t.Fatalf("expected no build-cache warning for read-only cache mount, got %+v", report.Checks)
	}
}

func TestRunReadOnlyDeploymentRefReadOnlyOverrideNoWarning(t *testing.T) {
	m := healthyMockRunner()
	withBuildCacheRef(t, m, `"buildCacheRef": {"name": "shared-cache", "readOnly": true},`)
	m.responses["kubectl get agenticrunnerbuildcache shared-cache -n actions-runners -o json"] = mockResp{
		stdout: `{
  "metadata": {"name": "shared-cache", "namespace": "actions-runners"},
  "spec": {
    "hostPath": {"path": "/var/lib/agentrunner-cache"}
  }
}`,
	}

	report, err := Run(context.Background(), m, Options{Repo: "acme/demo"})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if hasCheck(report, "k8s.build_cache.review-runner") {
		t.Fatalf("expected no build-cache warning when ref overrides readOnly=true, got %+v", report.Checks)
	}
}

func TestRunWriteBranchDeploymentWritableBuildCacheNoWarning(t *testing.T) {
	m := healthyMockRunner()
	// Attach a writable cache to the write-branch author-runner deployment
	// instead of the review runner.
	const depsKey = "kubectl get agenticrunnerdeployments -A -o json"
	deps := m.responses[depsKey]
	deps.stdout = strings.Replace(deps.stdout,
		`        "toolchainRef": {"name": "go-toolchain"},
        "agent": {
          "mode": "write-branch",`,
		`        "toolchainRef": {"name": "go-toolchain"},
        "buildCacheRef": {"name": "shared-cache"},
        "agent": {
          "mode": "write-branch",`, 1)
	m.responses[depsKey] = deps
	m.responses["kubectl get agenticrunnerbuildcache shared-cache -n actions-runners -o json"] = mockResp{
		stdout: `{
  "metadata": {"name": "shared-cache", "namespace": "actions-runners"},
  "spec": {
    "persistentVolumeClaim": {"claimName": "shared-cache-pvc", "size": "10Gi", "accessModes": ["ReadWriteOnce"]}
  }
}`,
	}

	report, err := Run(context.Background(), m, Options{Repo: "acme/demo"})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if hasCheck(report, "k8s.build_cache.author-runner") {
		t.Fatalf("expected no build-cache warning for write-branch deployment, got %+v", report.Checks)
	}
}

func TestRunReadOnlyDeploymentUninspectableBuildCacheWarns(t *testing.T) {
	m := healthyMockRunner()
	withBuildCacheRef(t, m, `"buildCacheRef": {"name": "shared-cache"},`)
	m.responses["kubectl get agenticrunnerbuildcache shared-cache -n actions-runners -o json"] = mockResp{
		stderr: `Error from server (NotFound): agenticrunnertoolchains "shared-cache" not found`,
		err:    errors.New("exit status 1"),
	}

	report, err := Run(context.Background(), m, Options{Repo: "acme/demo"})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	got := findCheck(t, report, "k8s.build_cache.review-runner")
	if got.Status != StatusWarn {
		t.Fatalf("expected k8s.build_cache.review-runner WARN, got %s (msg=%q)", got.Status, got.Message)
	}
	if !strings.Contains(got.Message, "could not be inspected") {
		t.Fatalf("expected uninspectable-cache warning, got %q", got.Message)
	}
}

// ---- Egress-gate checks (EGR-01 1B-Gate) ----

// healthyGateNetpolJSON is a filled-in addons/egress-gate/deploy/networkpolicy.yaml
// shape for the gate's OWN policy: the public-443 rule with the private
// except list, kube-dns, and a real kube-apiserver endpoint rule — no
// TEST-NET-1 placeholder.
const healthyGateNetpolJSON = `{"spec":{"policyTypes":["Ingress","Egress"],"egress":[{"to":[{"ipBlock":{"cidr":"0.0.0.0/0","except":["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","100.64.0.0/10","169.254.0.0/16","127.0.0.0/8","0.0.0.0/8","224.0.0.0/4","240.0.0.0/4"]}}],"ports":[{"port":443,"protocol":"TCP"}]},{"to":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"kube-system"}}}],"ports":[{"port":53,"protocol":"UDP"},{"port":53,"protocol":"TCP"}]},{"to":[{"ipBlock":{"cidr":"10.0.0.4/32"}}],"ports":[{"port":6443,"protocol":"TCP"},{"port":443,"protocol":"TCP"}]}]}}`

// addEgressGateMocks registers the kubectl responses for a healthy gate
// rollout: the gate Service + ready endpoints in namespace egress-gate, the
// gate's own filled-in NetworkPolicy, the runner namespace with the given
// gate-peer label value ("" = label absent), and the rendered runner
// NetworkPolicies carrying netpolJSON.
func addEgressGateMocks(m *mockRunner, peerLabel string, netpolJSON string) {
	m.responses["kubectl get service egress-gate -n egress-gate -o name"] = mockResp{stdout: "service/egress-gate\n"}
	m.responses["kubectl get endpoints egress-gate -n egress-gate -o json"] = mockResp{
		stdout: `{"subsets":[{"addresses":[{"ip":"10.0.0.5"}],"notReadyAddresses":[]}]}`,
	}
	m.responses["kubectl get networkpolicy egress-gate -n egress-gate -o json"] = mockResp{stdout: healthyGateNetpolJSON}
	nsJSON := `{"metadata":{"name":"actions-runners"`
	if peerLabel != "" {
		nsJSON += `,"labels":{"agentrunner.io/egress-gate-peers":"` + peerLabel + `"}}}`
	} else {
		nsJSON += `,"labels":{"kubernetes.io/metadata.name":"actions-runners"}}}`
	}
	m.responses["kubectl get namespace actions-runners -o json"] = mockResp{stdout: nsJSON}
	for _, dep := range []string{"review-runner", "author-runner"} {
		m.responses["kubectl get networkpolicy "+dep+"-egress -n actions-runners -o json"] = mockResp{stdout: netpolJSON}
	}
}

// gatedNetpolJSON is a rendered-gated-policy shape: only kube-dns, the
// cluster-endpoint rules, and the scoped gate rule — no 0.0.0.0/0.
const gatedNetpolJSON = `{"spec":{"egress":[{"ports":[{"port":53,"protocol":"UDP"}],"to":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"kube-system"}}}]},{"ports":[{"port":8443,"protocol":"TCP"}],"to":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"egress-gate"}},"podSelector":{"matchLabels":{"app.kubernetes.io/name":"egress-gate"}}}]}]}}`

func TestRunEgressGateHealthy(t *testing.T) {
	m := healthyMockRunner()
	addEgressGateMocks(m, "true", gatedNetpolJSON)
	report, err := Run(context.Background(), m, Options{
		Repo:                     "acme/demo",
		EgressStrictPrivateBlock: true,
		EgressGateAddress:        "egress-gate.egress-gate.svc:8443",
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	got := findCheck(t, report, "k8s.egress_gate")
	if got.Status != StatusPass {
		t.Fatalf("expected k8s.egress_gate PASS, got %s (msg=%q)", got.Status, got.Message)
	}
	if report.Summary.Fail != 0 || report.Summary.Warn != 0 {
		var buf bytes.Buffer
		_ = report.FormatText(&buf)
		t.Fatalf("expected 0 FAIL/WARN on a healthy gated cluster, got fail=%d warn=%d:\n%s",
			report.Summary.Fail, report.Summary.Warn, buf.String())
	}
	// The EGR-03 DNS lockdown check must PASS on the healthy gated cluster.
	for _, name := range []string{"review-runner", "author-runner"} {
		got := findCheck(t, report, "k8s.egress_gate.dns_lockdown."+name)
		if got.Status != StatusPass {
			t.Fatalf("expected k8s.egress_gate.dns_lockdown.%s PASS, got %s (msg=%q)", name, got.Status, got.Message)
		}
	}
}

func TestRunEgressGateMissingServiceFails(t *testing.T) {
	m := healthyMockRunner()
	addEgressGateMocks(m, "true", gatedNetpolJSON)
	delete(m.responses, "kubectl get service egress-gate -n egress-gate -o name")
	report, err := Run(context.Background(), m, Options{
		Repo:              "acme/demo",
		EgressGateAddress: "egress-gate.egress-gate.svc:8443",
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	got := findCheck(t, report, "k8s.egress_gate.service")
	if got.Status != StatusFail {
		t.Fatalf("expected k8s.egress_gate.service FAIL, got %s (msg=%q)", got.Status, got.Message)
	}
	if !strings.Contains(got.Message, "egress-gate/egress-gate") {
		t.Fatalf("expected gate Service name/namespace in message, got %q", got.Message)
	}
}

func TestRunEgressGateNoReadyEndpointsFails(t *testing.T) {
	m := healthyMockRunner()
	addEgressGateMocks(m, "true", gatedNetpolJSON)
	m.responses["kubectl get endpoints egress-gate -n egress-gate -o json"] = mockResp{
		stdout: `{"subsets":[{"notReadyAddresses":[{"ip":"10.0.0.5"}]}]}`,
	}
	report, err := Run(context.Background(), m, Options{
		Repo:              "acme/demo",
		EgressGateAddress: "egress-gate.egress-gate.svc:8443",
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	got := findCheck(t, report, "k8s.egress_gate.endpoints")
	if got.Status != StatusFail {
		t.Fatalf("expected k8s.egress_gate.endpoints FAIL, got %s (msg=%q)", got.Status, got.Message)
	}
}

func TestRunEgressGateMissingNamespaceLabelFails(t *testing.T) {
	m := healthyMockRunner()
	addEgressGateMocks(m, "", gatedNetpolJSON)
	report, err := Run(context.Background(), m, Options{
		Repo:              "acme/demo",
		EgressGateAddress: "egress-gate.egress-gate.svc:8443",
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	got := findCheck(t, report, "k8s.egress_gate.namespace.actions-runners")
	if got.Status != StatusFail {
		t.Fatalf("expected k8s.egress_gate.namespace.actions-runners FAIL, got %s (msg=%q)", got.Status, got.Message)
	}
	if !strings.Contains(got.Hint, "agentrunner.io/egress-gate-peers=true") {
		t.Fatalf("expected label-fix hint, got %q", got.Hint)
	}
}

func TestRunEgressGateNetpolWideEgressFails(t *testing.T) {
	m := healthyMockRunner()
	wideNetpol := `{"spec":{"egress":[{"ports":[{"port":443,"protocol":"TCP"}],"to":[{"ipBlock":{"cidr":"0.0.0.0/0","except":["169.254.169.254/32"]}}]}]}}`
	addEgressGateMocks(m, "true", wideNetpol)
	report, err := Run(context.Background(), m, Options{
		Repo:              "acme/demo",
		EgressGateAddress: "egress-gate.egress-gate.svc:8443",
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	for _, name := range []string{"review-runner", "author-runner"} {
		got := findCheck(t, report, "k8s.egress_gate.netpol."+name)
		if got.Status != StatusFail {
			t.Fatalf("expected k8s.egress_gate.netpol.%s FAIL, got %s (msg=%q)", name, got.Status, got.Message)
		}
	}
}

func TestRunEgressGateDNSLockdownStaleRenderWarns(t *testing.T) {
	m := healthyMockRunner()
	addEgressGateMocks(m, "true", gatedNetpolJSON)
	// Stale render: the ARS still carries the default DNS posture (no
	// dnsPolicy/dnsConfig) while the gate flags are set.
	staleARS := `{"items":[{"metadata":{"name":"github-agent-runner-review","namespace":"actions-runners"}},{"metadata":{"name":"github-agent-runner-author","namespace":"actions-runners"}}]}`
	m.responses["kubectl get autoscalingrunnersets -n actions-runners -o json"] = mockResp{stdout: staleARS}
	report, err := Run(context.Background(), m, Options{
		Repo:              "acme/demo",
		EgressGateAddress: "egress-gate.egress-gate.svc:8443",
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	for _, name := range []string{"review-runner", "author-runner"} {
		got := findCheck(t, report, "k8s.egress_gate.dns_lockdown."+name)
		if got.Status != StatusWarn {
			t.Fatalf("expected k8s.egress_gate.dns_lockdown.%s WARN, got %s (msg=%q)", name, got.Status, got.Message)
		}
		if !strings.Contains(got.Message, "dnsPolicy") {
			t.Fatalf("expected the message to name the missing dnsPolicy, got %q", got.Message)
		}
	}
}

// TestRunEgressGateDNSLockdownNoNameserversWarns pins the EGR-03 fix: kubelet
// gives dnsPolicy None pods an empty base DNS config (no node-resolver
// fallback), so a live ARS with a nameserver-less dnsConfig has NO working
// DNS and must not PASS — the check requires non-empty nameservers (and the
// ndots:5 option) in addition to the cluster-scoped searches.
func TestRunEgressGateDNSLockdownNoNameserversWarns(t *testing.T) {
	m := healthyMockRunner()
	addEgressGateMocks(m, "true", gatedNetpolJSON)
	noServers := `{"items":[{"metadata":{"name":"github-agent-runner-review","namespace":"actions-runners"},"spec":{"template":{"spec":{"dnsPolicy":"None","dnsConfig":{"searches":["actions-runners.svc.cluster.local","svc.cluster.local","cluster.local"],"options":[{"name":"ndots","value":"5"}]}}}}},{"metadata":{"name":"github-agent-runner-author","namespace":"actions-runners"},"spec":{"template":{"spec":{"dnsPolicy":"None","dnsConfig":{"searches":["actions-runners.svc.cluster.local","svc.cluster.local","cluster.local"],"options":[{"name":"ndots","value":"5"}]}}}}}]}`
	m.responses["kubectl get autoscalingrunnersets -n actions-runners -o json"] = mockResp{stdout: noServers}
	report, err := Run(context.Background(), m, Options{
		Repo:              "acme/demo",
		EgressGateAddress: "egress-gate.egress-gate.svc:8443",
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	for _, name := range []string{"review-runner", "author-runner"} {
		got := findCheck(t, report, "k8s.egress_gate.dns_lockdown."+name)
		if got.Status != StatusWarn {
			t.Fatalf("expected k8s.egress_gate.dns_lockdown.%s WARN for nameserver-less dnsConfig, got %s (msg=%q)", name, got.Status, got.Message)
		}
		if !strings.Contains(got.Message, "nameservers") {
			t.Fatalf("expected the message to name the missing nameservers, got %q", got.Message)
		}
	}
}

// TestRunEgressGateDNSLockdownWrongNameserversWarns pins the doctor mirror of
// the controller --egress-gate-dns-servers flag: when set, the live ARS must
// pin those exact cluster DNS IPs, not merely any nameservers.
func TestRunEgressGateDNSLockdownWrongNameserversWarns(t *testing.T) {
	m := healthyMockRunner()
	addEgressGateMocks(m, "true", gatedNetpolJSON)
	report, err := Run(context.Background(), m, Options{
		Repo:                 "acme/demo",
		EgressGateAddress:    "egress-gate.egress-gate.svc:8443",
		EgressGateDNSServers: []string{"10.96.0.10"},
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	for _, name := range []string{"review-runner", "author-runner"} {
		got := findCheck(t, report, "k8s.egress_gate.dns_lockdown."+name)
		if got.Status != StatusWarn {
			t.Fatalf("expected k8s.egress_gate.dns_lockdown.%s WARN when the expected nameserver is missing, got %s (msg=%q)", name, got.Status, got.Message)
		}
		if !strings.Contains(got.Message, "10.96.0.10") {
			t.Fatalf("expected the message to name the missing nameserver 10.96.0.10, got %q", got.Message)
		}
	}
}

func TestRunEgressGateDNSLockdownSkippedWhenGatingOff(t *testing.T) {
	m := healthyMockRunner()
	report, err := Run(context.Background(), m, Options{Repo: "acme/demo"})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	for _, c := range report.Checks {
		if strings.HasPrefix(c.ID, "k8s.egress_gate.dns_lockdown.") {
			t.Fatalf("gating-off run unexpectedly reported %s (%s)", c.ID, c.Status)
		}
	}
}

func TestRunEgressGateDriftWarnWhenGateDeployedButUnconfigured(t *testing.T) {
	m := healthyMockRunner()
	m.responses["kubectl get service egress-gate -n egress-gate -o name"] = mockResp{stdout: "service/egress-gate\n"}
	report, err := Run(context.Background(), m, Options{
		Repo:                     "acme/demo",
		EgressStrictPrivateBlock: true,
		// EgressGateAddress unset: gating off.
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	got := findCheck(t, report, "k8s.egress_gate.drift")
	if got.Status != StatusWarn {
		t.Fatalf("expected k8s.egress_gate.drift WARN, got %s (msg=%q)", got.Status, got.Message)
	}
}

// ---- k8s.egress_gate.external_non443_endpoint (issue #300) ----

// withHealthyGatewayEndpoint swaps both healthy-mock gateway endpoints for
// the given URL, and withHealthySessionSinkEndpoint the session-sink one.
func withHealthyGatewayEndpoint(m *mockRunner, endpoint string) {
	key := "kubectl get agenticrunnerdeployments -A -o json"
	m.responses[key] = mockResp{
		stdout: strings.ReplaceAll(m.responses[key].stdout,
			`"endpoint": "http://router.actions-runners.svc.cluster.local:8080"`,
			`"endpoint": "`+endpoint+`"`),
	}
}

func withHealthySessionSinkEndpoint(m *mockRunner, endpoint string) {
	key := "kubectl get agenticrunnerdeployments -A -o json"
	m.responses[key] = mockResp{
		stdout: strings.ReplaceAll(m.responses[key].stdout,
			`"endpoint": "http://sink.actions-runners.svc.cluster.local:8080"`,
			`"endpoint": "`+endpoint+`"`),
	}
}

func checksWithID(report *Report, id string) []Check {
	var got []Check
	for _, c := range report.Checks {
		if c.ID == id {
			got = append(got, c)
		}
	}
	return got
}

// TestRunEgressGateExternalNon443EndpointWarns: with the gate flags set, an
// external (non-Service-FQDN) endpoint on an explicit non-443 port must WARN
// (k8s.egress_gate.external_non443_endpoint) naming the endpoint and
// suggesting the three documented remedies.
func TestRunEgressGateExternalNon443EndpointWarns(t *testing.T) {
	m := healthyMockRunner()
	withHealthyGatewayEndpoint(m, "https://gateway.example.com:8443")
	// Also exercise the inline MCP server endpoint collection.
	key := "kubectl get agenticrunnerdeployments -A -o json"
	m.responses[key] = mockResp{
		stdout: strings.ReplaceAll(m.responses[key].stdout,
			`"mcpServerRefs": [{"name": "session-history"}],`,
			`"mcpServerRefs": [{"name": "session-history"}], "mcpServers": [{"name": "docs", "url": "https://mcp.example.com:9443"}],`),
	}
	report, err := Run(context.Background(), m, Options{
		Repo:              "acme/demo",
		EgressGateAddress: "egress-gate.egress-gate.svc:8443",
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	warns := checksWithID(report, "k8s.egress_gate.external_non443_endpoint")
	if len(warns) < 1 {
		t.Fatalf("expected at least one k8s.egress_gate.external_non443_endpoint WARN, got %+v", report.Checks)
	}
	var sawGateway, sawMCP bool
	for _, c := range warns {
		if c.Status != StatusWarn {
			t.Fatalf("expected WARN, got %s (msg=%q)", c.Status, c.Message)
		}
		if !strings.Contains(c.Hint, "--allowed-ports") {
			t.Fatalf("expected the remedies hint to mention --allowed-ports, got %q", c.Hint)
		}
		if strings.Contains(c.Message, "gateway.example.com:8443") {
			sawGateway = true
		}
		if strings.Contains(c.Message, "mcp.example.com:9443") {
			sawMCP = true
		}
	}
	if !sawGateway {
		t.Fatalf("expected a warning naming gateway.example.com:8443, got %+v", warns)
	}
	if !sawMCP {
		t.Fatalf("expected a warning naming mcp.example.com:9443, got %+v", warns)
	}
}

// TestRunEgressGateExternalNon443EndpointWarnsImplicit80 pins the issue #310
// extension: an external http:// endpoint with NO explicit port rides the
// implicit :80 and must WARN under gating too (it used to be skipped by the
// port == "" guard), with the message calling out the implicit :80.
func TestRunEgressGateExternalNon443EndpointWarnsImplicit80(t *testing.T) {
	m := healthyMockRunner()
	withHealthySessionSinkEndpoint(m, "http://sink.example.com/ingest")
	report, err := Run(context.Background(), m, Options{
		Repo:              "acme/demo",
		EgressGateAddress: "egress-gate.egress-gate.svc:8443",
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	warns := checksWithID(report, "k8s.egress_gate.external_non443_endpoint")
	var found bool
	for _, c := range warns {
		if c.Status != StatusWarn {
			t.Fatalf("expected WARN, got %s (msg=%q)", c.Status, c.Message)
		}
		if strings.Contains(c.Message, "sink.example.com") {
			found = true
			if !strings.Contains(c.Message, "implicit :80") {
				t.Fatalf("expected the message to call out the implicit :80, got %q", c.Message)
			}
			if !strings.Contains(c.Hint, "--allowed-ports") {
				t.Fatalf("expected the remedies hint to mention --allowed-ports, got %q", c.Hint)
			}
		}
	}
	if !found {
		t.Fatalf("expected a warning naming the implicit-:80 sink.example.com endpoint, got %+v", warns)
	}
}

// TestRunEgressGateExternalNon443EndpointNoFinding pins the skip cases:
// explicit :443, no explicit port, no host, and in-cluster Service FQDNs on
// any port (in-cluster endpoints keep their namespaceSelector rules per
// EGR-06).
func TestRunEgressGateExternalNon443EndpointNoFinding(t *testing.T) {
	cases := []struct {
		name    string
		gateway string
		sink    string
	}{
		{"external explicit 443", "https://gateway.example.com:443", ""},
		{"external https no explicit port (implicit :443)", "https://gateway.example.com", ""},
		{"host-less URL", "https:///sink", ""},
		{"in-cluster FQDN .svc on custom port", "http://router.actions-runners.svc:8443", "http://sink.actions-runners.svc.cluster.local:9443"},
		{"in-cluster bare .svc suffix", "http://router.svc:8080", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := healthyMockRunner()
			withHealthyGatewayEndpoint(m, tc.gateway)
			if tc.sink != "" {
				withHealthySessionSinkEndpoint(m, tc.sink)
			}
			report, err := Run(context.Background(), m, Options{
				Repo:              "acme/demo",
				EgressGateAddress: "egress-gate.egress-gate.svc:8443",
			})
			if err != nil {
				t.Fatalf("Run failed: %v", err)
			}
			if warns := checksWithID(report, "k8s.egress_gate.external_non443_endpoint"); len(warns) != 0 {
				t.Fatalf("expected no k8s.egress_gate.external_non443_endpoint findings for %s, got %+v", tc.name, warns)
			}
		})
	}
}

// TestRunEgressGateExternalNon443EndpointSkippedWhenGatingOff: the check only
// runs when --egress-gate-address is set.
func TestRunEgressGateExternalNon443EndpointSkippedWhenGatingOff(t *testing.T) {
	m := healthyMockRunner()
	withHealthyGatewayEndpoint(m, "https://gateway.example.com:8443")
	withHealthySessionSinkEndpoint(m, "https://sink.example.com:8443")
	report, err := Run(context.Background(), m, Options{Repo: "acme/demo"})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if warns := checksWithID(report, "k8s.egress_gate.external_non443_endpoint"); len(warns) != 0 {
		t.Fatalf("gating-off run must not report external_non443_endpoint, got %+v", warns)
	}
}

// ---- k8s.egress_gate.credentialed_external_endpoint (issue #329) ----

// TestRunEgressGateCredentialedExternalEndpointFails: with the gate flags
// set, credentialed endpoints (authSecretRef) whose address has no egress
// path under gating — external gateway, inline credentialed MCP, and a
// referenced AgenticRunnerMCPServer with authSecretRef — must FAIL
// (k8s.egress_gate.credentialed_external_endpoint), mirroring the render's
// EGR-14a gating guard.
func TestRunEgressGateCredentialedExternalEndpointFails(t *testing.T) {
	m := healthyMockRunner()
	withHealthyGatewayEndpoint(m, "https://gateway.example.com/v1")
	key := "kubectl get agenticrunnerdeployments -A -o json"
	m.responses[key] = mockResp{
		stdout: strings.ReplaceAll(m.responses[key].stdout,
			`"mcpServerRefs": [{"name": "session-history"}],`,
			`"mcpServerRefs": [{"name": "session-history"}, {"name": "ext-mcp"}], "mcpServers": [{"name": "ext-inline", "url": "https://mcp.example.com", "authSecretRef": {"name": "inline-mcp-secret"}}],`),
	}
	m.responses["kubectl get agenticrunnermcpserver ext-mcp -n actions-runners -o json"] = mockResp{
		stdout: `{"metadata":{"name":"ext-mcp","namespace":"actions-runners"},"spec":{"url":"https://ref-mcp.example.com","authSecretRef":{"name":"ref-mcp-secret"}}}`,
	}
	report, err := Run(context.Background(), m, Options{
		Repo:              "acme/demo",
		EgressGateAddress: "egress-gate.egress-gate.svc:8443",
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	fails := checksWithID(report, "k8s.egress_gate.credentialed_external_endpoint")
	// 4 FAILs: the external gateway on both healthy-mock deployments, plus
	// the inline and referenced credentialed MCPs on review-runner.
	if len(fails) != 4 {
		t.Fatalf("expected 4 credentialed_external_endpoint FAILs (2 gateways, inline MCP, referenced MCP), got %+v", fails)
	}
	var sawGateway, sawInline, sawRef bool
	gateways := 0
	for _, c := range fails {
		if c.Status != StatusFail {
			t.Fatalf("expected FAIL, got %s (msg=%q)", c.Status, c.Message)
		}
		if !strings.Contains(c.Hint, "cluster service DNS name") {
			t.Fatalf("expected the remedies hint to name cluster service DNS names, got %q", c.Hint)
		}
		switch {
		case strings.Contains(c.Message, "spec.agent.gateway.endpoint"):
			sawGateway = true
			gateways++
		case strings.Contains(c.Message, "spec.agent.mcpServers[0].url"):
			sawInline = true
		case strings.Contains(c.Message, "mcpServerRefs[ext-mcp].url"):
			sawRef = true
		}
	}
	if !sawGateway || gateways != 2 || !sawInline || !sawRef {
		t.Fatalf("expected findings for both gateways/inline-MCP/referenced-MCP (gateways=%d inline=%v ref=%v), got %+v", gateways, sawInline, sawRef, fails)
	}
}

// TestRunEgressGateCredentialedInClusterNoFinding: the healthy mock's
// credentialed gateway/session-sink are in-cluster Service FQDNs (EGR-06
// namespaceSelector rules cover them under gating), so the check must stay
// silent.
func TestRunEgressGateCredentialedInClusterNoFinding(t *testing.T) {
	m := healthyMockRunner()
	addEgressGateMocks(m, "true", gatedNetpolJSON)
	report, err := Run(context.Background(), m, Options{
		Repo:                     "acme/demo",
		EgressStrictPrivateBlock: true,
		EgressGateAddress:        "egress-gate.egress-gate.svc:8443",
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if fails := checksWithID(report, "k8s.egress_gate.credentialed_external_endpoint"); len(fails) != 0 {
		t.Fatalf("in-cluster credentialed endpoints must not be flagged, got %+v", fails)
	}
}

// TestRunEgressGateCredentialedExternalSkippedWhenGatingOff: the check only
// runs when --egress-gate-address is set (ungated renders dial the external
// credentialed endpoint through the internet rule, which is a valid shape).
func TestRunEgressGateCredentialedExternalSkippedWhenGatingOff(t *testing.T) {
	m := healthyMockRunner()
	withHealthyGatewayEndpoint(m, "https://gateway.example.com/v1")
	report, err := Run(context.Background(), m, Options{Repo: "acme/demo"})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if fails := checksWithID(report, "k8s.egress_gate.credentialed_external_endpoint"); len(fails) != 0 {
		t.Fatalf("gating-off run must not report credentialed_external_endpoint, got %+v", fails)
	}
}

// TestRunEgressGateCredentialedSessionSinkExternalFailsRedacted: the
// sessionSink branch (ss.AuthSecretRef != nil with an external endpoint) is
// flagged like the gateway, and the FAIL message must interpolate the
// endpoint REDACTED (render.RedactEndpoint): a URL query string or userinfo
// password (the class pkg/render's resolveCredentialedEndpoints rejects and
// redactEndpoint scrubs) must never leak into doctor output, which operators
// paste into issues.
func TestRunEgressGateCredentialedSessionSinkExternalFailsRedacted(t *testing.T) {
	m := healthyMockRunner()
	withHealthySessionSinkEndpoint(m, "https://user:s3cr3t@sink.example.com/v1?subscription-key=supersecret-value")
	report, err := Run(context.Background(), m, Options{
		Repo:              "acme/demo",
		EgressGateAddress: "egress-gate.egress-gate.svc:8443",
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	fails := checksWithID(report, "k8s.egress_gate.credentialed_external_endpoint")
	if len(fails) != 1 {
		t.Fatalf("expected 1 credentialed_external_endpoint FAIL (external sessionSink), got %+v", fails)
	}
	c := fails[0]
	if c.Status != StatusFail {
		t.Fatalf("expected FAIL, got %s (msg=%q)", c.Status, c.Message)
	}
	if !strings.Contains(c.Message, "spec.agent.sessionSink.endpoint") {
		t.Fatalf("expected the finding to name spec.agent.sessionSink.endpoint, got %q", c.Message)
	}
	if !strings.Contains(c.Message, "sink.example.com") {
		t.Fatalf("expected the redacted host in the message, got %q", c.Message)
	}
	for _, leak := range []string{"s3cr3t", "supersecret-value", "subscription-key"} {
		if strings.Contains(c.Message, leak) {
			t.Fatalf("FAIL message leaked URL-embedded credential (%q): %q", leak, c.Message)
		}
	}
}

// TestRunEgressGateCredentialedRefSkippedWhenUnqueryableOrShadowed pins the
// two skip paths for referenced MCP servers:
//   - an unqueryable/missing AgenticRunnerMCPServer ref (unmocked kubectl
//     call, which the mock errors on) is silently skipped —
//     checkDeploymentRefs already reports missing refs;
//   - a ref shadowed by a same-named inline mcpServers entry is skipped for
//     parity with render's last-write-wins upsert: render resolves refs
//     first and upserts inline servers over same-named refs, so the ref's
//     credentialed external URL never rides the render and flagging it would
//     be a false positive (the inline entry is checked with its own
//     authSecretRef — here tokenless, so the deployment must stay silent).
func TestRunEgressGateCredentialedRefSkippedWhenUnqueryableOrShadowed(t *testing.T) {
	m := healthyMockRunner()
	key := "kubectl get agenticrunnerdeployments -A -o json"
	m.responses[key] = mockResp{
		stdout: strings.ReplaceAll(m.responses[key].stdout,
			`"mcpServerRefs": [{"name": "session-history"}],`,
			`"mcpServerRefs": [{"name": "session-history"}, {"name": "ghost-mcp"}, {"name": "shadow-mcp"}], "mcpServers": [{"name": "shadow-mcp", "url": "https://inline-shadow.example.com"}],`),
	}
	m.responses["kubectl get agenticrunnermcpserver shadow-mcp -n actions-runners -o json"] = mockResp{
		stdout: `{"metadata":{"name":"shadow-mcp","namespace":"actions-runners"},"spec":{"url":"https://shadow.example.com","authSecretRef":{"name":"shadow-secret"}}}`,
	}
	// ghost-mcp is deliberately NOT mocked: its kubectl get errors, and the
	// ref must be skipped rather than reported or crashing the check.
	report, err := Run(context.Background(), m, Options{
		Repo:              "acme/demo",
		EgressGateAddress: "egress-gate.egress-gate.svc:8443",
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if fails := checksWithID(report, "k8s.egress_gate.credentialed_external_endpoint"); len(fails) != 0 {
		t.Fatalf("unqueryable and inline-shadowed refs must not be flagged, got %+v", fails)
	}
}

func TestIsInClusterServiceFQDN(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{"router.actions-runners.svc", true},
		{"router.actions-runners.svc.cluster.local", true},
		{"router.svc", true},
		{"ROUTER.ACTIONS-RUNNERS.SVC", true},
		{"router.actions-runners.svc.", true},
		{"router", false},
		{"gateway.example.com", false},
		{"svc.com", false},
		{"foo.svc.example.com", false},
		{"", false},
	}
	for _, c := range cases {
		if got := isInClusterServiceFQDN(c.host); got != c.want {
			t.Errorf("isInClusterServiceFQDN(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

func TestClassifyExternalNon443Endpoint(t *testing.T) {
	cases := []struct {
		raw          string
		wantPort     string
		wantImplicit bool
		wantOK       bool
	}{
		{"https://gateway.example.com:8443", "8443", false, true},
		{"http://router:80", "80", false, true},
		// Issue #310: an http:// URL with no explicit port rides the implicit
		// :80 and is flagged (implicit=true); an implicit https port is :443
		// and stays skipped.
		{"http://sink.example.com/ingest", "80", true, true},
		{"http://sink.example.com", "80", true, true},
		{"https://gateway.example.com:443", "", false, false},
		{"https://gateway.example.com", "", false, false},
		{"http://router.actions-runners.svc.cluster.local:8080", "", false, false},
		{"http://sink.actions-runners.svc:8080", "", false, false},
		{"http://sink.example.com:443", "", false, false},
		{"https:///sink", "", false, false},
		{"", "", false, false},
	}
	for _, c := range cases {
		port, implicit, ok := classifyExternalNon443Endpoint(c.raw)
		if port != c.wantPort || implicit != c.wantImplicit || ok != c.wantOK {
			t.Errorf("classifyExternalNon443Endpoint(%q) = (%q, %v, %v), want (%q, %v, %v)", c.raw, port, implicit, ok, c.wantPort, c.wantImplicit, c.wantOK)
		}
	}
}

func TestEgressGateServiceNameAndSelectorNamespace(t *testing.T) {
	cases := []struct {
		address string
		flagNS  string
		wantSvc string
		wantNS  string
	}{
		{"egress-gate.egress-gate.svc:8443", "", "egress-gate", "egress-gate"},
		{"egress-gate.custom-gate.svc:8443", "egress-gate", "egress-gate", "custom-gate"},
		{"egress-gate.custom-gate.svc.cluster.local:8443", "", "egress-gate", "custom-gate"},
		{"gate-alt.svc:9443", "gate-flag-ns", "gate-alt", "gate-flag-ns"},
		{"10.96.7.42:8443", "gate-alt", "egress-gate", "gate-alt"},
		{"", "", "egress-gate", "egress-gate"},
	}
	for _, c := range cases {
		if got := egressGateServiceName(c.address); got != c.wantSvc {
			t.Errorf("egressGateServiceName(%q) = %q, want %q", c.address, got, c.wantSvc)
		}
		if got := egressGateSelectorNamespace(c.address, c.flagNS); got != c.wantNS {
			t.Errorf("egressGateSelectorNamespace(%q, %q) = %q, want %q", c.address, c.flagNS, got, c.wantNS)
		}
	}
}

// ---- Gate's own NetworkPolicy checks (placeholder kube-apiserver CIDR) ----

// placeholderGateNetpolJSON mirrors addons/egress-gate/deploy/networkpolicy.yaml
// shipped unmodified: the public-443 rule, kube-dns, and the unfilled
// TEST-NET-1 kube-apiserver placeholder rule.
const placeholderGateNetpolJSON = `{"spec":{"policyTypes":["Ingress","Egress"],"egress":[{"to":[{"ipBlock":{"cidr":"0.0.0.0/0","except":["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"]}}],"ports":[{"port":443,"protocol":"TCP"}]},{"to":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"kube-system"}}}],"ports":[{"port":53,"protocol":"UDP"}]},{"to":[{"ipBlock":{"cidr":"192.0.2.1/32"}}],"ports":[{"port":6443,"protocol":"TCP"},{"port":443,"protocol":"TCP"}]}]}}`

func TestRunEgressGateNetpolPlaceholderAPICIDRFails(t *testing.T) {
	m := healthyMockRunner()
	addEgressGateMocks(m, "true", gatedNetpolJSON)
	m.responses["kubectl get networkpolicy egress-gate -n egress-gate -o json"] = mockResp{stdout: placeholderGateNetpolJSON}
	report, err := Run(context.Background(), m, Options{
		Repo:              "acme/demo",
		EgressGateAddress: "egress-gate.egress-gate.svc:8443",
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	got := findCheck(t, report, "k8s.egress_gate.netpol.api_cidr")
	if got.Status != StatusFail {
		t.Fatalf("expected k8s.egress_gate.netpol.api_cidr FAIL, got %s (msg=%q)", got.Status, got.Message)
	}
	if !strings.Contains(got.Message, "192.0.2.1/32") {
		t.Fatalf("expected the placeholder CIDR in the message, got %q", got.Message)
	}
	if !strings.Contains(got.Hint, "kubectl get endpoints kubernetes -o wide") {
		t.Fatalf("expected a hint pointing at kubectl get endpoints kubernetes -o wide, got %q", got.Hint)
	}
	// The placeholder rule does not count as an API rule: the missing-rule
	// FAIL is suppressed in favor of the more specific placeholder FAIL.
	if hasCheck(report, "k8s.egress_gate.netpol.api_rule") {
		t.Fatalf("expected no duplicate api_rule FAIL alongside api_cidr, got %+v", report.Checks)
	}
}

func TestRunEgressGateNetpolFilledAPICIDRPasses(t *testing.T) {
	m := healthyMockRunner()
	addEgressGateMocks(m, "true", gatedNetpolJSON)
	report, err := Run(context.Background(), m, Options{
		Repo:              "acme/demo",
		EgressGateAddress: "egress-gate.egress-gate.svc:8443",
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	got := findCheck(t, report, "k8s.egress_gate.netpol")
	if got.Status != StatusPass {
		t.Fatalf("expected k8s.egress_gate.netpol PASS with a filled API CIDR, got %s (msg=%q)", got.Status, got.Message)
	}
}

func TestRunEgressGateNetpolMissingAPIRuleFails(t *testing.T) {
	m := healthyMockRunner()
	addEgressGateMocks(m, "true", gatedNetpolJSON)
	// The apiserver rule block was deleted entirely: only the public-443
	// except rule (which excludes the private space the API lives in) and
	// kube-dns remain — no rule can reach the kube-apiserver endpoints.
	noAPIRule := `{"spec":{"policyTypes":["Ingress","Egress"],"egress":[{"to":[{"ipBlock":{"cidr":"0.0.0.0/0","except":["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"]}}],"ports":[{"port":443,"protocol":"TCP"}]},{"to":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"kube-system"}}}],"ports":[{"port":53,"protocol":"UDP"}]}]}}`
	m.responses["kubectl get networkpolicy egress-gate -n egress-gate -o json"] = mockResp{stdout: noAPIRule}
	report, err := Run(context.Background(), m, Options{
		Repo:              "acme/demo",
		EgressGateAddress: "egress-gate.egress-gate.svc:8443",
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	got := findCheck(t, report, "k8s.egress_gate.netpol.api_rule")
	if got.Status != StatusFail {
		t.Fatalf("expected k8s.egress_gate.netpol.api_rule FAIL, got %s (msg=%q)", got.Status, got.Message)
	}
	// The fail-closed heuristic only inspects ipBlock destinations; the Hint
	// must say so so selector-based apiserver rules aren't chased as missing.
	if !strings.Contains(got.Hint, "ipBlock") || !strings.Contains(got.Hint, "selector") {
		t.Fatalf("expected the ipBlock-only limitation in the api_rule Hint, got %q", got.Hint)
	}
}

// A policy edited down to Ingress-only (no "Egress" policyType) leaves the
// gate's egress entirely unpoliced: doctor must WARN about the unconfined
// egress, not emit the PASS that claims the gate is confined.
func TestRunEgressGateNetpolIngressOnlyPolicyWarns(t *testing.T) {
	m := healthyMockRunner()
	addEgressGateMocks(m, "true", gatedNetpolJSON)
	m.responses["kubectl get networkpolicy egress-gate -n egress-gate -o json"] = mockResp{stdout: `{"spec":{"policyTypes":["Ingress"],"egress":[{"to":[{"ipBlock":{"cidr":"10.0.0.4/32"}}],"ports":[{"port":6443,"protocol":"TCP"}]}]}}`}
	report, err := Run(context.Background(), m, Options{
		Repo:              "acme/demo",
		EgressGateAddress: "egress-gate.egress-gate.svc:8443",
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	got := findCheck(t, report, "k8s.egress_gate.netpol")
	if got.Status != StatusWarn {
		t.Fatalf("expected k8s.egress_gate.netpol WARN for an Ingress-only policy, got %s (msg=%q)", got.Status, got.Message)
	}
	if !strings.Contains(got.Message, "Egress") || !strings.Contains(got.Message, "unpoliced") {
		t.Fatalf("expected the unpoliced-egress warning message, got %q", got.Message)
	}
}

// A block that merely encloses the TEST-NET-1 placeholder (e.g. 192.0.0.0/16)
// is still the unfilled placeholder and must be flagged, while the default
// route 0.0.0.0/0 must stay non-placeholder.
func TestGateCIDRIsPlaceholder(t *testing.T) {
	cases := []struct {
		cidr string
		want bool
	}{
		{"192.0.2.1/32", true}, // the shipped placeholder itself
		{"192.0.2.0/24", true}, // the placeholder range exactly
		{"192.0.0.0/16", true}, // a block enclosing the placeholder
		{"10.0.0.4/32", false}, // a real apiserver endpoint
		{"0.0.0.0/0", false},   // broad-but-valid public rule: carve-out
		{"::/0", false},        // IPv6 default route
		{"", false},            // unparseable
		{"not-a-cidr", false},
	}
	for _, c := range cases {
		if got := gateCIDRIsPlaceholder(c.cidr); got != c.want {
			t.Errorf("gateCIDRIsPlaceholder(%q) = %v, want %v", c.cidr, got, c.want)
		}
	}
}

func TestRunEgressGateNetpolEnclosingPlaceholderCIDRFails(t *testing.T) {
	m := healthyMockRunner()
	addEgressGateMocks(m, "true", gatedNetpolJSON)
	// The operator widened the placeholder to the enclosing /16 instead of
	// filling in a real endpoint: still the unfilled TEST-NET-1 placeholder.
	m.responses["kubectl get networkpolicy egress-gate -n egress-gate -o json"] = mockResp{stdout: `{"spec":{"policyTypes":["Ingress","Egress"],"egress":[{"to":[{"ipBlock":{"cidr":"192.0.0.0/16"}}],"ports":[{"port":6443,"protocol":"TCP"}]}]}}`}
	report, err := Run(context.Background(), m, Options{
		Repo:              "acme/demo",
		EgressGateAddress: "egress-gate.egress-gate.svc:8443",
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	got := findCheck(t, report, "k8s.egress_gate.netpol.api_cidr")
	if got.Status != StatusFail {
		t.Fatalf("expected k8s.egress_gate.netpol.api_cidr FAIL for an enclosing 192.0.0.0/16 block, got %s (msg=%q)", got.Status, got.Message)
	}
	if !strings.Contains(got.Message, "192.0.0.0/16") {
		t.Fatalf("expected the enclosing CIDR in the message, got %q", got.Message)
	}
}

func TestRunEgressGateNetpolMissingPolicyWarns(t *testing.T) {
	m := healthyMockRunner()
	addEgressGateMocks(m, "true", gatedNetpolJSON)
	m.responses["kubectl get networkpolicy egress-gate -n egress-gate -o json"] = mockResp{
		stderr: `Error from server (NotFound): networkpolicies.networking.k8s.io "egress-gate" not found`,
		err:    errors.New("exit status 1"),
	}
	report, err := Run(context.Background(), m, Options{
		Repo:              "acme/demo",
		EgressGateAddress: "egress-gate.egress-gate.svc:8443",
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	got := findCheck(t, report, "k8s.egress_gate.netpol")
	if got.Status != StatusWarn {
		t.Fatalf("expected k8s.egress_gate.netpol WARN for a missing policy, got %s (msg=%q)", got.Status, got.Message)
	}
	if !strings.Contains(got.Message, "unconfined") {
		t.Fatalf("expected the unconfined-gate warning message, got %q", got.Message)
	}
}

func TestRunEgressGateNetpolSkippedWhenGatingOff(t *testing.T) {
	m := healthyMockRunner()
	// Even with a placeholder policy applied, gating-off runs must not
	// report any gate-netpol check.
	m.responses["kubectl get networkpolicy egress-gate -n egress-gate -o json"] = mockResp{stdout: placeholderGateNetpolJSON}
	report, err := Run(context.Background(), m, Options{Repo: "acme/demo"})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	for _, c := range report.Checks {
		if strings.HasPrefix(c.ID, "k8s.egress_gate.netpol") {
			t.Fatalf("gating-off run unexpectedly reported %s (%s)", c.ID, c.Status)
		}
	}
}

func TestRunEgressGateNetpolUnqueryableClusterSkips(t *testing.T) {
	m := healthyMockRunner()
	addEgressGateMocks(m, "true", gatedNetpolJSON)
	// A non-NotFound kubectl failure (unreachable cluster) must skip
	// silently, mirroring checkEgressGate's tolerance.
	m.responses["kubectl get networkpolicy egress-gate -n egress-gate -o json"] = mockResp{
		stderr: `Error: Unable to connect to the server: dial tcp 127.0.0.1:6443: connect: connection refused`,
		err:    errors.New("exit status 1"),
	}
	report, err := Run(context.Background(), m, Options{
		Repo:              "acme/demo",
		EgressGateAddress: "egress-gate.egress-gate.svc:8443",
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	for _, c := range report.Checks {
		if strings.HasPrefix(c.ID, "k8s.egress_gate.netpol") {
			t.Fatalf("unqueryable-cluster run unexpectedly reported %s (%s)", c.ID, c.Status)
		}
	}
}

// ---- projectedToken (issue #381) ----

// TestRunProjectedTokenGatedExternalEndpointFails: a projectedToken
// endpoint (issue #381) is a credentialed endpoint for the EGR-14a gating
// reachability check too — an external projectedToken gateway must FAIL
// (k8s.egress_gate.credentialed_external_endpoint) exactly like an
// authSecretRef one.
func TestRunProjectedTokenGatedExternalEndpointFails(t *testing.T) {
	m := healthyMockRunner()
	withHealthyGatewayEndpoint(m, "https://gateway.example.com/v1")
	key := "kubectl get agenticrunnerdeployments -A -o json"
	m.responses[key] = mockResp{
		stdout: strings.ReplaceAll(m.responses[key].stdout,
			`"authSecretRef": {"name": "gateway-auth"}`,
			`"projectedToken": {"audience": "agent-gateway"}`),
	}
	report, err := Run(context.Background(), m, Options{
		Repo:              "acme/demo",
		EgressGateAddress: "egress-gate.egress-gate.svc:8443",
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	fails := checksWithID(report, "k8s.egress_gate.credentialed_external_endpoint")
	// 2 FAILs: the external projectedToken gateway on both mock deployments.
	if len(fails) != 2 {
		t.Fatalf("expected 2 credentialed_external_endpoint FAILs (projectedToken gateways), got %+v", fails)
	}
	for _, c := range fails {
		if c.Status != StatusFail || !strings.Contains(c.Message, "spec.agent.gateway.endpoint") {
			t.Fatalf("expected gateway FAIL, got %+v", c)
		}
	}
}

// TestRunProjectedTokenSharedSAWarns: a deployment using projectedToken
// auth with no spec.runner.serviceAccountName (or "default") gets the
// shared-ServiceAccount WARN — projected tokens identify the SA, so
// deployments sharing the default SA are indistinguishable upstream.
func TestRunProjectedTokenSharedSAWarns(t *testing.T) {
	m := healthyMockRunner()
	key := "kubectl get agenticrunnerdeployments -A -o json"
	m.responses[key] = mockResp{
		stdout: strings.ReplaceAll(m.responses[key].stdout,
			`"authSecretRef": {"name": "gateway-auth"}`,
			`"projectedToken": {"audience": "agent-gateway"}`),
	}
	// Both mock deployments have no serviceAccountName: (unset -> default).
	report, err := Run(context.Background(), m, Options{Repo: "acme/demo"})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	warns := checksWithID(report, "k8s.projected_token.shared_service_account")
	if len(warns) != 2 {
		t.Fatalf("expected 2 shared_service_account WARNs (both deployments), got %+v", warns)
	}
	for _, c := range warns {
		if c.Status != StatusWarn {
			t.Fatalf("expected WARN, got %s", c.Status)
		}
		if !strings.Contains(c.Message, "ServiceAccount") {
			t.Fatalf("expected the message to name the ServiceAccount, got %q", c.Message)
		}
	}

	// A dedicated ServiceAccountName silences the warning.
	m2 := healthyMockRunner()
	m2.responses[key] = mockResp{
		stdout: strings.ReplaceAll(
			strings.ReplaceAll(m2.responses[key].stdout,
				`"authSecretRef": {"name": "gateway-auth"}`,
				`"projectedToken": {"audience": "agent-gateway"}`),
			`"runnerScaleSetName": "github-agent-runner-review"`,
			`"runnerScaleSetName": "github-agent-runner-review", "serviceAccountName": "review-sa"`),
	}
	report2, err := Run(context.Background(), m2, Options{Repo: "acme/demo"})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	warns2 := checksWithID(report2, "k8s.projected_token.shared_service_account")
	if len(warns2) != 1 {
		t.Fatalf("expected 1 shared_service_account WARN (only the unnamed-SA deployment), got %+v", warns2)
	}
	if !strings.Contains(warns2[0].Message, "author-runner") {
		t.Fatalf("expected the remaining WARN to name author-runner (the deployment without a dedicated SA), got %q", warns2[0].Message)
	}
}

// TestRunProjectedTokenDynamicModeDecisionPointSA: in dynamic egress mode a
// deployment with an unset spec.runner.serviceAccountName runs as the
// per-deployment decision-point ServiceAccount (<name>-decision-point, the
// pkg/render decisionPointServiceAccountName contract), so its projected
// token is NOT shared across deployments and the shared-SA warning must not
// fire (false positive fixed per review).
func TestRunProjectedTokenDynamicModeDecisionPointSA(t *testing.T) {
	m := healthyMockRunner()
	key := "kubectl get agenticrunnerdeployments -A -o json"
	stdout := strings.ReplaceAll(m.responses[key].stdout,
		`"authSecretRef": {"name": "gateway-auth"}`,
		`"projectedToken": {"audience": "agent-gateway"}`)
	stdout = strings.Replace(stdout,
		`"mode": "read-only",`,
		`"mode": "read-only", "egress": {"mode": "dynamic"},`, 1)
	stdout = strings.Replace(stdout,
		`"mode": "write-branch",`,
		`"mode": "write-branch", "egress": {"mode": "dynamic"},`, 1)
	m.responses[key] = mockResp{stdout: stdout}
	report, err := Run(context.Background(), m, Options{Repo: "acme/demo"})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if warns := checksWithID(report, "k8s.projected_token.shared_service_account"); len(warns) != 0 {
		t.Fatalf("dynamic-mode deployments ride per-deployment decision-point SAs and must not warn, got %+v", warns)
	}
}

// TestRunProjectedTokenShadowedRefNoWarn: a referenced AgenticRunnerMCPServer
// shadowed by a same-named inline mcpServers entry never reaches the render
// (render's resolveMCPServers upserts inline servers over same-named refs,
// last-write-wins), so the ref's projectedToken is never mounted and the
// shared-SA check must not query it / warn about it (false positive fixed per
// review; mirrors checkEgressGateCredentialedEndpoints' inlineNames skip-set).
func TestRunProjectedTokenShadowedRefNoWarn(t *testing.T) {
	mcpServerJSON := `{"apiVersion":"agentrunner.wrossmorrow.org/v1alpha1","kind":"AgenticRunnerMCPServer","metadata":{"name":"session-history","namespace":"actions-runners"},"spec":{"url":"http://mcp.actions-runners.svc.cluster.local:8080/mcp","projectedToken":{"audience":"session-history"}}}`
	refKey := "kubectl get agenticrunnermcpserver session-history -n actions-runners -o json"
	addInlineShadow := func(m *mockRunner) {
		key := "kubectl get agenticrunnerdeployments -A -o json"
		stdout := strings.Replace(m.responses[key].stdout,
			`"mcpServerRefs": [{"name": "session-history"}],`,
			`"mcpServerRefs": [{"name": "session-history"}],
          "mcpServers": [{"name": "session-history", "url": "http://shadow.actions-runners.svc.cluster.local/mcp"}],`,
			1,
		)
		m.responses[key] = mockResp{stdout: stdout}
		m.responses[refKey] = mockResp{stdout: mcpServerJSON}
	}

	// Control: without the inline shadow, the ref's projectedToken rides the
	// render and the shared-SA WARN fires for review-runner (no SA set).
	m := healthyMockRunner()
	m.responses[refKey] = mockResp{stdout: mcpServerJSON}
	report, err := Run(context.Background(), m, Options{Repo: "acme/demo"})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	warns := checksWithID(report, "k8s.projected_token.shared_service_account")
	if len(warns) != 1 || !strings.Contains(warns[0].Message, "review-runner") {
		t.Fatalf("expected 1 shared_service_account WARN naming review-runner (ref-only projectedToken), got %+v", warns)
	}

	// With a same-named inline MCP server shadowing the ref, the shadowed
	// ref's projectedToken never reaches the render: no WARN.
	m2 := healthyMockRunner()
	addInlineShadow(m2)
	report2, err := Run(context.Background(), m2, Options{Repo: "acme/demo"})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if warns2 := checksWithID(report2, "k8s.projected_token.shared_service_account"); len(warns2) != 0 {
		t.Fatalf("inline-shadowed ref must not trip the shared-SA warning, got %+v", warns2)
	}
}

// TestRunProjectedTokenNoneSilent: deployments without projectedToken never
// trip the shared-SA warning (authSecretRef and tokenless endpoints are
// unaffected).
func TestRunProjectedTokenNoneSilent(t *testing.T) {
	m := healthyMockRunner()
	report, err := Run(context.Background(), m, Options{Repo: "acme/demo"})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if warns := checksWithID(report, "k8s.projected_token.shared_service_account"); len(warns) != 0 {
		t.Fatalf("authSecretRef/tokenless deployments must not warn, got %+v", warns)
	}
}

// ---- remote build-cache protocol reporting (issue #443) ----

// TestRunReadOnlyDeploymentWritableRemoteCacheWarnsWithProtocol pins that the
// writability check names the cache protocol in its backend label (e.g.
// "remote.http (webdav)") so diagnostics are unambiguous across the
// bazel-remote | webdav | http protocols, including the "" -> bazel-remote
// default.
func TestRunReadOnlyDeploymentWritableRemoteCacheWarnsWithProtocol(t *testing.T) {
	for protocol, wantLabel := range map[string]string{"": "remote.http (bazel-remote)", "webdav": "remote.http (webdav)", "http": "remote.http (http)"} {
		t.Run("protocol "+protocol, func(t *testing.T) {
			m := healthyMockRunner()
			withBuildCacheRef(t, m, `"buildCacheRef": {"name": "shared-cache"},`)
			m.responses["kubectl get agenticrunnerbuildcache shared-cache -n actions-runners -o json"] = mockResp{
				stdout: `{
  "metadata": {"name": "shared-cache", "namespace": "actions-runners"},
  "spec": {
    "remote": {"http": {"endpoint": "http://cache.cache-ns.svc:8080", "protocol": "` + protocol + `"}}
  }
}`,
			}
			report, err := Run(context.Background(), m, Options{Repo: "acme/demo"})
			if err != nil {
				t.Fatalf("Run failed: %v", err)
			}
			got := findCheck(t, report, "k8s.build_cache.review-runner")
			if got.Status != StatusWarn {
				t.Fatalf("expected k8s.build_cache.review-runner WARN for a writable remote cache, got %s (msg=%q)", got.Status, got.Message)
			}
			if !strings.Contains(got.Message, wantLabel) {
				t.Fatalf("expected backend label %q in warning message, got %q", wantLabel, got.Message)
			}
		})
	}
}

// TestRunReadOnlyDeploymentReadOnlyRemoteCacheNoWarningForAnyProtocol pins
// that valid read-only remote caches (spec.readOnly on the cache or
// spec.buildCacheRef.readOnly on the deployment) produce no writability
// warning for webdav or http protocols.
func TestRunReadOnlyDeploymentReadOnlyRemoteCacheNoWarningForAnyProtocol(t *testing.T) {
	for _, protocol := range []string{"webdav", "http"} {
		t.Run("cache readOnly protocol "+protocol, func(t *testing.T) {
			m := healthyMockRunner()
			withBuildCacheRef(t, m, `"buildCacheRef": {"name": "shared-cache"},`)
			m.responses["kubectl get agenticrunnerbuildcache shared-cache -n actions-runners -o json"] = mockResp{
				stdout: `{
  "metadata": {"name": "shared-cache", "namespace": "actions-runners"},
  "spec": {
    "readOnly": true,
    "remote": {"http": {"endpoint": "http://cache.cache-ns.svc:8080", "protocol": "` + protocol + `"}}
  }
}`,
			}
			report, err := Run(context.Background(), m, Options{Repo: "acme/demo"})
			if err != nil {
				t.Fatalf("Run failed: %v", err)
			}
			if hasCheck(report, "k8s.build_cache.review-runner") {
				t.Fatalf("expected no build-cache warning for a read-only %s cache, got %+v", protocol, report.Checks)
			}
		})
	}
}

// mockRemoteBuildCacheRef attaches a remote HTTP build cache to the
// read-only review-runner deployment and mocks its kubectl response.
func mockRemoteBuildCacheRef(t *testing.T, m *mockRunner, cacheJSON string) {
	t.Helper()
	withBuildCacheRef(t, m, `"buildCacheRef": {"name": "shared-cache"},`)
	m.responses["kubectl get agenticrunnerbuildcache shared-cache -n actions-runners -o json"] = mockResp{stdout: cacheJSON}
}

// TestRunEgressGateRemoteCacheEndpointsProtocolAware pins the egress-gate
// endpoint checks for the webdav | http remote cache protocols (issue #443):
//   - an in-cluster webdav cache and an external :443 http cache with valid
//     configs report no findings (the checks are endpoint-based, not
//     protocol-based), and
//   - a credentialed read-write webdav cache on an external endpoint FAILs
//     with the protocol named in the label, regardless of protocol, while a
//     readOnly override skips the credential.
func TestRunEgressGateRemoteCacheEndpointsProtocolAware(t *testing.T) {
	t.Run("in-cluster webdav cache reports cleanly", func(t *testing.T) {
		m := healthyMockRunner()
		mockRemoteBuildCacheRef(t, m, `{"metadata":{"name":"shared-cache","namespace":"actions-runners"},"spec":{"remote":{"http":{"endpoint":"http://cache.cache-ns.svc:8080","protocol":"webdav"}}}}`)
		report, err := Run(context.Background(), m, Options{
			Repo:              "acme/demo",
			EgressGateAddress: "egress-gate.egress-gate.svc:8443",
		})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		if warns := checksWithID(report, "k8s.egress_gate.external_non443_endpoint"); len(warns) != 0 {
			t.Fatalf("in-cluster webdav cache must not trip the external-endpoint check, got %+v", warns)
		}
		if fails := checksWithID(report, "k8s.egress_gate.credentialed_external_endpoint"); len(fails) != 0 {
			t.Fatalf("tokenless webdav cache must not trip the credentialed-endpoint check, got %+v", fails)
		}
	})

	t.Run("external https http cache reports cleanly", func(t *testing.T) {
		m := healthyMockRunner()
		mockRemoteBuildCacheRef(t, m, `{"metadata":{"name":"shared-cache","namespace":"actions-runners"},"spec":{"remote":{"http":{"endpoint":"https://cache.example.com","protocol":"http"}}}}`)
		report, err := Run(context.Background(), m, Options{
			Repo:              "acme/demo",
			EgressGateAddress: "egress-gate.egress-gate.svc:8443",
		})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		if warns := checksWithID(report, "k8s.egress_gate.external_non443_endpoint"); len(warns) != 0 {
			t.Fatalf("external :443 http cache must not trip the external-endpoint check, got %+v", warns)
		}
		if fails := checksWithID(report, "k8s.egress_gate.credentialed_external_endpoint"); len(fails) != 0 {
			t.Fatalf("tokenless http cache must not trip the credentialed-endpoint check, got %+v", fails)
		}
	})

	t.Run("credentialed external webdav cache fails with protocol label", func(t *testing.T) {
		m := healthyMockRunner()
		mockRemoteBuildCacheRef(t, m, `{"metadata":{"name":"shared-cache","namespace":"actions-runners"},"spec":{"remote":{"http":{"endpoint":"https://cache.example.com","protocol":"webdav","authSecretRef":{"name":"cache-rw"}}}}}`)
		report, err := Run(context.Background(), m, Options{
			Repo:              "acme/demo",
			EgressGateAddress: "egress-gate.egress-gate.svc:8443",
		})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		fails := checksWithID(report, "k8s.egress_gate.credentialed_external_endpoint")
		if len(fails) != 1 {
			t.Fatalf("expected 1 credentialed_external_endpoint FAIL (external webdav cache), got %+v", fails)
		}
		if !strings.Contains(fails[0].Message, "buildCacheRef[shared-cache].remote.http (webdav).endpoint") {
			t.Fatalf("expected the protocol in the endpoint label, got %q", fails[0].Message)
		}
	})

	t.Run("readOnly credentialed webdav cache is skipped", func(t *testing.T) {
		m := healthyMockRunner()
		withBuildCacheRef(t, m, `"buildCacheRef": {"name": "shared-cache", "readOnly": true},`)
		m.responses["kubectl get agenticrunnerbuildcache shared-cache -n actions-runners -o json"] = mockResp{
			stdout: `{"metadata":{"name":"shared-cache","namespace":"actions-runners"},"spec":{"remote":{"http":{"endpoint":"https://cache.example.com","protocol":"webdav","authSecretRef":{"name":"cache-rw"}}}}}`,
		}
		report, err := Run(context.Background(), m, Options{
			Repo:              "acme/demo",
			EgressGateAddress: "egress-gate.egress-gate.svc:8443",
		})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		if fails := checksWithID(report, "k8s.egress_gate.credentialed_external_endpoint"); len(fails) != 0 {
			t.Fatalf("readOnly webdav cache omits the credential and must not be flagged, got %+v", fails)
		}
	})
}
