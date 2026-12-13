package doctor

// EGR-15b (issue #352): doctor checks for the broker rewiring. The checks
// must stay silent for broker-off deployments (their render keeps the legacy
// gh-token mount byte-identically) and FAIL on stale broker-on renders.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// brokerMockRunner returns the healthy fixture with the review-runner
// deployment opted into the broker, plus a broker-on AutoscalingRunnerSet.
// staleARS=true flips the ARS to the legacy shape (agent still mounts
// gh-token, no AGENTRUNNER_GH_BROKER_URL, github-auth without GH_BROKER_MODE).
func brokerMockRunner(t *testing.T, optsGitHubBroker bool, staleARS bool) *mockRunner {
	t.Helper()
	m := healthyMockRunner()

	// Opt the review-runner deployment into the broker via spec.agent.githubBroker.
	depsKey := "kubectl get agenticrunnerdeployments -A -o json"
	var deps map[string]any
	if err := json.Unmarshal([]byte(m.responses[depsKey].stdout), &deps); err != nil {
		t.Fatal(err)
	}
	items := deps["items"].([]any)
	first := items[0].(map[string]any)
	agent := first["spec"].(map[string]any)["agent"].(map[string]any)
	if optsGitHubBroker {
		agent["githubBroker"] = true
	} else {
		agent["githubBroker"] = false
	}
	out, err := json.Marshal(deps)
	if err != nil {
		t.Fatal(err)
	}
	m.responses[depsKey] = mockResp{stdout: string(out)}

	agentMounts := `[{"name": "work", "mountPath": "/home/runner/_work"}, {"name": "gh-token", "mountPath": "/tokens", "readOnly": true}]`
	agentEnv := `[]`
	if !staleARS {
		agentMounts = `[{"name": "work", "mountPath": "/home/runner/_work"}]`
		agentEnv = `[{"name": "AGENTRUNNER_GH_BROKER_URL", "value": "http://127.0.0.1:8585"}]`
	}
	ghAuthEnv := `[{"name": "GITHUB_REPO_NAME", "value": "acme/demo"}]`
	if !staleARS {
		ghAuthEnv = `[{"name": "GITHUB_REPO_NAME", "value": "acme/demo"}, {"name": "GH_BROKER_MODE", "value": "read-only"}]`
	}
	ars := `{
  "metadata": {"name": "github-agent-runner-review", "namespace": "actions-runners"},
  "spec": {
    "template": {
      "spec": {
        "initContainers": [
          {"name": "agent", "image": "toolchain:1", "volumeMounts": ` + agentMounts + `, "env": ` + agentEnv + `},
          {"name": "github-auth", "image": "github-auth:1", "volumeMounts": [{"name": "gh-token", "mountPath": "/tokens"}], "env": ` + ghAuthEnv + `}
        ],
        "containers": [
          {"name": "runner", "image": "runner:1"}
        ]
      }
    }
  }
}`
	m.responses["kubectl get autoscalingrunnersets github-agent-runner-review -n actions-runners -o json"] = mockResp{stdout: ars}
	return m
}

func TestGHBrokerDoctorPass(t *testing.T) {
	m := brokerMockRunner(t, true, false)
	report, err := Run(context.Background(), m, Options{EgressStrictPrivateBlock: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	check := findCheck(t, report, "k8s.gh_broker.review-runner")
	if check.Status != StatusPass {
		t.Fatalf("expected PASS, got %s: %s", check.Status, check.Message)
	}
}

func TestGHBrokerDoctorFailsStaleRender(t *testing.T) {
	m := brokerMockRunner(t, true, true)
	report, err := Run(context.Background(), m, Options{EgressStrictPrivateBlock: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	check := findCheck(t, report, "k8s.gh_broker.review-runner")
	if check.Status != StatusFail {
		t.Fatalf("expected FAIL, got %s: %s", check.Status, check.Message)
	}
	for _, want := range []string{"gh-token", "AGENTRUNNER_GH_BROKER_URL", "GH_BROKER_MODE"} {
		if !strings.Contains(check.Message, want) {
			t.Errorf("FAIL message missing %q: %s", want, check.Message)
		}
	}
}

func TestGHBrokerDoctorMirrorFlag(t *testing.T) {
	// No deployment opts in via the CRD field, but the mirror flag is set:
	// every matching deployment gets verified.
	m := brokerMockRunner(t, false, true)
	report, err := Run(context.Background(), m, Options{EgressStrictPrivateBlock: true, GitHubBroker: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	check := findCheck(t, report, "k8s.gh_broker.review-runner")
	if check.Status != StatusFail {
		t.Fatalf("expected FAIL under mirror flag, got %s: %s", check.Status, check.Message)
	}
}

func TestGHBrokerDoctorSilentWhenBrokerOff(t *testing.T) {
	// Broker fully off (CRD field false/absent + no mirror flag): no broker
	// checks are emitted at all, and the legacy shape is never judged.
	m := brokerMockRunner(t, false, true)
	report, err := Run(context.Background(), m, Options{EgressStrictPrivateBlock: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, c := range report.Checks {
		if strings.HasPrefix(c.ID, "k8s.gh_broker.") {
			t.Fatalf("unexpected broker check emitted with broker off: %+v", c)
		}
	}
	if report.Summary.Fail != 0 || report.Summary.Warn != 0 {
		t.Fatalf("broker-off fixture should stay healthy, got fail=%d warn=%d", report.Summary.Fail, report.Summary.Warn)
	}
}

func TestGHBrokerDoctorFailsOrgLevelURL(t *testing.T) {
	m := brokerMockRunner(t, true, false)
	// Rewrite the deployment's githubConfigUrl to org level.
	depsKey := "kubectl get agenticrunnerdeployments -A -o json"
	var deps map[string]any
	if err := json.Unmarshal([]byte(m.responses[depsKey].stdout), &deps); err != nil {
		t.Fatal(err)
	}
	items := deps["items"].([]any)
	first := items[0].(map[string]any)
	first["spec"].(map[string]any)["runner"].(map[string]any)["githubConfigUrl"] = "https://github.com/acme"
	out, _ := json.Marshal(deps)
	m.responses[depsKey] = mockResp{stdout: string(out)}

	report, err := Run(context.Background(), m, Options{EgressStrictPrivateBlock: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	check := findCheck(t, report, "k8s.gh_broker.review-runner")
	if check.Status != StatusFail || !strings.Contains(check.Message, "githubConfigUrl") {
		t.Fatalf("expected repo-level URL FAIL, got %s: %s", check.Status, check.Message)
	}
}

func TestGHBrokerDoctorModeMismatchFails(t *testing.T) {
	// Deployment asks for the release broker (spec.agent.githubBrokerMode),
	// but the live ARS still carries read-only: stale render, FAIL with
	// found vs expected.
	m := brokerMockRunner(t, true, false)
	depsKey := "kubectl get agenticrunnerdeployments -A -o json"
	var deps map[string]any
	if err := json.Unmarshal([]byte(m.responses[depsKey].stdout), &deps); err != nil {
		t.Fatal(err)
	}
	agent := deps["items"].([]any)[0].(map[string]any)["spec"].(map[string]any)["agent"].(map[string]any)
	agent["githubBrokerMode"] = "release"
	out, err := json.Marshal(deps)
	if err != nil {
		t.Fatal(err)
	}
	m.responses[depsKey] = mockResp{stdout: string(out)}

	report, err := Run(context.Background(), m, Options{EgressStrictPrivateBlock: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	check := findCheck(t, report, "k8s.gh_broker.review-runner")
	if check.Status != StatusFail {
		t.Fatalf("expected FAIL for stale GH_BROKER_MODE, got %s: %s", check.Status, check.Message)
	}
	for _, want := range []string{"read-only", "release"} {
		if !strings.Contains(check.Message, want) {
			t.Errorf("FAIL message missing %q: %s", want, check.Message)
		}
	}
}

func TestGHBrokerDoctorModeMatchReleasePasses(t *testing.T) {
	// Deployment and live ARS both carry release: PASS.
	m := brokerMockRunner(t, true, false)
	depsKey := "kubectl get agenticrunnerdeployments -A -o json"
	var deps map[string]any
	if err := json.Unmarshal([]byte(m.responses[depsKey].stdout), &deps); err != nil {
		t.Fatal(err)
	}
	agent := deps["items"].([]any)[0].(map[string]any)["spec"].(map[string]any)["agent"].(map[string]any)
	agent["githubBrokerMode"] = "release"
	out, err := json.Marshal(deps)
	if err != nil {
		t.Fatal(err)
	}
	m.responses[depsKey] = mockResp{stdout: string(out)}

	arsKey := "kubectl get autoscalingrunnersets github-agent-runner-review -n actions-runners -o json"
	ars := m.responses[arsKey].stdout
	ars = strings.Replace(ars,
		`{"name": "GH_BROKER_MODE", "value": "read-only"}`,
		`{"name": "GH_BROKER_MODE", "value": "release"}`, 1)
	if ars == m.responses[arsKey].stdout {
		t.Fatal("failed to rewrite the mock ARS GH_BROKER_MODE")
	}
	m.responses[arsKey] = mockResp{stdout: ars}

	report, err := Run(context.Background(), m, Options{EgressStrictPrivateBlock: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	check := findCheck(t, report, "k8s.gh_broker.review-runner")
	if check.Status != StatusPass {
		t.Fatalf("expected PASS for matching release mode, got %s: %s", check.Status, check.Message)
	}
}
