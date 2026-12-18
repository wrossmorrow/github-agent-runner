package doctor

// Issue #420: doctor checks for spec.agent.githubAppRef references. The
// checks must stay silent for deployments using the legacy inline githubApp*
// fields, FAIL on missing/invalid/mis-intented referenced
// AgenticRunnerGitHubApps and unhealthy status.phase values, and WARN on
// drift-only phases (OverPrivileged, never-verified Pending).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

const githubAppCRKey = "kubectl get agenticrunnergithubapps team-reviewer-app -n actions-runners -o json"

// githubAppMockRunner returns the healthy fixture with the review-runner
// deployment (read-only mode) switched from inline githubApp* fields to
// spec.agent.githubAppRef: team-reviewer-app.
func githubAppMockRunner(t *testing.T, crJSON string) *mockRunner {
	t.Helper()
	return githubAppMockRunnerFor(t, "review-runner", "team-reviewer-app", crJSON)
}

func githubAppMockRunnerFor(t *testing.T, depName, appName, crJSON string) *mockRunner {
	t.Helper()
	m := healthyMockRunner()

	depsKey := "kubectl get agenticrunnerdeployments -A -o json"
	var deps map[string]any
	if err := json.Unmarshal([]byte(m.responses[depsKey].stdout), &deps); err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, raw := range deps["items"].([]any) {
		item := raw.(map[string]any)
		meta := item["metadata"].(map[string]any)
		if meta["name"] != depName {
			continue
		}
		found = true
		agent := item["spec"].(map[string]any)["agent"].(map[string]any)
		delete(agent, "githubAppId")
		delete(agent, "githubAppSecretRef")
		agent["githubAppRef"] = map[string]any{"name": appName}
	}
	if !found {
		t.Fatalf("deployment %q not found in fixture", depName)
	}
	out, err := json.Marshal(deps)
	if err != nil {
		t.Fatal(err)
	}
	m.responses[depsKey] = mockResp{stdout: string(out)}
	m.responses[githubAppCRKey] = mockResp{stdout: crJSON}
	return m
}

func validGitHubAppCRJSON(phase, intent string, extraStatus string) string {
	status := fmt.Sprintf(`"status": {"phase": %q, "slug": "team-reviewer-app"}`, phase)
	if extraStatus != "" {
		status = `"status": {` + extraStatus + `}`
	}
	return fmt.Sprintf(`{
  "metadata": {"name": "team-reviewer-app", "namespace": "actions-runners"},
  "spec": {
    "intent": %q,
    "appId": "111111",
    "installationId": "222222",
    "privateKeySecretRef": {"name": "team-reviewer-app-pem"}
  },
  %s
}`, intent, status)
}

func runDoctorWithGitHubApp(t *testing.T, m *mockRunner) *Report {
	t.Helper()
	report, err := Run(context.Background(), m, Options{EgressStrictPrivateBlock: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return report
}

func TestDoctorGitHubAppMissingCR(t *testing.T) {
	m := githubAppMockRunner(t, "")
	m.responses[githubAppCRKey] = mockResp{
		stderr: "Error from server (NotFound): agenticrunnergithubapps.agentrunner.wrossmorrow.org \"team-reviewer-app\" not found",
		err:    errors.New("exit status 1"),
	}
	report := runDoctorWithGitHubApp(t, m)
	check := findCheck(t, report, "k8s.githubapp.review-runner")
	if check.Status != StatusFail {
		t.Fatalf("expected FAIL, got %s: %s", check.Status, check.Message)
	}
	if !strings.Contains(check.Message, "team-reviewer-app") {
		t.Fatalf("expected message to name the missing CR, got %q", check.Message)
	}
}

func TestDoctorGitHubAppInvalidCR(t *testing.T) {
	// Valid CR except for a missing spec.privateKeySecretRef and an unknown
	// intent: both are CR-level Validate() failures.
	bad := `{
  "metadata": {"name": "team-reviewer-app", "namespace": "actions-runners"},
  "spec": {"intent": "wizard", "appId": "111111", "installationId": "222222"}
}`
	m := githubAppMockRunner(t, bad)
	report := runDoctorWithGitHubApp(t, m)
	check := findCheck(t, report, "k8s.githubapp.review-runner")
	if check.Status != StatusFail {
		t.Fatalf("expected FAIL, got %s: %s", check.Status, check.Message)
	}
	for _, want := range []string{"privateKeySecretRef", "intent"} {
		if !strings.Contains(check.Message, want) {
			t.Fatalf("expected validation message to mention %q, got %q", want, check.Message)
		}
	}
}

func TestDoctorGitHubAppIntentModeMismatch(t *testing.T) {
	// review-runner is read-only; an author-intent App requires write
	// permissions the deployment could never honor (render's matrix).
	m := githubAppMockRunner(t, validGitHubAppCRJSON("Ready", "author", ""))
	report := runDoctorWithGitHubApp(t, m)
	check := findCheck(t, report, "k8s.githubapp.review-runner")
	if check.Status != StatusFail {
		t.Fatalf("expected FAIL, got %s: %s", check.Status, check.Message)
	}
	if !strings.Contains(check.Message, "author") || !strings.Contains(check.Message, "read-only") {
		t.Fatalf("expected mismatch message to name intent and mode, got %q", check.Message)
	}

	// The same App intented for a write-branch deployment is the other side
	// of the matrix: review intent on the author-runner must FAIL too.
	m2 := healthyMockRunner()
	depsKey := "kubectl get agenticrunnerdeployments -A -o json"
	var deps map[string]any
	if err := json.Unmarshal([]byte(m2.responses[depsKey].stdout), &deps); err != nil {
		t.Fatal(err)
	}
	for _, raw := range deps["items"].([]any) {
		item := raw.(map[string]any)
		if item["metadata"].(map[string]any)["name"] != "author-runner" {
			continue
		}
		agent := item["spec"].(map[string]any)["agent"].(map[string]any)
		delete(agent, "githubAppId")
		delete(agent, "githubAppSecretRef")
		agent["githubAppRef"] = map[string]any{"name": "read-only-app"}
	}
	out, err := json.Marshal(deps)
	if err != nil {
		t.Fatal(err)
	}
	m2.responses[depsKey] = mockResp{stdout: string(out)}
	m2.responses["kubectl get agenticrunnergithubapps read-only-app -n actions-runners -o json"] = mockResp{
		stdout: `{"metadata": {"name": "read-only-app", "namespace": "actions-runners"}, "spec": {"intent": "review", "appId": "222222", "installationId": "333333", "privateKeySecretRef": {"name": "read-only-app-pem"}}}`,
	}
	report2 := runDoctorWithGitHubApp(t, m2)
	check2 := findCheck(t, report2, "k8s.githubapp.author-runner")
	if check2.Status != StatusFail {
		t.Fatalf("expected FAIL for review intent on write-branch deployment, got %s: %s", check2.Status, check2.Message)
	}
	if !strings.Contains(check2.Message, "review") {
		t.Fatalf("expected mismatch message to name the review intent, got %q", check2.Message)
	}
}

func TestDoctorGitHubAppStatusPhaseMapping(t *testing.T) {
	tests := []struct {
		name        string
		phase       string
		extraStatus string
		want        Status
		verify      bool
	}{
		{"Error phase fails", "Error", "", StatusFail, false},
		{"Suspended phase fails", "Suspended", "", StatusFail, false},
		{"UnderPrivileged phase fails", "UnderPrivileged", "", StatusFail, false},
		{"OverPrivileged phase warns", "OverPrivileged", "", StatusWarn, false},
		{
			"never-verified Pending with verify enabled warns",
			"Pending",
			`"phase": "Pending"`,
			StatusWarn,
			true,
		},
		{
			"Pending with verify enabled and lastVerifiedAt passes",
			"Pending",
			`"phase": "Pending", "lastVerifiedAt": "2025-06-01T00:00:00Z"`,
			StatusPass,
			true,
		},
		{
			"never-verified Pending without verify enabled passes",
			"Pending",
			`"phase": "Pending"`,
			StatusPass,
			false,
		},
		{"Ready phase passes", "Ready", "", StatusPass, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cr := validGitHubAppCRJSON(tc.phase, "review", tc.extraStatus)
			if tc.verify {
				var doc map[string]any
				if err := json.Unmarshal([]byte(cr), &doc); err != nil {
					t.Fatal(err)
				}
				spec := doc["spec"].(map[string]any)
				spec["verify"] = map[string]any{"enabled": true}
				out, err := json.Marshal(doc)
				if err != nil {
					t.Fatal(err)
				}
				cr = string(out)
			}
			m := githubAppMockRunner(t, cr)
			report := runDoctorWithGitHubApp(t, m)
			check := findCheck(t, report, "k8s.githubapp.review-runner")
			if check.Status != tc.want {
				t.Fatalf("phase %q (extra=%q): expected %s, got %s: %s", tc.phase, tc.extraStatus, tc.want, check.Status, check.Message)
			}
		})
	}
}

func TestDoctorGitHubAppUnsetPhasePasses(t *testing.T) {
	cr := `{
  "metadata": {"name": "team-reviewer-app", "namespace": "actions-runners"},
  "spec": {"intent": "review", "appId": "111111", "installationId": "222222", "privateKeySecretRef": {"name": "team-reviewer-app-pem"}}
}`
	m := githubAppMockRunner(t, cr)
	report := runDoctorWithGitHubApp(t, m)
	check := findCheck(t, report, "k8s.githubapp.review-runner")
	if check.Status != StatusPass {
		t.Fatalf("expected PASS for unset phase, got %s: %s", check.Status, check.Message)
	}
}

func TestDoctorGitHubAppNoRefsNoChecks(t *testing.T) {
	// Regression guard: inline githubApp* deployments (the healthy fixture)
	// must produce no k8s.githubapp.* checks at all.
	m := healthyMockRunner()
	report := runDoctorWithGitHubApp(t, m)
	for _, c := range report.Checks {
		if len(c.ID) >= len("k8s.githubapp.") && c.ID[:len("k8s.githubapp.")] == "k8s.githubapp." {
			t.Fatalf("unexpected check %q for inline-field deployments", c.ID)
		}
	}
}
