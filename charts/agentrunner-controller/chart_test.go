// Structural tests for the agentrunner-controller Helm chart (issue #365).
//
// Minimal guard following the egress-gate chart_test pattern: the chart
// identity plus the rendered PodSpec must set enableServiceLinks: false so
// the kubelet does not inject <SVC>_SERVICE_HOST/PORT env vars for every
// Service in the controller's namespace (namespace-recon surface and a
// collision hazard with CLI tools that read same-named env vars).
package agentrunnercontroller

import (
	"bytes"
	"os/exec"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

const chartDir = "."

// renderedManagerArgs extracts the manager container's args from the
// rendered Deployment (issue #419 githubAppCheckImage defaulting tests).
func renderedManagerArgs(t *testing.T, helmArgs ...string) []string {
	t.Helper()
	args := []string{"template", "test-release", chartDir, "--namespace", "agentrunner-system"}
	out := runHelm(t, append(args, helmArgs...)...)
	var dep map[string]any
	for _, chunk := range strings.Split(out, "\n---") {
		if !strings.Contains(chunk, "kind: Deployment") {
			continue
		}
		if err := yaml.Unmarshal([]byte(chunk), &dep); err != nil || dep["kind"] != "Deployment" {
			continue
		}
		break
	}
	if dep == nil {
		t.Fatalf("no rendered Deployment found:\n%s", out)
	}
	podSpec := dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	containers := podSpec["containers"].([]any)
	manager, _ := containers[0].(map[string]any)
	rawArgs, _ := manager["args"].([]any)
	var out2 []string
	for _, a := range rawArgs {
		s, _ := a.(string)
		out2 = append(out2, s)
	}
	return out2
}

// TestGitHubAppCheckImageDefaulting validates the issue #419 chart value:
// controller.githubAppCheckImage defaults to controller.githubAuthImage when
// unset (the github-auth image bakes in /usr/local/bin/github-app-check), and
// an explicit value wins.
func TestGitHubAppCheckImageDefaulting(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}

	// Default: falls back to githubAuthImage.
	defaultAuthImage := ""
	for _, a := range renderedManagerArgs(t) {
		if strings.HasPrefix(a, "--github-auth-image=") {
			defaultAuthImage = strings.TrimPrefix(a, "--github-auth-image=")
		}
	}
	if defaultAuthImage == "" {
		t.Fatal("rendered Deployment lacks --github-auth-image")
	}
	found := false
	for _, a := range renderedManagerArgs(t) {
		if a == "--github-app-check-image="+defaultAuthImage {
			found = true
		}
	}
	if !found {
		t.Errorf("--github-app-check-image must default to the githubAuthImage value %q; args: %v", defaultAuthImage, renderedManagerArgs(t))
	}

	// Explicit value wins.
	var dep map[string]any
	out := runHelm(t, "template", "test-release", chartDir, "--namespace", "agentrunner-system",
		"--set", "controller.githubAppCheckImage=registry.example/app-check:v2")
	for _, chunk := range strings.Split(out, "\n---") {
		if !strings.Contains(chunk, "kind: Deployment") {
			continue
		}
		if err := yaml.Unmarshal([]byte(chunk), &dep); err != nil || dep["kind"] != "Deployment" {
			continue
		}
		break
	}
	if dep == nil {
		t.Fatalf("no rendered Deployment found:\n%s", out)
	}
	podSpec := dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	containers := podSpec["containers"].([]any)
	manager, _ := containers[0].(map[string]any)
	rawArgs, _ := manager["args"].([]any)
	foundOverride := false
	for _, a := range rawArgs {
		s, _ := a.(string)
		if s == "--github-app-check-image=registry.example/app-check:v2" {
			foundOverride = true
		}
	}
	if !foundOverride {
		t.Errorf("explicit controller.githubAppCheckImage must override the default; args: %v", rawArgs)
	}
}

// helmPresent reports whether the helm binary is available.
func helmPresent() bool {
	_, err := exec.LookPath("helm")
	return err == nil
}

func runHelm(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command("helm", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("helm %s: %v\n%s", strings.Join(args, " "), err, stderr.String())
	}
	return stdout.String()
}

func TestDeploymentTemplateHardening(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	out := runHelm(t, "template", "test-release", chartDir, "--namespace", "agentrunner-system")
	if !strings.Contains(out, "enableServiceLinks: false") {
		t.Errorf("rendered Deployment must set enableServiceLinks: false at the PodSpec level")
	}
}

// TestRenderedDeploymentEnableServiceLinks unmarshals the rendered Deployment
// and asserts the PodSpec-level flag (not merely a substring in the output).
func TestRenderedDeploymentEnableServiceLinks(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	out := runHelm(t, "template", "test-release", chartDir, "--namespace", "agentrunner-system")
	var dep map[string]any
	for _, chunk := range strings.Split(out, "\n---") {
		if !strings.Contains(chunk, "kind: Deployment") {
			continue
		}
		if err := yaml.Unmarshal([]byte(chunk), &dep); err != nil || dep["kind"] != "Deployment" {
			continue
		}
		break
	}
	if dep == nil {
		t.Fatalf("no rendered Deployment found:\n%s", out)
	}
	podSpec := dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	if podSpec["enableServiceLinks"] != false {
		t.Errorf("podSpec enableServiceLinks = %#v, want false (no namespace Service env injection)", podSpec["enableServiceLinks"])
	}
}
