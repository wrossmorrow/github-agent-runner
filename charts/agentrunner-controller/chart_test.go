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
