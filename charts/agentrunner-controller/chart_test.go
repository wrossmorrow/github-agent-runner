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
	"reflect"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/wrossmorrow/github-agent-runner/pkg/render"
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

// renderedDocs splits `helm template` output into untyped documents.
func renderedDocs(t *testing.T, out string) []map[string]any {
	t.Helper()
	var docs []map[string]any
	for _, chunk := range strings.Split(out, "\n---") {
		if strings.TrimSpace(chunk) == "" {
			continue
		}
		var doc map[string]any
		if err := yaml.Unmarshal([]byte(chunk), &doc); err != nil || doc == nil {
			continue
		}
		docs = append(docs, doc)
	}
	return docs
}

func namedDoc(t *testing.T, docs []map[string]any, kind, name string) map[string]any {
	t.Helper()
	for _, doc := range docs {
		if doc["kind"] != kind {
			continue
		}
		meta, _ := doc["metadata"].(map[string]any)
		if meta != nil && meta["name"] == name {
			return doc
		}
	}
	t.Fatalf("no %s/%q in rendered chart output", kind, name)
	return nil
}

// TestRBACDelegatorInstall validates the issue #428 chart objects: the RBAC
// delegator ServiceAccount, the ClusterRole holding exactly the arc-manager
// rule set (render.ARCManagerRoleRules), the resourceNames-scoped impersonate
// grant for the controller ServiceAccount, and the matching
// --rbac-impersonate-as Deployment arg. Without them, applying the rendered
// arc-manager Role (secrets get/list) as the controller's own ServiceAccount is
// rejected by Kubernetes' RBAC privilege-escalation check and every reconcile
// fails with ApplyFailed.
func TestRBACDelegatorInstall(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	out := runHelm(t, "template", "test-release", chartDir, "--namespace", "agentrunner-system")
	docs := renderedDocs(t, out)

	const (
		delegator    = "test-release-agentrunner-controller-rbac-delegator"
		impersonator = "test-release-agentrunner-controller-rbac-impersonator"
	)
	if namedDoc(t, docs, "ServiceAccount", delegator) == nil {
		return
	}

	// Delegator ClusterRole rules == render.ARCManagerRoleRules().
	cr := namedDoc(t, docs, "ClusterRole", delegator)
	raw, err := yaml.Marshal(cr["rules"])
	if err != nil {
		t.Fatalf("marshal delegator ClusterRole rules: %v", err)
	}
	var rules []render.PolicyRule
	if err := yaml.Unmarshal(raw, &rules); err != nil {
		t.Fatalf("unmarshal delegator ClusterRole rules: %v", err)
	}
	if !reflect.DeepEqual(rules, render.ARCManagerRoleRules()) {
		t.Fatalf("delegator ClusterRole rules must equal render.ARCManagerRoleRules():\n chart:   %+v\n renderer: %+v",
			rules, render.ARCManagerRoleRules())
	}

	// Delegator ClusterRoleBinding binds that role to the delegator SA.
	binding := namedDoc(t, docs, "ClusterRoleBinding", delegator)
	roleRef, _ := binding["roleRef"].(map[string]any)
	if roleRef["name"] != delegator || roleRef["kind"] != "ClusterRole" {
		t.Fatalf("unexpected delegator ClusterRoleBinding roleRef: %#v", binding["roleRef"])
	}

	// Impersonate grant is a namespace-scoped Role (issue #433), bound by a
	// RoleBinding in the chart namespace, and resourceNames-scoped to the
	// delegator SA only.
	imp := namedDoc(t, docs, "Role", impersonator)
	if ns, _ := imp["metadata"].(map[string]any)["namespace"].(string); ns != "agentrunner-system" {
		t.Fatalf("impersonator Role must live in the chart namespace, got %q", ns)
	}
	impBinding := namedDoc(t, docs, "RoleBinding", impersonator)
	impRoleRef, _ := impBinding["roleRef"].(map[string]any)
	if impRoleRef["name"] != impersonator || impRoleRef["kind"] != "Role" {
		t.Fatalf("unexpected impersonator RoleBinding roleRef: %#v", impBinding["roleRef"])
	}
	rawImp, err := yaml.Marshal(imp["rules"])
	if err != nil {
		t.Fatalf("marshal impersonator rules: %v", err)
	}
	var impRules []struct {
		APIGroups     []string `json:"apiGroups"`
		Resources     []string `json:"resources"`
		ResourceNames []string `json:"resourceNames"`
		Verbs         []string `json:"verbs"`
	}
	if err := yaml.Unmarshal(rawImp, &impRules); err != nil {
		t.Fatalf("unmarshal impersonator rules: %v", err)
	}
	if len(impRules) != 1 || !reflect.DeepEqual(impRules[0].APIGroups, []string{""}) ||
		!reflect.DeepEqual(impRules[0].ResourceNames, []string{delegator}) ||
		!reflect.DeepEqual(impRules[0].Verbs, []string{"impersonate"}) {
		t.Fatalf("impersonate grant must be on the core-group (apiGroups [\"\"]) and scoped to exactly %q: %+v", delegator, impRules)
	}
	for _, doc := range docs {
		if doc["kind"] == "ClusterRole" {
			if meta, _ := doc["metadata"].(map[string]any); meta != nil && meta["name"] == impersonator {
				t.Error("the impersonator grant must be a namespaced Role, not a ClusterRole (issue #433)")
			}
		}
	}

	// Deployment arg names the same ServiceAccount.
	want := "--rbac-impersonate-as=system:serviceaccount:agentrunner-system:" + delegator
	var found bool
	for _, a := range renderedManagerArgs(t) {
		if a == want {
			found = true
		}
	}
	if !found {
		t.Errorf("rendered Deployment must pass %q", want)
	}

	// An explicit rbac.delegatorServiceAccountName renames the SA everywhere.
	outCustom := runHelm(t, "template", "test-release", chartDir, "--namespace", "agentrunner-system",
		"--set", "rbac.delegatorServiceAccountName=pinned-delegator")
	custom := renderedDocs(t, outCustom)
	namedDoc(t, custom, "ServiceAccount", "pinned-delegator")
	customImp := namedDoc(t, custom, "Role", impersonator)
	rawCustom, _ := yaml.Marshal(customImp["rules"])
	var customRules []struct {
		ResourceNames []string `json:"resourceNames"`
	}
	if err := yaml.Unmarshal(rawCustom, &customRules); err != nil {
		t.Fatalf("unmarshal custom impersonator rules: %v", err)
	}
	if len(customRules) != 1 || !reflect.DeepEqual(customRules[0].ResourceNames, []string{"pinned-delegator"}) {
		t.Fatalf("explicit delegatorServiceAccountName must scope the impersonate grant to it: %+v", customRules)
	}
	var foundCustom bool
	for _, a := range renderedManagerArgs(t, "--set", "rbac.delegatorServiceAccountName=pinned-delegator") {
		if a == "--rbac-impersonate-as=system:serviceaccount:agentrunner-system:pinned-delegator" {
			foundCustom = true
		}
	}
	if !foundCustom {
		t.Error("explicit rbac.delegatorServiceAccountName must flow into the --rbac-impersonate-as arg")
	}
}

// TestRBACDelegatorArgBYO validates the BYO-RBAC escape hatch (review of #428):
// with rbac.create=false the chart installs no RBAC objects, but it still
// renders --rbac-impersonate-as. Without the arg the controller applies the
// arc-manager Role as itself and fails the privilege-escalation check (the
// v0.12.0 regression), so operators hand-wiring the delegator objects via
// rbac.create=false must still get the flag.
func TestRBACDelegatorArgBYO(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}

	// Default derived delegator name.
	out := runHelm(t, "template", "test-release", chartDir, "--namespace", "agentrunner-system",
		"--set", "rbac.create=false")
	want := "--rbac-impersonate-as=system:serviceaccount:agentrunner-system:" +
		"test-release-agentrunner-controller-rbac-delegator"
	var found bool
	for _, a := range renderedManagerArgs(t, "--set", "rbac.create=false") {
		if a == want {
			found = true
		}
	}
	if !found {
		t.Errorf("rbac.create=false must still render %q (BYO-RBAC installs hand-wire the delegator objects)", want)
	}

	// No chart RBAC objects are installed in BYO mode.
	docs := renderedDocs(t, out)
	for _, doc := range docs {
		switch doc["kind"] {
		case "ClusterRole", "ClusterRoleBinding", "Role", "RoleBinding", "ServiceAccount":
		default:
			continue
		}
		meta, _ := doc["metadata"].(map[string]any)
		name, _ := meta["name"].(string)
		// The controller's own ServiceAccount is gated on serviceAccount.create
		// (unrelated, defaults true), so only cluster- and namespace-scoped RBAC
		// objects and the delegator ServiceAccount count here (the impersonator
		// grant is a namespace-scoped Role/RoleBinding since issue #433).
		if strings.Contains(name, "rbac-delegator") || strings.Contains(name, "rbac-impersonator") ||
			((doc["kind"] == "ClusterRole" || doc["kind"] == "ClusterRoleBinding") &&
				name == "test-release-agentrunner-controller") {
			t.Errorf("rbac.create=false must not render %s/%s", doc["kind"], name)
		}
	}

	// An explicit rbac.delegatorServiceAccountName pins the flag even in BYO mode.
	for _, a := range renderedManagerArgs(t, "--set", "rbac.create=false",
		"--set", "rbac.delegatorServiceAccountName=byo-delegator") {
		if a == "--rbac-impersonate-as=system:serviceaccount:agentrunner-system:byo-delegator" {
			return
		}
	}
	t.Error("rbac.create=false + explicit rbac.delegatorServiceAccountName must flow into the --rbac-impersonate-as arg")
}
