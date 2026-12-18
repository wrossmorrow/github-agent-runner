package controller

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// Issue #419: the controller ClusterRole gains batch/jobs
// get/list/watch/create/delete (the ephemeral AgenticRunnerGitHubApp
// verification Jobs — delete folds finished Jobs away once their result is
// in status) and pods list (reading the check pod's termination message),
// while STILL granting zero get/list/watch on secrets — the live check runs
// in the Job pod, never in the controller. Both manifest copies (dev
// manifest and chart template) must stay in sync.

// ruleFor returns the first rule granting all of the given verbs on the
// given resource in the given API group.
func ruleFor(rules []policyRule, group, resource string, wantVerbs []string) (policyRule, bool) {
	verbSet := map[string]bool{}
	for _, v := range wantVerbs {
		verbSet[v] = true
	}
	for _, r := range rules {
		groupOK := false
		for _, g := range r.APIGroups {
			if g == group {
				groupOK = true
				break
			}
		}
		if !groupOK {
			continue
		}
		resourceOK := false
		for _, res := range r.Resources {
			if res == resource {
				resourceOK = true
				break
			}
		}
		if !resourceOK {
			continue
		}
		have := map[string]bool{}
		for _, v := range r.Verbs {
			have[v] = true
		}
		all := true
		for v := range verbSet {
			if !have[v] {
				all = false
				break
			}
		}
		if all {
			return r, true
		}
	}
	return policyRule{}, false
}

func assertVerifyJobRBAC(t *testing.T, source string, rules []policyRule) {
	t.Helper()
	if _, ok := ruleFor(rules, "batch", "jobs", []string{"get", "list", "watch", "create", "delete"}); !ok {
		t.Fatalf("%s: ClusterRole lacks a batch/jobs get/list/watch/create/delete rule; "+
			"the ephemeral AgenticRunnerGitHubApp verification loop cannot manage check Jobs", source)
	}
	if _, ok := ruleFor(rules, "", "pods", []string{"get", "list"}); !ok {
		t.Fatalf("%s: ClusterRole lacks a pods get/list rule; "+
			"the verification result is read from the check pod's termination message", source)
	}
	// Least privilege: pods "watch" is never exercised (the reconciler reads
	// check pods through the manager's direct API reader — one-shot list,
	// no informer, issue #426 — and watches only CRs and Jobs) — keep it off.
	if rule, ok := ruleFor(rules, "", "pods", []string{"watch"}); ok {
		t.Fatalf("%s: ClusterRole grants pods watch (%v); the verification loop never watches pods", source, rule.Verbs)
	}
	// Re-assert the standing invariant: ZERO controller get/list/watch on
	// secrets (issues #417/#419 — the private keys are only ever mounted into
	// the check Job pod, never read by the controller).
	if grants := secretsReadGrant(rules); len(grants) != 0 {
		t.Fatalf("%s: ClusterRole grants %v verbs on secrets; the controller must keep ZERO "+
			"get/list/watch on secrets (security invariant)", source, grants)
	}
}

func TestControllerClusterRoleVerifyJobRBAC(t *testing.T) {
	data, err := os.ReadFile("../../config/controller/deployment.yaml")
	if err != nil {
		t.Fatalf("read config/controller/deployment.yaml: %v", err)
	}
	for i, doc := range strings.Split(string(data), "\n---") {
		doc = strings.TrimSpace(doc)
		if doc == "" {
			continue
		}
		var cr struct {
			Kind  string       `json:"kind"`
			Rules []policyRule `json:"rules"`
		}
		if err := yaml.Unmarshal([]byte(doc), &cr); err != nil {
			t.Fatalf("parse config/controller/deployment.yaml doc %d: %v", i, err)
		}
		if cr.Kind != "ClusterRole" || len(cr.Rules) == 0 {
			continue
		}
		assertVerifyJobRBAC(t, "config/controller/deployment.yaml", cr.Rules)
		return
	}
	t.Fatal("no ClusterRole with rules found in config/controller/deployment.yaml")
}

func TestChartClusterRoleVerifyJobRBAC(t *testing.T) {
	data, err := os.ReadFile("../../charts/agentrunner-controller/templates/rbac.yaml")
	if err != nil {
		t.Fatalf("read chart rbac.yaml: %v", err)
	}
	var doc struct {
		Rules []policyRule `json:"rules"`
	}
	snippet := "rules:\n" + chartRulesBlock(t, string(data)) + "\n"
	if err := yaml.Unmarshal([]byte(snippet), &doc); err != nil {
		t.Fatalf("parse chart rbac.yaml rules block: %v", err)
	}
	assertVerifyJobRBAC(t, "chart rbac.yaml", doc.Rules)
}

// TestChartAndDevClusterRoleVerifyJobRulesIdentical keeps the new
// jobs/pods rules byte-for-byte equivalent between the two manifest copies.
func TestChartAndDevClusterRoleVerifyJobRulesIdentical(t *testing.T) {
	devRules := clusterRoleRules(t, readDevClusterRole(t))
	chartData, err := os.ReadFile("../../charts/agentrunner-controller/templates/rbac.yaml")
	if err != nil {
		t.Fatalf("read chart rbac.yaml: %v", err)
	}
	var chartDoc struct {
		Rules []policyRule `json:"rules"`
	}
	snippet := "rules:\n" + chartRulesBlock(t, string(chartData)) + "\n"
	if err := yaml.Unmarshal([]byte(snippet), &chartDoc); err != nil {
		t.Fatalf("parse chart rbac.yaml rules block: %v", err)
	}

	filter := func(rules []policyRule) []policyRule {
		var out []policyRule
		for _, r := range rules {
			for _, res := range r.Resources {
				if res == "jobs" || res == "pods" {
					out = append(out, r)
					break
				}
			}
		}
		return out
	}
	dev, chart := filter(devRules), filter(chartDoc.Rules)
	if len(dev) == 0 || len(chart) == 0 {
		t.Fatalf("expected jobs and pods rules in both manifests (dev: %d, chart: %d)", len(dev), len(chart))
	}
	if !reflect.DeepEqual(dev, chart) {
		t.Fatalf("chart vs dev ClusterRole rules for jobs/pods differ:\n chart: %+v\n dev:   %+v", chart, dev)
	}
}
