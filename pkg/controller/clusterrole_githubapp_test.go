package controller

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// Issue #417: the controller ClusterRole must gain get/list/watch on
// agenticrunnergithubapps (resolution of spec.agent.githubAppRef) plus
// update/patch on agenticrunnergithubapps/status, while preserving the
// security invariant of ZERO get/list/watch on secrets in any rule (the
// GitHub App private keys live in Secrets the controller only proxies by
// reference and must never read). Both manifest copies (dev manifest
// config/controller/deployment.yaml and the chart template) must stay in
// sync.

func githubAppRulePresent(rules []policyRule, resource string, wantVerbs []string) bool {
	for _, r := range rules {
		hasResource := false
		for _, g := range r.APIGroups {
			if g == "agentrunner.wrossmorrow.org" {
				hasResource = true
				break
			}
		}
		if !hasResource {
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
		verbSet := map[string]bool{}
		for _, v := range r.Verbs {
			verbSet[v] = true
		}
		all := true
		for _, v := range wantVerbs {
			if !verbSet[v] {
				all = false
				break
			}
		}
		if all {
			return true
		}
	}
	return false
}

// secretsReadGrant reports the verbs granted on secrets in any rule (the
// rule resource list must contain exactly "secrets").
func secretsReadGrant(rules []policyRule) []string {
	var found []string
	readVerbs := map[string]bool{"get": true, "list": true, "watch": true}
	for _, r := range rules {
		isSecrets := false
		for _, res := range r.Resources {
			if res == "secrets" {
				isSecrets = true
			}
		}
		if !isSecrets {
			continue
		}
		for _, v := range r.Verbs {
			if readVerbs[v] {
				found = append(found, v)
			}
		}
	}
	return found
}

func assertGitHubAppRBAC(t *testing.T, source string, rules []policyRule) {
	t.Helper()
	if !githubAppRulePresent(rules, "agenticrunnergithubapps", []string{"get", "list", "watch"}) {
		t.Fatalf("%s: ClusterRole lacks a get/list/watch rule on agenticrunnergithubapps; "+
			"githubAppRef resolution would fail at Get time", source)
	}
	if !githubAppRulePresent(rules, "agenticrunnergithubapps/status", []string{"update", "patch"}) {
		t.Fatalf("%s: ClusterRole lacks an update/patch rule on agenticrunnergithubapps/status; "+
			"the future live-permission verification could not record status", source)
	}
	if grants := secretsReadGrant(rules); len(grants) != 0 {
		t.Fatalf("%s: ClusterRole grants %v verbs on secrets; the controller must keep ZERO "+
			"get/list/watch on secrets (security invariant, issue #417)", source, grants)
	}
}

func TestControllerClusterRoleGitHubAppRBAC(t *testing.T) {
	// Dev manifest: config/controller/deployment.yaml (plain multi-doc YAML).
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
		assertGitHubAppRBAC(t, "config/controller/deployment.yaml", cr.Rules)
		return
	}
	t.Fatal("no ClusterRole with rules found in config/controller/deployment.yaml")
}

func TestChartClusterRoleGitHubAppRBAC(t *testing.T) {
	// Chart: extract the directive-free rules block and parse it structurally
	// (same pattern as clusterrole_egress_test.go).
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
	assertGitHubAppRBAC(t, "chart rbac.yaml", doc.Rules)
}

// TestChartAndDevClusterRoleGitHubAppRulesIdentical is the diff-equivalence
// check for the new resources: the rules granting agenticrunnergithubapps and
// agenticrunnergithubapps/status in the chart must match the
// config/controller/deployment.yaml ClusterRole rules exactly.
func TestChartAndDevClusterRoleGitHubAppRulesIdentical(t *testing.T) {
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
				if strings.HasPrefix(res, "agenticrunnergithubapps") {
					out = append(out, r)
					break
				}
			}
		}
		return out
	}
	dev, chart := filter(devRules), filter(chartDoc.Rules)
	if len(dev) == 0 || len(chart) == 0 {
		t.Fatalf("expected agenticrunnergithubapps rules in both manifests (dev: %d, chart: %d)", len(dev), len(chart))
	}
	if !reflect.DeepEqual(dev, chart) {
		t.Fatalf("chart vs dev ClusterRole rules for agenticrunnergithubapps differ:\n chart: %+v\n dev:   %+v", chart, dev)
	}
}

func readDevClusterRole(t *testing.T) string {
	t.Helper()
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
			Kind string `json:"kind"`
		}
		if err := yaml.Unmarshal([]byte(doc), &cr); err != nil {
			t.Fatalf("parse config/controller/deployment.yaml doc %d: %v", i, err)
		}
		if cr.Kind == "ClusterRole" && strings.Contains(doc, "rules:") {
			return doc
		}
	}
	t.Fatal("no ClusterRole with rules found in config/controller/deployment.yaml")
	return ""
}

func clusterRoleRules(t *testing.T, doc string) []policyRule {
	t.Helper()
	var cr struct {
		Rules []policyRule `json:"rules"`
	}
	if err := yaml.Unmarshal([]byte(doc), &cr); err != nil {
		t.Fatalf("parse ClusterRole doc: %v", err)
	}
	return cr.Rules
}

func chartRulesBlock(t *testing.T, data string) string {
	t.Helper()
	lines := strings.Split(data, "\n")
	var block []string
	inRules := false
	for _, line := range lines {
		if !inRules {
			if line == "rules:" {
				inRules = true
			}
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(line, " ") {
			block = append(block, line)
			continue
		}
		break // end of the rules list
	}
	if len(block) == 0 {
		t.Fatal("chart rbac.yaml: no rules block found")
	}
	return strings.Join(block, "\n")
}
