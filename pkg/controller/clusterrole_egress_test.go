package controller

import (
	"os"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// The controller renders a namespace-scoped Role for the envoy decision point
// granting get/list/watch on egressgrants.agentrunner.wrossmorrow.org
// (buildDecisionPointRBAC in pkg/render). Kubernetes' privilege-escalation
// check rejects any Role whose permissions the creator lacks, so the
// controller's own ClusterRole must hold the identical rule or every
// envoy-backend reconcile fails at applyObject time.
type policyRule struct {
	APIGroups []string `json:"apiGroups"`
	Resources []string `json:"resources"`
	Verbs     []string `json:"verbs"`
}

func hasEgressGrantWatchRule(rules []policyRule) bool {
	for _, r := range rules {
		if len(r.APIGroups) == 1 && r.APIGroups[0] == "agentrunner.wrossmorrow.org" &&
			len(r.Resources) == 1 && r.Resources[0] == "egressgrants" &&
			len(r.Verbs) == 3 && r.Verbs[0] == "get" && r.Verbs[1] == "list" && r.Verbs[2] == "watch" {
			return true
		}
	}
	return false
}

func TestControllerClusterRoleGrantsEgressGrantWatch(t *testing.T) {
	// Dev manifest: config/controller/deployment.yaml (plain multi-doc YAML).
	devData, err := os.ReadFile("../../config/controller/deployment.yaml")
	if err != nil {
		t.Fatalf("read config/controller/deployment.yaml: %v", err)
	}
	for i, doc := range strings.Split(string(devData), "\n---") {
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
		if !hasEgressGrantWatchRule(cr.Rules) {
			t.Fatalf("config/controller/deployment.yaml ClusterRole lacks a " +
				"get/list/watch rule on egressgrants.agentrunner.wrossmorrow.org; envoy-backend Role " +
				"creation would be rejected by the RBAC privilege-escalation check")
		}
		return
	}
	t.Fatal("no ClusterRole with rules found in config/controller/deployment.yaml")
}

func TestChartClusterRoleGrantsEgressGrantWatch(t *testing.T) {
	// Chart: the template mixes Helm directives with YAML, so extract the
	// rules block (which is directive-free) and parse it structurally.
	data, err := os.ReadFile("../../charts/agentrunner-controller/templates/rbac.yaml")
	if err != nil {
		t.Fatalf("read chart rbac.yaml: %v", err)
	}
	lines := strings.Split(string(data), "\n")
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
	var doc struct {
		Rules []policyRule `json:"rules"`
	}
	snippet := "rules:\n" + strings.Join(block, "\n") + "\n"
	if err := yaml.Unmarshal([]byte(snippet), &doc); err != nil {
		t.Fatalf("parse chart rbac.yaml rules block: %v", err)
	}
	if !hasEgressGrantWatchRule(doc.Rules) {
		t.Fatalf("chart ClusterRole lacks a get/list/watch rule on " +
			"egressgrants.agentrunner.wrossmorrow.org; envoy-backend Role creation would be " +
			"rejected by the RBAC privilege-escalation check")
	}
}
