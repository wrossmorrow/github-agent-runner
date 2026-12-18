package controller

import (
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/wrossmorrow/github-agent-runner/api/v1alpha1"
	"github.com/wrossmorrow/github-agent-runner/pkg/render"
)

// Issue #428 drift gate.
//
// The controller renders a namespace-scoped Role/<scale-set>-arc-manager for
// the ARC v2 controller (render.buildARCRBAC / render.ARCManagerRoleRules)
// granting secrets [create delete get list patch update] — upstream ARC v2
// genuinely needs those verbs to manage per-runner token Secrets. The
// controller's own ClusterRole must keep ZERO secrets read verbs (issue #417
// invariant, re-checked below via secretsReadGrant), so Kubernetes'
// privilege-escalation check rejects the controller applying that Role itself:
//
//	attempting to grant RBAC permissions not currently held: secrets [get list]
//
// The fix is the chart-installed RBAC delegator identity, which holds exactly
// the arc-manager rule set and is impersonated for the Role/RoleBinding applies
// only. These tests pin that contract from every angle: the rendered Role must
// not grow a verb the delegator lacks, and the delegator must not shrink below
// the rendered Role, in either manifest copy (dev manifest
// config/controller/deployment.yaml and the chart template).

// arcRule is the RBAC rule shape used here (policyRule plus resourceNames).
type arcRule struct {
	APIGroups     []string `json:"apiGroups"`
	Resources     []string `json:"resources"`
	ResourceNames []string `json:"resourceNames"`
	Verbs         []string `json:"verbs"`
}

type arcClusterRole struct {
	Kind     string `json:"kind"`
	Metadata struct {
		Name string `json:"name"`
	} `json:"metadata"`
	Rules []arcRule `json:"rules"`
}

const (
	devDelegatorName    = "agentrunner-controller-rbac-delegator"
	devImpersonatorName = "agentrunner-controller-rbac-impersonator"
	devMainClusterRole  = "agentrunner-controller"
	// chartDelegatorSAClamp is the unrendered name expression the chart uses for
	// the delegator ServiceAccount (and, through the same helper, for the
	// --rbac-impersonate-as Deployment arg).
	chartDelegatorSAClamp = `name: {{ include "agentrunner-controller.rbacDelegatorName" . }}`
	// chartDelegatorNameClamp is the helper expression the delegator ServiceAccount
	// name (and therefore the impersonator resourceNames entry) resolves through.
	chartDelegatorNameClamp = "agentrunner-controller.rbacDelegatorName"
	chartDelegatorCRClamp   = "agentrunner-controller.rbacDelegatorClusterRoleName"
	// The impersonator grant is a namespace-scoped Role/RoleBinding (issue #433);
	// the helper keeps the ClusterRole-era name.
	chartImpersonatorClamp = "agentrunner-controller.rbacImpersonatorName"
)

// devManifestDocs splits config/controller/deployment.yaml into documents.
func devManifestDocs(t *testing.T) []string {
	t.Helper()
	return manifestDocs(t, "../../config/controller/deployment.yaml", "config/controller/deployment.yaml")
}

// chartManifestDocs splits the chart rbac.yaml template into documents. The
// rules blocks themselves are directive-free, so they parse as YAML; only the
// object names keep their Helm expressions.
func chartManifestDocs(t *testing.T) []string {
	t.Helper()
	return manifestDocs(t, "../../charts/agentrunner-controller/templates/rbac.yaml", "chart rbac.yaml")
}

func manifestDocs(t *testing.T, path, source string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", source, err)
	}
	var docs []string
	for _, doc := range strings.Split(string(data), "\n---") {
		trimmed := strings.TrimSpace(doc)
		if isHelmTemplate(source) {
			trimmed = sanitizeChartDoc(trimmed)
		}
		if trimmed != "" {
			docs = append(docs, trimmed)
		}
	}
	if len(docs) == 0 {
		t.Fatalf("%s: no documents found", source)
	}
	return docs
}

func isHelmTemplate(source string) bool {
	return strings.Contains(source, "chart")
}

// helmIncludeRe matches a Helm action holding a quoted helper name.
var helmIncludeRe = regexp.MustCompile(`\{\{[^}]*"([^"]+)"[^}]*\}\}`)

// sanitizeChartDoc makes a chart template document parseable as YAML by
// replacing each Helm action with its quoted helper name (so metadata.name and
// resourceNames keep an identifiable value) and dropping directive-only lines.
// The rules blocks the tests assert on contain no directives at all.
func sanitizeChartDoc(doc string) string {
	var out []string
	for _, line := range strings.Split(doc, "\n") {
		if !strings.Contains(line, "{{") {
			out = append(out, line)
			continue
		}
		replaced := helmIncludeRe.ReplaceAllStringFunc(line, func(action string) string {
			return helmIncludeRe.FindStringSubmatch(action)[1]
		})
		if !helmIncludeRe.MatchString(line) {
			// Directive-only line ({{- if ... -}} etc.): drop it.
			continue
		}
		out = append(out, replaced)
	}
	return strings.Join(out, "\n")
}

// clusterRoleNamed parses the ClusterRole document whose metadata.name matches
// predicate, returning its rules. Chart documents still carry Helm
// `{{ include ... }}` name expressions, so the predicate matches on the
// unrendered name.
func clusterRoleNamed(t *testing.T, docs []string, source string, match func(name string) bool) []arcRule {
	t.Helper()
	return kindNamed(t, docs, source, "ClusterRole", match)
}

// roleNamed is the kind-aware sibling of clusterRoleNamed: it selects namespaced
// Role documents instead (the impersonator grant became a Role in issue #433).
func roleNamed(t *testing.T, docs []string, source string, match func(name string) bool) []arcRule {
	t.Helper()
	return kindNamed(t, docs, source, "Role", match)
}

// kindNamed parses the document of the given kind (ClusterRole or Role) whose
// metadata.name matches predicate, returning its rules.
func kindNamed(t *testing.T, docs []string, source, kind string, match func(name string) bool) []arcRule {
	t.Helper()
	kindMarker := "kind: " + kind + "\n"
	for _, doc := range docs {
		if !strings.Contains(doc, kindMarker) {
			continue
		}
		var cr arcClusterRole
		if err := yaml.Unmarshal([]byte(doc), &cr); err != nil {
			t.Fatalf("parse %s %s doc: %v", source, kind, err)
		}
		if cr.Kind != kind {
			continue
		}
		if match(cr.Metadata.Name) {
			if len(cr.Rules) == 0 {
				t.Fatalf("%s: %s %q has no rules", source, kind, cr.Metadata.Name)
			}
			return cr.Rules
		}
	}
	t.Fatalf("%s: no %s matched; objects: %v", source, kind, namesOfKind(docs, kind))
	return nil
}

// hasKindNamed reports whether any document of the given kind has a name
// matching predicate.
func hasKindNamed(docs []string, kind string, match func(name string) bool) bool {
	kindMarker := "kind: " + kind + "\n"
	for _, doc := range docs {
		if !strings.Contains(doc, kindMarker) {
			continue
		}
		var cr arcClusterRole
		if err := yaml.Unmarshal([]byte(doc), &cr); err != nil {
			continue
		}
		if cr.Kind == kind && match(cr.Metadata.Name) {
			return true
		}
	}
	return false
}

// namesOfKind returns the metadata.name of every document of the given kind.
func namesOfKind(docs []string, kind string) []string {
	var names []string
	for _, doc := range docs {
		var cr arcClusterRole
		if err := yaml.Unmarshal([]byte(doc), &cr); err != nil {
			continue
		}
		if cr.Kind == kind {
			names = append(names, cr.Metadata.Name)
		}
	}
	return names
}

// renderedARCRoleRules returns the rules of the Role/<scale-set>-arc-manager the
// renderer produces for a minimal AgenticRunnerDeployment.
func renderedARCRoleRules(t *testing.T) []arcRule {
	t.Helper()
	tc := &v1alpha1.AgenticRunnerToolchain{
		Metadata: v1alpha1.ObjectMeta{Name: "go"},
		Spec:     v1alpha1.AgenticRunnerToolchainSpec{Image: "ghcr.io/org/go:1"},
	}
	dep := &v1alpha1.AgenticRunnerDeployment{
		Metadata: v1alpha1.ObjectMeta{Name: "go-reviewer", Namespace: "runners"},
		Spec: v1alpha1.AgenticRunnerDeploymentSpec{
			Runner: v1alpha1.RunnerSpec{
				GitHubConfigURL:    "https://github.com/o/r",
				GitHubConfigSecret: "arc-github-auth",
				RunnerScaleSetName: "agentic-go",
				MinRunners:         0,
				MaxRunners:         1,
			},
			ToolchainRef: v1alpha1.LocalRef{Name: "go"},
			Agent: v1alpha1.AgentSpec{
				Harness: "pi",
				Model:   "claude-sonnet-4-5",
				Gateway: v1alpha1.GatewaySpec{Endpoint: "https://gw.internal:8443/v1"},
			},
		},
	}
	bundle, err := render.Render(dep, tc, render.Options{})
	if err != nil {
		t.Fatalf("render.Render: %v", err)
	}
	if bundle.ARCControllerRole == nil {
		t.Fatal("bundle missing the arc-manager Role")
	}
	raw, err := yaml.Marshal(bundle.ARCControllerRole["rules"])
	if err != nil {
		t.Fatalf("marshal rendered arc-manager Role rules: %v", err)
	}
	var rules []arcRule
	if err := yaml.Unmarshal(raw, &rules); err != nil {
		t.Fatalf("unmarshal rendered arc-manager Role rules: %v", err)
	}
	if len(rules) == 0 {
		t.Fatal("rendered arc-manager Role has no rules")
	}
	return rules
}

func verbsHeld(rules []arcRule, apiGroup, resource, verb string) bool {
	for _, r := range rules {
		groupOK := false
		for _, g := range r.APIGroups {
			if g == apiGroup {
				groupOK = true
				break
			}
		}
		if !groupOK {
			continue
		}
		resOK := false
		for _, res := range r.Resources {
			if res == resource {
				resOK = true
				break
			}
		}
		if !resOK {
			continue
		}
		for _, v := range r.Verbs {
			if v == verb {
				return true
			}
		}
	}
	return false
}

// TestARCRoleRulesHeldByDelegatorClusterRole is the drift gate: every
// (apiGroup, resource, verb) triple of the rendered arc-manager Role must be
// held by the delegator ClusterRole in both manifest copies. Growing a rendered
// verb or shrinking a delegator verb fails here with the escalation explanation.
func TestARCRoleRulesHeldByDelegatorClusterRole(t *testing.T) {
	rendered := renderedARCRoleRules(t)

	cases := []struct {
		source string
		docs   []string
		match  func(name string) bool
	}{
		{
			source: "config/controller/deployment.yaml",
			docs:   devManifestDocs(t),
			match:  func(name string) bool { return name == devDelegatorName },
		},
		{
			source: "chart rbac.yaml",
			docs:   chartManifestDocs(t),
			match:  func(name string) bool { return strings.Contains(name, chartDelegatorCRClamp) },
		},
	}

	for _, tc := range cases {
		delegator := clusterRoleNamed(t, tc.docs, tc.source, tc.match)
		for _, rule := range rendered {
			apiGroup := ""
			if len(rule.APIGroups) > 0 {
				apiGroup = rule.APIGroups[0]
			}
			display := apiGroup
			if display == "" {
				display = "(core)"
			}
			for _, resource := range rule.Resources {
				for _, verb := range rule.Verbs {
					if verbsHeld(delegator, apiGroup, resource, verb) {
						continue
					}
					t.Errorf("%s: delegator ClusterRole does not grant %q [%s], but the rendered "+
						"Role/<scale-set>-arc-manager does; the controller applies that Role as the "+
						"impersonated delegator, so Kubernetes' RBAC privilege-escalation check would "+
						"reject it with `attempting to grant RBAC permissions not currently held: %s "+
						"[%s]` and every reconcile would fail at the Role step with status ApplyFailed",
						tc.source, resource+"/"+display, verb, resource, verb)
				}
			}
		}
	}
}

// TestARCDelegatorRulesIdenticalAcrossManifests is the diff-equivalence check
// for the delegation contract: the chart delegator ClusterRole rules must match
// the config/controller/deployment.yaml ClusterRole rules exactly (same
// reflect.DeepEqual pattern as TestChartAndDevClusterRoleGitHubAppRulesIdentical)
// and both must match the renderer's single source of truth.
func TestARCDelegatorRulesIdenticalAcrossManifests(t *testing.T) {
	devRules := clusterRoleNamed(t, devManifestDocs(t), "config/controller/deployment.yaml",
		func(name string) bool { return name == devDelegatorName })
	chartRules := clusterRoleNamed(t, chartManifestDocs(t), "chart rbac.yaml",
		func(name string) bool { return strings.Contains(name, chartDelegatorCRClamp) })
	if !reflect.DeepEqual(chartRules, devRules) {
		t.Fatalf("chart vs dev delegator ClusterRole rules differ:\n chart: %+v\n dev:   %+v", chartRules, devRules)
	}

	want := make([]arcRule, 0, len(render.ARCManagerRoleRules()))
	for _, r := range render.ARCManagerRoleRules() {
		want = append(want, arcRule{APIGroups: r.APIGroups, Resources: r.Resources, Verbs: r.Verbs})
	}
	if !reflect.DeepEqual(devRules, want) {
		t.Fatalf("dev delegator ClusterRole rules differ from render.ARCManagerRoleRules():\n manifests: %+v\n renderer:  %+v", devRules, want)
	}
	if got := renderedARCRoleRules(t); !reflect.DeepEqual(got, want) {
		t.Fatalf("rendered arc-manager Role rules differ from render.ARCManagerRoleRules():\n rendered: %+v\n source:   %+v", got, want)
	}
}

// TestMainClusterRoleSecretsInvariantWithDelegator pins the #417 invariant
// alongside the new delegation: the main controller ClusterRole still grants
// ZERO get/list/watch on secrets, and its only added privilege is `impersonate`,
// resourceNames-scoped to the delegator ServiceAccount.
func TestMainClusterRoleSecretsInvariantWithDelegator(t *testing.T) {
	devDocs := devManifestDocs(t)
	main := clusterRoleNamed(t, devDocs, "config/controller/deployment.yaml", func(name string) bool {
		return name == devMainClusterRole
	})
	if grants := secretsReadGrant(toPolicyRules(main)); len(grants) != 0 {
		t.Fatalf("config/controller/deployment.yaml: main ClusterRole grants %v verbs on secrets; "+
			"the controller must keep ZERO get/list/watch on secrets (issue #417) — the arc-manager "+
			"Role must be applied through the RBAC delegator instead", grants)
	}
	assertImpersonateScopedToDelegator(t,
		roleNamed(t, devDocs, "config/controller/deployment.yaml", func(name string) bool {
			return name == devImpersonatorName
		}), devDelegatorName, "config/controller/deployment.yaml")
	// Issue #433: the impersonate grant must be namespace-scoped — a ClusterRole
	// impersonator would widen the grant past the controller namespace.
	if hasKindNamed(devDocs, "ClusterRole", func(name string) bool { return name == devImpersonatorName }) {
		t.Fatalf("config/controller/deployment.yaml still carries a ClusterRole impersonator grant; " +
			"it must be a namespace-scoped Role/RoleBinding (issue #433)")
	}

	// Chart: same checks against the templates. The main ClusterRole is the first
	// rules block in rbac.yaml (same extraction as the egress/github-app tests).
	var chartMainDoc struct {
		Rules []arcRule `json:"rules"`
	}
	snippet := "rules:\n" + chartRulesBlock(t, chartTemplateData(t)) + "\n"
	if err := yaml.Unmarshal([]byte(snippet), &chartMainDoc); err != nil {
		t.Fatalf("parse chart rbac.yaml main rules block: %v", err)
	}
	if grants := secretsReadGrant(toPolicyRules(chartMainDoc.Rules)); len(grants) != 0 {
		t.Fatalf("chart rbac.yaml: main ClusterRole grants %v verbs on secrets (issue #417 invariant)", grants)
	}
	assertImpersonateScopedToDelegator(t,
		roleNamed(t, chartManifestDocs(t), "chart rbac.yaml", func(name string) bool {
			return strings.Contains(name, chartImpersonatorClamp)
		}),
		// The chart resolves the delegator ServiceAccount name through
		// agentrunner-controller.rbacDelegatorName, so the resourceNames entry
		// carries that helper expression; the same helper feeds the SA document
		// and the --rbac-impersonate-as Deployment arg (asserted below), so the
		// two cannot diverge.
		chartDelegatorNameClamp, "chart rbac.yaml")
	if hasKindNamed(chartManifestDocs(t), "ClusterRole", func(name string) bool {
		return strings.Contains(name, chartImpersonatorClamp)
	}) {
		t.Fatalf("chart rbac.yaml still carries a ClusterRole impersonator grant; it must be a " +
			"namespace-scoped Role/RoleBinding (issue #433)")
	}
}

func assertImpersonateScopedToDelegator(t *testing.T, rules []arcRule, wantName, source string) {
	t.Helper()
	var sawImpersonate bool
	for _, r := range rules {
		for _, v := range r.Verbs {
			if v != "impersonate" {
				continue
			}
			sawImpersonate = true
			// ServiceAccounts are core-group resources: the grant must be on
			// apiGroups [""] exactly (rbac.authorization.k8s.io holds only
			// roles/rolebindings/clusterroles), or the grant is inert.
			coreGroup := reflect.DeepEqual(r.APIGroups, []string{""})
			saResource := false
			for _, res := range r.Resources {
				if res == "serviceaccounts" {
					saResource = true
				}
			}
			if !coreGroup || !saResource {
				t.Fatalf("%s: impersonate grant must be exactly on the core-group (apiGroups [\"\"]) "+
					"serviceaccounts resource: %+v", source, r)
			}
			if len(r.ResourceNames) != 1 || r.ResourceNames[0] != wantName {
				t.Fatalf("%s: impersonate grant resourceNames = %v, want exactly [%s]; a wider grant "+
					"would let the controller escalate past the delegator", source, r.ResourceNames, wantName)
			}
		}
	}
	if !sawImpersonate {
		t.Fatalf("%s: no impersonate grant found; the controller cannot apply the arc-manager "+
			"Role as the delegator without it", source)
	}
}

// TestChartDeploymentImpersonatesDelegatorServiceAccount is the string-level
// check that the chart Deployment's --rbac-impersonate-as value names the very
// same ServiceAccount the delegator templates create (one helper, so the two
// cannot diverge when rbac.delegatorServiceAccountName is set).
func TestChartDeploymentImpersonatesDelegatorServiceAccount(t *testing.T) {
	dep, err := os.ReadFile("../../charts/agentrunner-controller/templates/deployment.yaml")
	if err != nil {
		t.Fatalf("read chart deployment.yaml: %v", err)
	}
	want := "--rbac-impersonate-as=system:serviceaccount:{{ .Release.Namespace }}:" +
		`{{ include "agentrunner-controller.rbacDelegatorName" . }}`
	if !strings.Contains(string(dep), want) {
		t.Fatalf("chart deployment.yaml must pass %q; the controller would then apply the "+
			"arc-manager Role as its own ServiceAccount and every reconcile would fail the RBAC "+
			"privilege-escalation check", want)
	}
	if !strings.Contains(chartTemplateData(t), chartDelegatorSAClamp) {
		t.Fatalf("chart rbac.yaml must create the delegator ServiceAccount named by %s (the same "+
			"helper the Deployment arg uses)", chartDelegatorSAClamp)
	}
	// The impersonator grant must scope the same helper expression, so the grant
	// and the impersonated identity resolve to one ServiceAccount.
	if !strings.Contains(chartTemplateData(t), `- {{ include "`+chartDelegatorNameClamp+`" . }}`) {
		t.Fatalf("chart rbac.yaml impersonator Role must scope resourceNames to the "+
			"%s helper (the delegator ServiceAccount name)", chartDelegatorNameClamp)
	}
}

func chartTemplateData(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("../../charts/agentrunner-controller/templates/rbac.yaml")
	if err != nil {
		t.Fatalf("read chart rbac.yaml: %v", err)
	}
	return string(data)
}

func toPolicyRules(rules []arcRule) []policyRule {
	out := make([]policyRule, 0, len(rules))
	for _, r := range rules {
		out = append(out, policyRule{APIGroups: r.APIGroups, Resources: r.Resources, Verbs: r.Verbs})
	}
	return out
}
