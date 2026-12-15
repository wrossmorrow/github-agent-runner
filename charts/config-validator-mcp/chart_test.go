// Structural tests for the config-validator-mcp Helm chart (issue #313).
//
// The chart mirrors the reference manifests under
// addons/config-validator-mcp/deploy/ following the egress-gate chart
// pattern (issue #301, itself the envoyegress-proctor pattern): plain
// workload install (Deployment + Service + NetworkPolicy), zero RBAC,
// zero egress, and the per-runner-namespace AgenticRunnerMCPServer CR
// (deploy/mcpserver.yaml) deliberately left OUT of the chart. These tests
// guard the invariants the chart must not regress:
//
//   - chart identity: name config-validator-mcp, and NO crds/ directory,
//   - values.yaml defaults reproduce the deploy/ manifest behavior
//     (image repo, replicas 1, server tunables at the binary defaults,
//     peer-namespace label defaults),
//   - template guards: the air-gap contract is hard-coded (no SA token,
//     nonroot 65532, read-only rootfs, seccomp, 64Mi /tmp emptyDir),
//     NetworkPolicy ships egress: [] and the pod+namespace selector PAIR
//     for :8080 ingress with :9090 never admitted,
//   - rendered output (when helm is on PATH; the render tests skip
//     otherwise): the default render is ServiceAccount-free/zero-RBAC and
//     renders only Deployment + Service + NetworkPolicy; minimal values
//     omit empty flags; the bearer token is an existing-Secret reference
//     only, and a wrong value shape fails the render.
//
// addons/config-validator-mcp/deploy/ stays the operational source of
// truth and is intentionally untouched (issue #313, same decision as
// envoyegress-proctor #45 and egress-gate #301).
package configvalidatormcp

import (
	"archive/tar"
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

const chartDir = "."

func readFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(chartDir, name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(b)
}

func TestChartMetadata(t *testing.T) {
	var chart struct {
		APIVersion string `json:"apiVersion"`
		Name       string `json:"name"`
		Version    string `json:"version"`
	}
	if err := yaml.Unmarshal([]byte(readFile(t, "Chart.yaml")), &chart); err != nil {
		t.Fatalf("parse Chart.yaml: %v", err)
	}
	if chart.APIVersion != "v2" {
		t.Errorf("apiVersion = %q, want v2", chart.APIVersion)
	}
	if chart.Name != "config-validator-mcp" {
		t.Errorf("chart name = %q, want config-validator-mcp", chart.Name)
	}
	if chart.Version == "" {
		t.Error("chart version must be set")
	}

	// No crds/ directory: config-validator-mcp watches zero CRDs; Helm crds/
	// never upgrades anyway.
	if _, err := os.Stat(filepath.Join(chartDir, "crds")); err == nil {
		t.Error("chart must not ship a crds/ directory (config-validator-mcp watches zero CRDs)")
	}
}

func TestValuesDefaults(t *testing.T) {
	var v map[string]any
	if err := yaml.Unmarshal([]byte(readFile(t, "values.yaml")), &v); err != nil {
		t.Fatalf("parse values.yaml: %v", err)
	}
	image, _ := v["image"].(map[string]any)
	if image == nil || image["repository"] != "ghcr.io/wrossmorrow/agentrunner-config-validator-mcp" {
		t.Errorf("image.repository default = %v, want ghcr.io/wrossmorrow/agentrunner-config-validator-mcp", image)
	}
	if image == nil || toString(image["tag"]) == "" {
		t.Errorf("image.tag default must be set (got %v)", image)
	}
	// Server tunables must equal the addons/config-validator-mcp binary
	// defaults so the default render is semantically identical to deploy/.
	for key, want := range map[string]string{
		"replicas":                "1",
		"listenAddr":              ":8080",
		"healthAddr":              ":9090",
		"maxConcurrent":           "8",
		"validateTimeout":         "5s",
		"envoyBinDir":             "/usr/local/bin",
		"peerNamespaceLabelKey":   "agentrunner.io/config-validator-peers",
		"peerNamespaceLabelValue": "true",
	} {
		got, ok := v[key]
		if !ok {
			t.Errorf("values.yaml missing key %q", key)
			continue
		}
		if s := toString(got); s != want {
			t.Errorf("values.yaml %s = %q, want %q", key, s, want)
		}
	}
	// Resource bounds mirror deploy/deployment.yaml (limits 1 CPU / 512Mi).
	res, _ := v["resources"].(map[string]any)
	if res == nil {
		t.Fatal("values.yaml missing resources")
	}
	limits, _ := res["limits"].(map[string]any)
	if toString(limits["cpu"]) != "1" || toString(limits["memory"]) != "512Mi" {
		t.Errorf("resources.limits = %v, want cpu 1 / memory 512Mi", limits)
	}
	requests, _ := res["requests"].(map[string]any)
	if toString(requests["cpu"]) != "50m" || toString(requests["memory"]) != "64Mi" {
		t.Errorf("resources.requests = %v, want cpu 50m / memory 64Mi", requests)
	}
	// Auth is an existing-Secret reference only, off by default; the token
	// itself must never appear in values.
	auth, _ := v["authToken"].(map[string]any)
	if auth == nil {
		t.Fatal("values.yaml missing authToken block")
	}
	// Optional gateway-exclusive ingress selector defaults to empty maps:
	// the default render is unchanged (issue #387).
	gwIngress, _ := v["gatewayIngress"].(map[string]any)
	if gwIngress == nil {
		t.Fatal("values.yaml missing gatewayIngress block")
	}
	for _, key := range []string{"namespaceSelector", "podSelector"} {
		if got, ok := gwIngress[key]; !ok {
			t.Errorf("values.yaml missing gatewayIngress.%s", key)
		} else if m, ok := got.(map[string]any); !ok || len(m) != 0 {
			t.Errorf("gatewayIngress.%s default = %v, want empty map", key, got)
		}
	}
	if s := toString(auth["existingSecret"]); s != "" {
		t.Errorf("authToken.existingSecret default = %q, want empty (auth off by default)", s)
	}
	// The token itself is never carried in values: only a Secret reference.
	values := readFile(t, "values.yaml")
	if strings.Contains(values, "tokenValue") || strings.Contains(values, "secretData") {
		t.Error("values.yaml must carry only an existing-Secret reference, never inline token material")
	}
}

func toString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case int:
		return strconv.Itoa(x)
	default:
		b, _ := yaml.Marshal(v)
		return strings.TrimSpace(string(b))
	}
}

func TestTemplateGuards(t *testing.T) {
	netpol := readFile(t, filepath.Join("templates", "networkpolicy.yaml"))
	deployment := readFile(t, filepath.Join("templates", "deployment.yaml"))
	service := readFile(t, filepath.Join("templates", "service.yaml"))

	// NetworkPolicy: :8080 ingress from the pod+namespace selector PAIR
	// (a bare podSelector only matches pods in this namespace — the runner
	// namespaces must opt in with the peer label), strictly zero egress, and
	// :9090 never admitted.
	for _, needle := range []string{
		"podSelector:",
		"app.kubernetes.io/managed-by: agentrunner",
		"namespaceSelector:",
		".Values.peerNamespaceLabelKey",
		".Values.peerNamespaceLabelValue",
		".Values.gatewayIngress.namespaceSelector",
		".Values.gatewayIngress.podSelector",
		`include "config-validator-mcp.mcpPort"`,
		"egress: []",
	} {
		if !strings.Contains(netpol, needle) {
			t.Errorf("networkpolicy template missing %q", needle)
		}
	}
	if strings.Contains(netpol, "port: 9090") {
		t.Error("networkpolicy template must not admit :9090 ingress")
	}

	// Deployment: the air-gap contract is hard-coded, not parameterized.
	for _, needle := range []string{
		"automountServiceAccountToken: false",
		"enableServiceLinks: false",
		"runAsNonRoot: true",
		"runAsUser: 65532",
		"runAsGroup: 65532",
		"fsGroup: 65532",
		"defaultMode: 0440",
		"RuntimeDefault",
		"readOnlyRootFilesystem: true",
		"allowPrivilegeEscalation: false",
		"sizeLimit: 64Mi",
	} {
		if !strings.Contains(deployment, needle) {
			t.Errorf("deployment template missing %q", needle)
		}
	}
	// capabilities.drop: [ALL] (exact YAML block, not a substring accident).
	if !strings.Contains(deployment, "drop:\n                - ALL") {
		t.Error("deployment template must drop ALL capabilities")
	}
	// No serviceAccountName and no ServiceAccount object anywhere: the chart
	// must stay ServiceAccount-free (no RBAC).
	if strings.Contains(deployment, "serviceAccountName") {
		t.Error("deployment template must not set serviceAccountName (zero-RBAC posture)")
	}

	// Service: single mcp/8080 port with a listenAddr-derived targetPort;
	// :9090 is deliberately not advertised.
	if strings.Contains(service, "port: 9090") || strings.Contains(service, "targetPort: 9090") {
		t.Error("service template must not advertise :9090 (deploy/service.yaml semantics)")
	}
	if !strings.Contains(service, `include "config-validator-mcp.mcpPort"`) {
		t.Error("service targetPort must derive from listenAddr (no silent port desync)")
	}

	// Deployment: container ports derive from listenAddr/healthAddr so
	// overriding the addr flags cannot desync the wiring.
	if !strings.Contains(deployment, `include "config-validator-mcp.mcpPort"`) ||
		!strings.Contains(deployment, `include "config-validator-mcp.healthPort"`) {
		t.Error("deployment container ports must derive from listenAddr/healthAddr")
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

// renderDocs runs `helm template` with the given --set args and returns the
// rendered documents keyed by "<kind>/<name>".
func renderDocs(t *testing.T, setArgs ...string) map[string]map[string]any {
	t.Helper()
	args := append([]string{"template", "test-release", chartDir, "--namespace", "config-validator-mcp"}, setArgs...)
	out := runHelm(t, args...)
	docs := map[string]map[string]any{}
	for _, chunk := range parseDocs(out) {
		name, _ := chunk["metadata"].(map[string]any)["name"].(string)
		docs[chunk["kind"].(string)+"/"+name] = chunk
	}
	if len(docs) == 0 {
		t.Fatalf("helm template produced no documents:\n%s", out)
	}
	return docs
}

func TestHelmLint(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	runHelm(t, "lint", chartDir)
}

func TestRenderDefaults(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	docs := renderDocs(t)

	// Default render is exactly the workload: Deployment + Service +
	// NetworkPolicy. No RBAC objects, no cert-manager objects, no CRs (the
	// AgenticRunnerMCPServer wiring stays in deploy/mcpserver.yaml).
	wantDocs := map[string]bool{
		"Deployment/config-validator-mcp":    true,
		"Service/config-validator-mcp":       true,
		"NetworkPolicy/config-validator-mcp": true,
	}
	for key := range docs {
		if !wantDocs[key] {
			t.Errorf("unexpected object in default render: %s", key)
			continue
		}
		delete(wantDocs, key)
	}
	for key := range wantDocs {
		t.Errorf("missing %s in default render", key)
	}
	for _, forbidden := range []string{"ServiceAccount", "Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding", "Certificate", "Issuer", "AgenticRunnerMCPServer", "Job", "ConfigMap"} {
		for key := range docs {
			if strings.HasPrefix(key, forbidden+"/") {
				t.Errorf("default render must not produce %s (zero-RBAC, workload-only chart), found %s", forbidden, key)
			}
		}
	}

	// Service: ClusterIP, single mcp/8080 port, selector on
	// app.kubernetes.io/name only (deploy/service.yaml semantics).
	svc, ok := docs["Service/config-validator-mcp"]
	if !ok {
		t.Fatal("missing Service/config-validator-mcp")
	}
	ports := svc["spec"].(map[string]any)["ports"].([]any)
	if len(ports) != 1 {
		t.Fatalf("service must expose exactly one port, got %d", len(ports))
	}
	p := ports[0].(map[string]any)
	if p["port"] != float64(8080) || p["name"] != "mcp" {
		t.Errorf("service port = %v, want mcp/8080", p)
	}
	sel := svc["spec"].(map[string]any)["selector"].(map[string]any)
	if sel["app.kubernetes.io/name"] != "config-validator-mcp" || len(sel) != 1 {
		t.Errorf("service selector = %v, want app.kubernetes.io/name only (deploy/ semantics)", sel)
	}

	// NetworkPolicy: paired pod+namespace selectors on :8080, strictly zero
	// egress.
	np, ok := docs["NetworkPolicy/config-validator-mcp"]
	if !ok {
		t.Fatal("missing NetworkPolicy/config-validator-mcp")
	}
	spec := np["spec"].(map[string]any)
	ingress, _ := spec["ingress"].([]any)
	if len(ingress) != 1 {
		t.Fatalf("networkpolicy must have exactly one ingress rule, got %d", len(ingress))
	}
	rule := ingress[0].(map[string]any)
	if rulePorts := rule["ports"].([]any); len(rulePorts) != 1 ||
		rulePorts[0].(map[string]any)["port"] != float64(8080) {
		t.Errorf("ingress ports = %v, want [8080/TCP]", rule["ports"])
	}
	from := rule["from"].([]any)
	peer := from[0].(map[string]any)
	if _, ok := peer["podSelector"]; !ok {
		t.Error("ingress from rule must carry a podSelector (app.kubernetes.io/managed-by: agentrunner)")
	}
	nsSel, ok := peer["namespaceSelector"].(map[string]any)
	if !ok {
		t.Fatal("ingress from rule must pair the podSelector with a namespaceSelector (peer-namespace label)")
	}
	if nsSel["matchLabels"].(map[string]any)["agentrunner.io/config-validator-peers"] != "true" {
		t.Errorf("namespaceSelector = %v, want agentrunner.io/config-validator-peers: \"true\"", nsSel)
	}
	if egress, ok := spec["egress"].([]any); !ok || len(egress) != 0 {
		t.Errorf("networkpolicy egress = %v, want [] (strictly zero egress)", spec["egress"])
	}

	// Deployment: reference-manifest semantics (deploy/deployment.yaml).
	dep, ok := docs["Deployment/config-validator-mcp"]
	if !ok {
		t.Fatal("missing Deployment/config-validator-mcp")
	}
	podSpec := dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	if _, ok := podSpec["serviceAccountName"]; ok {
		t.Error("pod spec must not set serviceAccountName (zero-RBAC posture)")
	}
	if podSpec["automountServiceAccountToken"] != false {
		t.Error("automountServiceAccountToken must be false (air-gap contract)")
	}
	if podSpec["enableServiceLinks"] != false {
		t.Error("enableServiceLinks must be false (no namespace Service env injection)")
	}
	podSC := podSpec["securityContext"].(map[string]any)
	if podSC["runAsNonRoot"] != true || podSC["runAsUser"] != float64(65532) || podSC["runAsGroup"] != float64(65532) {
		t.Errorf("pod securityContext = %v, want runAsNonRoot 65532:65532", podSC)
	}
	// fsGroup pairs with the auth-token Secret volume's 0440 mode: the
	// kubelet writes Secret files root:root, so group ownership + group read
	// is what lets the nonroot user open the token.
	if podSC["fsGroup"] != float64(65532) {
		t.Errorf("pod securityContext fsGroup = %v, want 65532 (auth-token Secret readability)", podSC["fsGroup"])
	}
	if seccomp, _ := podSC["seccompProfile"].(map[string]any)["type"]; seccomp != "RuntimeDefault" {
		t.Errorf("seccompProfile = %v, want RuntimeDefault", seccomp)
	}
	containers := podSpec["containers"].([]any)
	if len(containers) != 1 {
		t.Fatalf("exactly one container expected, got %d", len(containers))
	}
	c := containers[0].(map[string]any)
	if c["image"] != "ghcr.io/wrossmorrow/agentrunner-config-validator-mcp:latest" {
		t.Errorf("image = %v, want the default image", c["image"])
	}
	// Server tunables render with the binary defaults.
	args := toStringSlice(c["args"])
	for _, want := range []string{
		"--listen-addr=:8080",
		"--health-addr=:9090",
		"--max-concurrent=8",
		"--validate-timeout=5s",
	} {
		if !containsString(args, want) {
			t.Errorf("deployment args missing %q (got %v)", want, args)
		}
	}
	// No auth wiring and no ENVOY_BIN override by default.
	for _, arg := range args {
		if strings.HasPrefix(arg, "--auth-token-file") {
			t.Errorf("default render must not wire --auth-token-file (authToken.existingSecret empty), found %q", arg)
		}
	}
	env := envMap(c["env"])
	if env["CONFIG_VALIDATOR_ENVOY_BIN_DIR"] != "/usr/local/bin" {
		t.Errorf("CONFIG_VALIDATOR_ENVOY_BIN_DIR = %q, want /usr/local/bin", env["CONFIG_VALIDATOR_ENVOY_BIN_DIR"])
	}
	if _, ok := env["ENVOY_BIN"]; ok {
		t.Error("ENVOY_BIN must not be set by default (envoyBin empty)")
	}
	csc := c["securityContext"].(map[string]any)
	if csc["readOnlyRootFilesystem"] != true || csc["allowPrivilegeEscalation"] != false {
		t.Errorf("container securityContext = %v, want readOnlyRootFilesystem + no privilege escalation", csc)
	}
	caps, _ := csc["capabilities"].(map[string]any)
	if !containsString(toStringSlice(caps["drop"]), "ALL") {
		t.Errorf("container capabilities drop = %v, want [ALL]", caps)
	}
	// Probes on the :9090 health listener; size-limited /tmp emptyDir; no
	// Secret-backed volumes by default.
	for _, probe := range []string{"readinessProbe", "livenessProbe"} {
		pr := c[probe].(map[string]any)["httpGet"].(map[string]any)
		if pr["path"] != "/healthz" || pr["port"] != "health" {
			t.Errorf("%s httpGet = %v, want /healthz on the health port", probe, pr)
		}
	}
	volumes := podSpec["volumes"].([]any)
	var tmpFound bool
	for _, vol := range volumes {
		v := vol.(map[string]any)
		switch v["name"] {
		case "tmp":
			tmpFound = true
			if v["emptyDir"].(map[string]any)["sizeLimit"] != "64Mi" {
				t.Errorf("tmp emptyDir sizeLimit = %v, want 64Mi", v["emptyDir"])
			}
		case "auth-token":
			t.Error("default render must not mount an auth-token Secret volume")
		}
	}
	if !tmpFound {
		t.Errorf("deployment volumes missing tmp emptyDir, got %v", volumes)
	}
}

func TestRenderMinimalValues(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	docs := renderDocs(t,
		"--set", "image.tag=test",
		"--set", "listenAddr=", "--set", "healthAddr=",
		"--set", "maxConcurrent=", "--set", "validateTimeout=",
		"--set", "envoyBinDir=", "--set", "envoyBin=/usr/local/bin/envoy-1.38")

	dep := docs["Deployment/config-validator-mcp"]
	if dep == nil {
		t.Fatal("missing Deployment/config-validator-mcp")
	}
	c := dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)
	if c["image"] != "ghcr.io/wrossmorrow/agentrunner-config-validator-mcp:test" {
		t.Errorf("image = %v, want the --set tag override applied", c["image"])
	}
	// Empty tunables omit the flag entirely (binary default applies).
	args := toStringSlice(c["args"])
	for _, want := range []string{"--listen-addr=", "--health-addr=", "--max-concurrent=", "--validate-timeout="} {
		if containsString(args, want) {
			t.Errorf("empty server tunable must omit the flag, found %q in %v", want, args)
		}
	}
	// envoyBin flips to the ENVOY_BIN env passthrough.
	env := envMap(c["env"])
	if env["ENVOY_BIN"] != "/usr/local/bin/envoy-1.38" {
		t.Errorf("ENVOY_BIN = %q, want the envoyBin override", env["ENVOY_BIN"])
	}
	if _, ok := env["CONFIG_VALIDATOR_ENVOY_BIN_DIR"]; ok {
		t.Error("empty envoyBinDir must omit CONFIG_VALIDATOR_ENVOY_BIN_DIR")
	}
}

func TestRenderAuthToken(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	docs := renderDocs(t, "--set", "authToken.existingSecret=validator-token")
	dep := docs["Deployment/config-validator-mcp"]
	if dep == nil {
		t.Fatal("missing Deployment/config-validator-mcp")
	}
	podSpec := dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	c := podSpec["containers"].([]any)[0].(map[string]any)
	args := toStringSlice(c["args"])
	if !containsString(args, "--auth-token-file=/etc/config-validator-mcp/auth/token") {
		t.Errorf("authToken.existingSecret set must wire --auth-token-file, got args %v", args)
	}
	// The pod must set fsGroup so the group-readable token file is openable
	// by the nonroot container user (the kubelet writes Secret files root:root).
	if podSC := podSpec["securityContext"].(map[string]any); podSC["fsGroup"] != float64(65532) {
		t.Errorf("auth-enabled pod must set fsGroup 65532, got securityContext %v", podSC)
	}
	var secretFound bool
	for _, vol := range podSpec["volumes"].([]any) {
		v := vol.(map[string]any)
		if v["name"] != "auth-token" {
			continue
		}
		secretFound = true
		sec := v["secret"].(map[string]any)
		if sec["secretName"] != "validator-token" {
			t.Errorf("auth-token volume secretName = %v, want validator-token", sec["secretName"])
		}
		// 0440: group (fsGroup 65532) read — 0400 alone leaves UID 65532 with
		// EACCES on the root-owned kubelet-written file and the pod crashloops.
		if sec["defaultMode"] != float64(288) { // 0440
			t.Errorf("auth-token volume defaultMode = %v, want 0440 (288) paired with fsGroup", sec["defaultMode"])
		}
		items := sec["items"].([]any)
		item := items[0].(map[string]any)
		if item["key"] != "token" || item["path"] != "token" {
			t.Errorf("auth-token volume item = %v, want key token -> path token", item)
		}
	}
	if !secretFound {
		t.Error("authToken.existingSecret set must mount the Secret at /etc/config-validator-mcp/auth")
	}

	// A wrong value shape must fail the render cleanly (authToken is a map,
	// not a scalar), rather than silently dropping auth.
	cmd := exec.Command("helm", "template", "test-release", chartDir, "--namespace", "config-validator-mcp",
		"--set", "authToken=bogus")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err == nil {
		t.Fatal("helm template must fail when authToken is not a map (wrong value shape)")
	}
}

// TestRenderCustomPorts guards the review finding that listenAddr/healthAddr
// were free-form values while ports/probes/Service/NetworkPolicy were
// hardcoded: the whole port wiring must follow the addr values so a
// non-default port cannot silently blackhole.
// TestRenderGatewayIngress guards the issue-#387 optional ingress peer
// selector: with gatewayIngress.namespaceSelector AND podSelector both set,
// the NetworkPolicy admits :8080 exclusively from the mcp-gateway pods
// (the default runner-pod peer rule is replaced) and the render does NOT
// require the peer-namespace label pair. Unset keeps the default render
// byte-identical; a half-configured selector fails the render.
func TestRenderGatewayIngress(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	docs := renderDocs(t,
		"--set-json", `gatewayIngress.namespaceSelector={"kubernetes.io/metadata.name":"mcp-gateway"}`,
		"--set-json", `gatewayIngress.podSelector={"app.kubernetes.io/name":"mcp-gateway"}`,
		// The peer-namespace pair is emptied too: gateway-exclusive mode must
		// not require it (no fail when the default rule is not rendered).
		"--set", "peerNamespaceLabelKey=", "--set", "peerNamespaceLabelValue=")

	np, ok := docs["NetworkPolicy/config-validator-mcp"]
	if !ok {
		t.Fatal("missing NetworkPolicy/config-validator-mcp")
	}
	spec := np["spec"].(map[string]any)
	ingress, _ := spec["ingress"].([]any)
	if len(ingress) != 1 {
		t.Fatalf("gateway-exclusive networkpolicy must have exactly one ingress rule, got %d", len(ingress))
	}
	rule := ingress[0].(map[string]any)
	if rulePorts := rule["ports"].([]any); len(rulePorts) != 1 ||
		rulePorts[0].(map[string]any)["port"] != float64(8080) {
		t.Errorf("ingress ports = %v, want [8080/TCP] (still follows listenAddr)", rule["ports"])
	}
	from := rule["from"].([]any)
	if len(from) != 1 {
		t.Fatalf("gateway-exclusive ingress must admit exactly one peer, got %d", len(from))
	}
	peer := from[0].(map[string]any)
	podSel, _ := peer["podSelector"].(map[string]any)["matchLabels"].(map[string]any)
	if podSel == nil || podSel["app.kubernetes.io/name"] != "mcp-gateway" || len(podSel) != 1 {
		t.Errorf("podSelector matchLabels = %v, want app.kubernetes.io/name: mcp-gateway only", podSel)
	}
	nsSel, _ := peer["namespaceSelector"].(map[string]any)["matchLabels"].(map[string]any)
	if nsSel == nil || nsSel["kubernetes.io/metadata.name"] != "mcp-gateway" || len(nsSel) != 1 {
		t.Errorf("namespaceSelector matchLabels = %v, want kubernetes.io/metadata.name: mcp-gateway only", nsSel)
	}
	// The default runner-pod rule must be gone (exclusive = replace).
	if strings.Contains(netpolBody(np), "app.kubernetes.io/managed-by: agentrunner") {
		t.Error("gateway-exclusive render must not keep the default runner-pod rule")
	}
	// Zero egress is unchanged.
	if egress, ok := spec["egress"].([]any); !ok || len(egress) != 0 {
		t.Errorf("networkpolicy egress = %v, want [] (strictly zero egress)", spec["egress"])
	}

	// Half-configured selector fails the render (namespaceSelector without
	// podSelector).
	cmd := exec.Command("helm", "template", "test-release", chartDir,
		"--namespace", "config-validator-mcp",
		"--set-json", `gatewayIngress.namespaceSelector={"kubernetes.io/metadata.name":"mcp-gateway"}`)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err == nil {
		t.Fatal("helm template must fail when only one of gatewayIngress.{namespaceSelector,podSelector} is set")
	}
}

// netpolBody re-marshals a rendered NetworkPolicy to text for substring checks.
func netpolBody(np map[string]any) string {
	b, _ := yaml.Marshal(np["spec"])
	return string(b)
}

func TestRenderCustomPorts(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	docs := renderDocs(t, "--set", "listenAddr=:8081", "--set", "healthAddr=:9091")

	dep := docs["Deployment/config-validator-mcp"]
	if dep == nil {
		t.Fatal("missing Deployment/config-validator-mcp")
	}
	podSpec := dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	c := podSpec["containers"].([]any)[0].(map[string]any)
	ports := map[string]float64{}
	for _, item := range c["ports"].([]any) {
		p := item.(map[string]any)
		ports[p["name"].(string)] = p["containerPort"].(float64)
	}
	if ports["mcp"] != 8081 || ports["health"] != 9091 {
		t.Errorf("container ports = %v, want mcp 8081 / health 9091", ports)
	}
	args := toStringSlice(c["args"])
	if !containsString(args, "--listen-addr=:8081") || !containsString(args, "--health-addr=:9091") {
		t.Errorf("deployment args missing the custom addr flags: %v", args)
	}
	// Probes use the named health port, so they follow automatically.
	for _, probe := range []string{"readinessProbe", "livenessProbe"} {
		pr := c[probe].(map[string]any)["httpGet"].(map[string]any)
		if pr["port"] != "health" {
			t.Errorf("%s must probe the named health port, got %v", probe, pr)
		}
	}

	svc := docs["Service/config-validator-mcp"]
	if svc == nil {
		t.Fatal("missing Service/config-validator-mcp")
	}
	svcPorts := svc["spec"].(map[string]any)["ports"].([]any)
	sp := svcPorts[0].(map[string]any)
	if sp["targetPort"].(float64) != 8081 {
		t.Errorf("service targetPort = %v, want 8081 (derived from listenAddr)", sp["targetPort"])
	}

	np := docs["NetworkPolicy/config-validator-mcp"]
	if np == nil {
		t.Fatal("missing NetworkPolicy/config-validator-mcp")
	}
	ingress := np["spec"].(map[string]any)["ingress"].([]any)
	if got := ingress[0].(map[string]any)["ports"].([]any)[0].(map[string]any)["port"].(float64); got != 8081 {
		t.Errorf("networkpolicy ingress port = %v, want 8081 (derived from listenAddr)", got)
	}

	// An addr that does not end in :<port> must fail the render rather than
	// silently desync the wiring.
	cmd := exec.Command("helm", "template", "test-release", chartDir, "--namespace", "config-validator-mcp",
		"--set", "listenAddr=8081abc")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err == nil {
		t.Fatal("helm template must fail when listenAddr does not end in :<port>")
	}
}

func TestRenderPeerLabelParameterized(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	docs := renderDocs(t,
		"--set", "peerNamespaceLabelKey=example.io/peers",
		"--set", "peerNamespaceLabelValue=yes")
	np := docs["NetworkPolicy/config-validator-mcp"]
	if np == nil {
		t.Fatal("missing NetworkPolicy/config-validator-mcp")
	}
	ingress := np["spec"].(map[string]any)["ingress"].([]any)
	from := ingress[0].(map[string]any)["from"].([]any)
	nsSel := from[0].(map[string]any)["namespaceSelector"].(map[string]any)
	if nsSel["matchLabels"].(map[string]any)["example.io/peers"] != "yes" {
		t.Errorf("namespaceSelector = %v, want example.io/peers: \"yes\"", nsSel)
	}

	// The render must fail when the peer label key is empty (fail closed:
	// an unfiltered namespaceSelector would admit the whole cluster).
	cmd := exec.Command("helm", "template", "test-release", chartDir, "--namespace", "config-validator-mcp",
		"--set", "peerNamespaceLabelKey=")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err == nil {
		t.Fatal("helm template must fail when peerNamespaceLabelKey is empty")
	}
}

func TestPackageShipsNoCRDs(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	dir := t.TempDir()
	runHelm(t, "package", chartDir, "--destination", dir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected one chart package, got %v", entries)
	}
	f, err := os.Open(filepath.Join(dir, entries[0].Name()))
	if err != nil {
		t.Fatalf("open package: %v", err)
	}
	defer f.Close()
	tr := tar.NewReader(f)
	for {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		if strings.HasPrefix(filepath.ToSlash(hdr.Name), "config-validator-mcp/crds") {
			t.Errorf("chart package must not contain crds/ entries, found %q", hdr.Name)
		}
	}
}

// --- helpers ---

// parseDocs splits raw `helm template` output into YAML documents.
func parseDocs(out string) []map[string]any {
	var docs []map[string]any
	for _, chunk := range strings.Split(out, "\n---") {
		if !strings.Contains(chunk, "apiVersion:") {
			continue
		}
		var doc map[string]any
		if err := yaml.Unmarshal([]byte(chunk), &doc); err != nil || doc["kind"] == nil {
			continue
		}
		docs = append(docs, doc)
	}
	return docs
}

func toStringSlice(v any) []string {
	items, _ := v.([]any)
	out := make([]string, 0, len(items))
	for _, item := range items {
		switch x := item.(type) {
		case string:
			out = append(out, x)
		default:
			out = append(out, toString(x))
		}
	}
	return out
}

func containsString(haystack []string, needle string) bool {
	for _, s := range haystack {
		if s == needle {
			return true
		}
	}
	return false
}

// envMap flattens a container env list into a name -> value map.
func envMap(v any) map[string]string {
	out := map[string]string{}
	items, _ := v.([]any)
	for _, item := range items {
		e, _ := item.(map[string]any)
		name, _ := e["name"].(string)
		out[name] = toString(e["value"])
	}
	return out
}
