// Structural tests for the usage-sink Helm chart (issue #314).
//
// The chart is the first real packaging of addons/usage-sink (there is no
// deploy/ directory to mirror); the defaults codify the wiring documented in
// addons/usage-sink/README.md. These tests guard the invariants the chart
// must not regress:
//
//   - chart identity: name usage-sink, and NO crds/ directory,
//   - values.yaml defaults reproduce the documented binary defaults
//     (alsPort :50051, healthPort :9090, mode stdout, flushInterval 60s,
//     onlyAIGateway true, duckdbPath /tmp/usage.duckdb, gateway namespace
//     ai-gateway, empty motherduck defaults),
//   - template guards: NO RBAC objects of any kind,
//     automountServiceAccountToken: false, hardened container
//     (readOnlyRootFilesystem, drop ALL), h2c appProtocol on the Service,
//     peer gateway namespaceSelector rendered from values, and the
//     MotherDuck token rendered ONLY from a Secret reference,
//   - rendered output (when helm is on PATH; the render tests skip
//     otherwise): the default render omits MOTHERDUCK_TOKEN/MOTHERDUCK_DATABASE
//     entirely, motherduck.existingSecret wires the env through a
//     secretKeyRef, helm lint + helm package (no crds/) pass.
package usagesink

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
	if chart.Name != "usage-sink" {
		t.Errorf("chart name = %q, want usage-sink", chart.Name)
	}
	if chart.Version == "" {
		t.Error("chart version must be set")
	}

	// No crds/ directory: usage-sink watches zero CRDs; Helm crds/ never
	// upgrades anyway.
	if _, err := os.Stat(filepath.Join(chartDir, "crds")); err == nil {
		t.Error("chart must not ship a crds/ directory (usage-sink watches zero CRDs)")
	}
}

func TestValuesDefaults(t *testing.T) {
	v := parseValues(t)
	image, _ := v["image"].(map[string]any)
	if image == nil || image["repository"] != "ghcr.io/wrossmorrow/agentrunner-usage-sink" {
		t.Errorf("image.repository default = %v, want ghcr.io/wrossmorrow/agentrunner-usage-sink", image)
	}
	if image == nil || toString(image["tag"]) != "latest" {
		t.Errorf("image.tag default = %v, want latest", image)
	}
	if image == nil || toString(image["pullPolicy"]) != "IfNotPresent" {
		t.Errorf("image.pullPolicy default = %v, want IfNotPresent", image)
	}

	// Defaults must equal the documented binary defaults so the default
	// render matches the addons/usage-sink README env-var table.
	for key, want := range map[string]string{
		"alsPort":       "50051",  // USAGE_SINK_GRPC_ADDR :50051
		"healthPort":    "9090",   // USAGE_SINK_HTTP_ADDR :9090
		"mode":          "stdout", // USAGE_SINK_MODE default
		"duckdbPath":    "/tmp/usage.duckdb",
		"flushInterval": "60s",  // USAGE_SINK_FLUSH_INTERVAL
		"onlyAIGateway": "true", // USAGE_SINK_ONLY_AI_GATEWAY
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
	if got := toString(v["gateway"].(map[string]any)["namespace"]); got != "ai-gateway" {
		t.Errorf("gateway.namespace = %q, want ai-gateway (README sample namespace)", got)
	}

	// MotherDuck defaults must be unset (stdout/duckdb-only posture).
	md, _ := v["motherduck"].(map[string]any)
	if md == nil {
		t.Fatal("values.yaml missing motherduck block")
	}
	for _, key := range []string{"database", "existingSecret"} {
		if got := toString(md[key]); got != "" {
			t.Errorf("motherduck.%s default = %q, want empty (MotherDuck opt-in only)", key, got)
		}
	}
	if md["existingSecretKey"] == nil || toString(md["existingSecretKey"]) == "" {
		t.Errorf("motherduck.existingSecretKey must have a default key name, got %v", md["existingSecretKey"])
	}
	// No inline token value anywhere in values: the token flows through a
	// Secret reference only. Structural check: the motherduck block may
	// carry no key beyond database/existingSecret/existingSecretKey, and
	// no value in the block may look like a token assignment.
	allowed := map[string]bool{"database": true, "existingSecret": true, "existingSecretKey": true}
	for key, val := range md {
		if !allowed[key] {
			t.Errorf("motherduck block must not carry key %q (MotherDuck credentials via Secret reference only)", key)
		}
		if strings.Contains(strings.ToLower(toString(val)), "motherduckt") ||
			strings.Contains(strings.ToLower(toString(val)), "motherduck_token") {
			t.Errorf("motherduck.%s must never carry a MotherDuck token value (Secret reference only)", key)
		}
	}
}

func parseValues(t *testing.T) map[string]any {
	t.Helper()
	var v map[string]any
	if err := yaml.Unmarshal([]byte(readFile(t, "values.yaml")), &v); err != nil {
		t.Fatalf("parse values.yaml: %v", err)
	}
	return v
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

// TestNoRBACAnywhere guards the zero-RBAC posture: the sink talks to
// MotherDuck directly, never the Kubernetes API, so no template may define
// or reference RBAC objects, and the Deployment must never mount a token.
func TestNoRBACAnywhere(t *testing.T) {
	entries, err := os.ReadDir(filepath.Join(chartDir, "templates"))
	if err != nil {
		t.Fatalf("read templates dir: %v", err)
	}
	forbidden := []string{
		"kind: ServiceAccount", "kind: Role\n", "kind: RoleBinding",
		"kind: ClusterRole", "kind: ClusterRoleBinding",
		"serviceAccountName:", "rules:",
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		body := readFile(t, filepath.Join("templates", e.Name()))
		for _, f := range forbidden {
			if strings.Contains(body, f) {
				t.Errorf("template %s contains forbidden RBAC construct %q (zero-RBAC chart)", e.Name(), strings.TrimSpace(f))
			}
		}
	}

	deployment := readFile(t, filepath.Join("templates", "deployment.yaml"))
	for _, needle := range []string{
		"automountServiceAccountToken: false",
		"enableServiceLinks: false",
		"runAsNonRoot: true",
		"fsGroup: 65532",
		"readOnlyRootFilesystem: true",
		"allowPrivilegeEscalation: false",
		"RuntimeDefault",
		"emptyDir:",
		"mountPath: /tmp",
		"secretKeyRef:",
	} {
		if !strings.Contains(deployment, needle) {
			t.Errorf("deployment template missing %q", needle)
		}
	}
	// drop ALL capabilities.
	if !strings.Contains(deployment, "drop:\n                - ALL") {
		t.Error("deployment container must drop ALL capabilities")
	}
	// The token must be sourced from a Secret reference, never a literal:
	// MOTHERDUCK_TOKEN may only appear inside the valueFrom/secretKeyRef
	// branch keyed on motherduck.existingSecret.
	if strings.Contains(deployment, ".Values.motherduck.token") {
		t.Error("deployment must not read an inline motherduck token value")
	}
	if !strings.Contains(deployment, ".Values.motherduck.existingSecret") {
		t.Error("MOTHERDUCK_TOKEN must render only from a motherduck.existingSecret reference")
	}
	// MotherDuck database validated against the README charset.
	if !strings.Contains(deployment, `regexMatch "^[A-Za-z0-9_-]+$"`) {
		t.Error("motherduck.database must be validated against [A-Za-z0-9_-]+ at render time")
	}
}

func TestTemplateGuards(t *testing.T) {
	service := readFile(t, filepath.Join("templates", "service.yaml"))
	netpol := readFile(t, filepath.Join("templates", "networkpolicy.yaml"))

	// Service: h2c appProtocol on the ALS port (Envoy Gateway requirement
	// for ALS backendRefs); :9090 is not advertised.
	for _, needle := range []string{
		"name: grpc-als",
		"appProtocol: kubernetes.io/h2c",
		".Values.alsPort",
	} {
		if !strings.Contains(service, needle) {
			t.Errorf("service template missing %q", needle)
		}
	}
	if strings.Contains(service, ".Values.healthPort") {
		t.Error("service must not advertise the :9090 health/metrics port (default-denied)")
	}

	// NetworkPolicy: Ingress-only posture (policyTypes: [Ingress], egress
	// unrestricted per the README sample), :50051 from Envoy proxy pods
	// selected by owning-gateway-namespace, gateway namespace rendered from
	// values (podSelector + namespaceSelector pair).
	for _, needle := range []string{
		"policyTypes:",
		"- Ingress",
		"gateway.envoyproxy.io/owning-gateway-namespace:",
		"namespaceSelector:",
		".Values.gateway.namespace",
		".Values.alsPort",
	} {
		if !strings.Contains(netpol, needle) {
			t.Errorf("networkpolicy template missing %q", needle)
		}
	}
	if !strings.Contains(netpol, "policyTypes:\n    - Ingress") {
		t.Error("networkpolicy must keep policyTypes: [Ingress] only (egress unrestricted, README sample posture)")
	}
	if strings.Contains(netpol, "    - Egress\n") {
		t.Error("networkpolicy must not declare an Egress policyType (egress stays unrestricted)")
	}
	if strings.Contains(netpol, ".Values.healthPort") {
		t.Error("networkpolicy must not admit :9090 ingress (stays default-denied)")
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
	args := append([]string{"template", "test-release", chartDir, "--namespace", "ai-gateway"}, setArgs...)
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

// containerOf returns the single container of a rendered Deployment.
func containerOf(t *testing.T, dep map[string]any) map[string]any {
	t.Helper()
	if dep == nil {
		t.Fatal("missing Deployment/usage-sink")
	}
	podSpec := dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	containers := podSpec["containers"].([]any)
	if len(containers) != 1 {
		t.Fatalf("exactly one container expected, got %d", len(containers))
	}
	return containers[0].(map[string]any)
}

// envMap indexes a container's env entries by name.
func envMap(c map[string]any) map[string]map[string]any {
	env, _ := c["env"].([]any)
	out := map[string]map[string]any{}
	for _, e := range env {
		if em, ok := e.(map[string]any); ok {
			if name, ok := em["name"].(string); ok {
				out[name] = em
			}
		}
	}
	return out
}

func TestRenderDefaults(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	docs := renderDocs(t)

	// Exactly three objects: Deployment + Service + NetworkPolicy. No
	// ServiceAccount/Role/RoleBinding, no cert-manager objects.
	for key := range docs {
		kind := strings.SplitN(key, "/", 2)[0]
		switch kind {
		case "Deployment", "Service", "NetworkPolicy":
		default:
			t.Errorf("default render must ship Deployment/Service/NetworkPolicy only, found %s", key)
		}
	}
	if _, ok := docs["Deployment/usage-sink"]; !ok {
		t.Fatal("missing Deployment/usage-sink")
	}
	if _, ok := docs["Service/usage-sink"]; !ok {
		t.Fatal("missing Service/usage-sink")
	}
	if _, ok := docs["NetworkPolicy/usage-sink"]; !ok {
		t.Fatal("missing NetworkPolicy/usage-sink")
	}

	// Deployment: zero-RBAC + hardened posture.
	dep := docs["Deployment/usage-sink"]
	podSpec := dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	if sa, ok := podSpec["serviceAccountName"]; ok {
		t.Errorf("serviceAccountName = %v, want unset (zero-RBAC chart)", sa)
	}
	if podSpec["automountServiceAccountToken"] != false {
		t.Error("automountServiceAccountToken must be false (no Kubernetes API access)")
	}
	if podSpec["enableServiceLinks"] != false {
		t.Error("enableServiceLinks must be false (no namespace Service env injection)")
	}
	podSC := podSpec["securityContext"].(map[string]any)
	if podSC["runAsNonRoot"] != true {
		t.Errorf("pod securityContext = %v, want runAsNonRoot", podSC)
	}
	if seccomp, _ := podSC["seccompProfile"].(map[string]any)["type"]; seccomp != "RuntimeDefault" {
		t.Errorf("seccompProfile = %v, want RuntimeDefault", seccomp)
	}
	// fsGroup must be 65532 so the kubelet-created /tmp emptyDir is writable
	// by the nonroot uid in mode=duckdb|both (MkdirAll(/tmp/duckdb_ext)).
	if podSC["fsGroup"] != float64(65532) {
		t.Errorf("pod securityContext fsGroup = %v, want 65532 (/tmp emptyDir writability)", podSC["fsGroup"])
	}
	c := containerOf(t, dep)
	if c["image"] != "ghcr.io/wrossmorrow/agentrunner-usage-sink:latest" {
		t.Errorf("image = %v, want the default image", c["image"])
	}
	csc := c["securityContext"].(map[string]any)
	if csc["readOnlyRootFilesystem"] != true || csc["allowPrivilegeEscalation"] != false {
		t.Errorf("container securityContext = %v, want readOnlyRootFilesystem + no privilege escalation", csc)
	}
	caps, _ := csc["capabilities"].(map[string]any)
	if !containsString(toStringSlice(caps["drop"]), "ALL") {
		t.Errorf("container capabilities drop = %v, want [ALL]", caps)
	}
	// /tmp emptyDir backs the DuckDB buffer; sized by tmpSizeLimit.
	var tmpDir bool
	for _, vol := range podSpec["volumes"].([]any) {
		v := vol.(map[string]any)
		if v["name"] == "tmp" {
			tmpDir = true
			if _, ok := v["emptyDir"]; !ok {
				t.Errorf("tmp volume must be an emptyDir, got %v", v)
			}
		}
	}
	if !tmpDir {
		t.Error("deployment must carry a /tmp emptyDir (USAGE_SINK_DUCKDB_PATH)")
	}
	for _, m := range c["volumeMounts"].([]any) {
		mv := m.(map[string]any)
		if mv["name"] == "tmp" && mv["mountPath"] != "/tmp" {
			t.Errorf("tmp mountPath = %v, want /tmp", mv["mountPath"])
		}
	}
	// Probes on the health port.
	for _, probe := range []string{"readinessProbe", "livenessProbe"} {
		pr := c[probe].(map[string]any)["httpGet"].(map[string]any)
		if pr["path"] != "/healthz" || pr["port"] != "health" {
			t.Errorf("%s httpGet = %v, want /healthz on the health port", probe, pr)
		}
	}

	// Env: documented defaults wired from values; stdout/duckdb-only
	// posture — no MOTHERDUCK_* env at all in the default render.
	env := envMap(c)
	for name, want := range map[string]string{
		"USAGE_SINK_MODE":            "stdout",
		"USAGE_SINK_GRPC_ADDR":       ":50051",
		"USAGE_SINK_HTTP_ADDR":       ":9090",
		"USAGE_SINK_DUCKDB_PATH":     "/tmp/usage.duckdb",
		"USAGE_SINK_FLUSH_INTERVAL":  "60s",
		"USAGE_SINK_ONLY_AI_GATEWAY": "true",
	} {
		e, ok := env[name]
		if !ok {
			t.Errorf("default render missing env %s", name)
			continue
		}
		if got := toString(e["value"]); got != want {
			t.Errorf("env %s = %q, want %q", name, got, want)
		}
		if _, inline := e["valueFrom"]; inline {
			t.Errorf("env %s must be a plain value, got %v", name, e)
		}
	}
	for _, forbidden := range []string{"MOTHERDUCK_TOKEN", "MOTHERDUCK_DATABASE"} {
		if _, ok := env[forbidden]; ok {
			t.Errorf("default render (no MotherDuck) must omit %s entirely", forbidden)
		}
	}

	// Service: exactly one port — grpc-als with the h2c appProtocol that
	// Envoy Gateway ALS backendRefs require.
	svc, ok := docs["Service/usage-sink"]
	if !ok {
		t.Fatal("missing Service/usage-sink")
	}
	ports := svc["spec"].(map[string]any)["ports"].([]any)
	if len(ports) != 1 {
		t.Fatalf("service must expose exactly one port, got %d", len(ports))
	}
	p := ports[0].(map[string]any)
	if p["name"] != "grpc-als" || p["port"] != float64(50051) {
		t.Errorf("service port = %v, want grpc-als/50051", p)
	}
	if p["appProtocol"] != "kubernetes.io/h2c" {
		t.Errorf("service port appProtocol = %v, want kubernetes.io/h2c (Envoy Gateway ALS requirement)", p["appProtocol"])
	}

	// NetworkPolicy: Ingress-only, :50051 from Envoy proxy pods in the
	// gateway namespace, egress unrestricted.
	np, ok := docs["NetworkPolicy/usage-sink"]
	if !ok {
		t.Fatal("missing NetworkPolicy/usage-sink")
	}
	spec := np["spec"].(map[string]any)
	if types := toStringSlice(spec["policyTypes"]); len(types) != 1 || types[0] != "Ingress" {
		t.Errorf("policyTypes = %v, want [Ingress] only (egress unrestricted, README sample posture)", spec["policyTypes"])
	}
	ingress, _ := spec["ingress"].([]any)
	if len(ingress) != 1 {
		t.Fatalf("networkpolicy must have exactly one ingress rule, got %d", len(ingress))
	}
	rule := ingress[0].(map[string]any)
	from := rule["from"].([]any)
	peer := from[0].(map[string]any)
	podSel, ok := peer["podSelector"].(map[string]any)
	if !ok {
		t.Fatal("ingress from rule must carry a podSelector (gateway.envoyproxy.io/owning-gateway-namespace)")
	}
	if podSel["matchLabels"].(map[string]any)["gateway.envoyproxy.io/owning-gateway-namespace"] != "ai-gateway" {
		t.Errorf("podSelector = %v, want owning-gateway-namespace: ai-gateway", podSel)
	}
	nsSel, ok := peer["namespaceSelector"].(map[string]any)
	if !ok {
		t.Fatal("ingress from rule must pair the podSelector with a namespaceSelector (rendered from gateway.namespace)")
	}
	if nsSel["matchLabels"].(map[string]any)["kubernetes.io/metadata.name"] != "ai-gateway" {
		t.Errorf("namespaceSelector = %v, want kubernetes.io/metadata.name: ai-gateway", nsSel)
	}
	rulePorts := rule["ports"].([]any)
	if len(rulePorts) != 1 || rulePorts[0].(map[string]any)["port"] != float64(50051) {
		t.Errorf("ingress ports = %v, want :50051 only (:9090 stays default-denied)", rule["ports"])
	}
}

func TestRenderMotherDuck(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	docs := renderDocs(t,
		"--set", "motherduck.existingSecret=md-token",
		"--set", "motherduck.database=usage",
		"--set", "mode=duckdb")
	c := containerOf(t, docs["Deployment/usage-sink"])
	env := envMap(c)

	if got := toString(env["MOTHERDUCK_DATABASE"]["value"]); got != "usage" {
		t.Errorf("MOTHERDUCK_DATABASE = %q, want usage", got)
	}
	tok, ok := env["MOTHERDUCK_TOKEN"]
	if !ok {
		t.Fatal("MOTHERDUCK_TOKEN env missing with motherduck.existingSecret set")
	}
	if _, inline := tok["value"]; inline {
		t.Error("MOTHERDUCK_TOKEN must never render as a literal value")
	}
	ref, _ := tok["valueFrom"].(map[string]any)["secretKeyRef"].(map[string]any)
	if ref == nil {
		t.Fatalf("MOTHERDUCK_TOKEN must wire through secretKeyRef, got %v", tok)
	}
	if ref["name"] != "md-token" || ref["key"] != "token" {
		t.Errorf("secretKeyRef = %v, want name md-token key token", ref)
	}
	// The database must flow through when set even though the token Secret
	// is external; mode override must apply.
	if got := toString(env["USAGE_SINK_MODE"]["value"]); got != "duckdb" {
		t.Errorf("USAGE_SINK_MODE = %q, want duckdb", got)
	}

	// Custom secret key renders through.
	docs = renderDocs(t,
		"--set", "motherduck.existingSecret=other-secret",
		"--set", "motherduck.database=usage",
		"--set", "motherduck.existingSecretKey=motherduck_token",
		"--set", "mode=duckdb")
	env = envMap(containerOf(t, docs["Deployment/usage-sink"]))
	ref, _ = env["MOTHERDUCK_TOKEN"]["valueFrom"].(map[string]any)["secretKeyRef"].(map[string]any)
	if ref == nil || ref["name"] != "other-secret" || ref["key"] != "motherduck_token" {
		t.Errorf("secretKeyRef = %v, want name other-secret key motherduck_token", ref)
	}
}

func TestRenderGatewayNamespaceOverride(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	docs := renderDocs(t, "--set", "gateway.namespace=envoy-gateway")
	np := docs["NetworkPolicy/usage-sink"]
	if np == nil {
		t.Fatal("missing NetworkPolicy/usage-sink")
	}
	peer := np["spec"].(map[string]any)["ingress"].([]any)[0].(map[string]any)["from"].([]any)[0].(map[string]any)
	if peer["podSelector"].(map[string]any)["matchLabels"].(map[string]any)["gateway.envoyproxy.io/owning-gateway-namespace"] != "envoy-gateway" {
		t.Error("podSelector must follow gateway.namespace")
	}
	if peer["namespaceSelector"].(map[string]any)["matchLabels"].(map[string]any)["kubernetes.io/metadata.name"] != "envoy-gateway" {
		t.Error("namespaceSelector must follow gateway.namespace")
	}
}

func TestRenderInvalidInputs(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	// motherduck.database outside [A-Za-z0-9_-]+ must fail the render.
	cmd := exec.Command("helm", "template", "test-release", chartDir, "--namespace", "ai-gateway",
		"--set", `motherduck.database=bad db!`)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err == nil {
		t.Fatal("helm template must fail for a motherduck.database outside [A-Za-z0-9_-]+")
	}
	if !strings.Contains(stderr.String(), "motherduck.database") {
		t.Errorf("render failure must name motherduck.database, got:\n%s", stderr.String())
	}

	// Unknown mode must fail the render (binary would exit at runtime).
	cmd = exec.Command("helm", "template", "test-release", chartDir, "--namespace", "ai-gateway",
		"--set", "mode=file")
	cmd.Stderr = &stderr
	stderr.Reset()
	if err := cmd.Run(); err == nil {
		t.Fatal("helm template must fail for an unknown mode")
	}
	if !strings.Contains(stderr.String(), "mode") {
		t.Errorf("render failure must name mode, got:\n%s", stderr.String())
	}

	// A token Secret with mode=stdout would be silently ignored: fail.
	cmd = exec.Command("helm", "template", "test-release", chartDir, "--namespace", "ai-gateway",
		"--set", "motherduck.existingSecret=md-token")
	cmd.Stderr = &stderr
	stderr.Reset()
	if err := cmd.Run(); err == nil {
		t.Fatal("helm template must fail when a MotherDuck token Secret is set with mode=stdout")
	}
	if !strings.Contains(stderr.String(), "motherduck.existingSecret") {
		t.Errorf("render failure must name motherduck.existingSecret, got:\n%s", stderr.String())
	}

	// Same silent-ignore applies to the database: the explicit mode wins
	// in the binary's resolveMode, so MOTHERDUCK_DATABASE would never be
	// read with mode=stdout. Fail fast symmetrically.
	cmd = exec.Command("helm", "template", "test-release", chartDir, "--namespace", "ai-gateway",
		"--set", "motherduck.database=usage")
	cmd.Stderr = &stderr
	stderr.Reset()
	if err := cmd.Run(); err == nil {
		t.Fatal("helm template must fail when motherduck.database is set with mode=stdout")
	}
	if !strings.Contains(stderr.String(), "motherduck.database") {
		t.Errorf("render failure must name motherduck.database, got:\n%s", stderr.String())
	}

	// Half-configured MotherDuck: a token Secret without a database mounts
	// MOTHERDUCK_TOKEN, but the binary leaves MotherDuck disabled without a
	// database and logs nothing (mdDB=="" && mdTok!="" => mdEnabled=false).
	// Fail fast on the pairing instead of silently ignoring the token.
	cmd = exec.Command("helm", "template", "test-release", chartDir, "--namespace", "ai-gateway",
		"--set", "motherduck.existingSecret=md-token",
		"--set", "mode=duckdb")
	cmd.Stderr = &stderr
	stderr.Reset()
	if err := cmd.Run(); err == nil {
		t.Fatal("helm template must fail when motherduck.existingSecret is set without motherduck.database")
	}
	if !strings.Contains(stderr.String(), "motherduck.existingSecret") || !strings.Contains(stderr.String(), "motherduck.database") {
		t.Errorf("render failure must name both motherduck.existingSecret and motherduck.database, got:\n%s", stderr.String())
	}

	// Symmetric pairing: a database without a token Secret would render
	// MOTHERDUCK_DATABASE alone and the binary keeps MotherDuck disabled
	// (only a warn log). Fail fast the same way as the token-only case.
	cmd = exec.Command("helm", "template", "test-release", chartDir, "--namespace", "ai-gateway",
		"--set", "motherduck.database=usage",
		"--set", "mode=duckdb")
	cmd.Stderr = &stderr
	stderr.Reset()
	if err := cmd.Run(); err == nil {
		t.Fatal("helm template must fail when motherduck.database is set without motherduck.existingSecret")
	}
	if !strings.Contains(stderr.String(), "motherduck.database") || !strings.Contains(stderr.String(), "motherduck.existingSecret") {
		t.Errorf("render failure must name both motherduck.database and motherduck.existingSecret, got:\n%s", stderr.String())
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
		if strings.HasPrefix(filepath.ToSlash(hdr.Name), "usage-sink/crds") {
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
