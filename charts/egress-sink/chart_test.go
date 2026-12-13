// Structural tests for the egress-sink Helm chart (issue #326).
//
// The chart is the first real packaging of addons/egress-sink (there is no
// deploy/ directory to mirror); the defaults codify the wiring documented in
// addons/egress-sink/README.md. These tests guard the invariants the chart
// must not regress:
//
//   - chart identity: name egress-sink, and NO crds/ directory,
//   - values.yaml defaults reproduce the documented binary defaults
//     (alsPort :50051, healthPort :9090, non-default runner namespace),
//   - the two ALS wire-contract details the core render depends on:
//     the app.kubernetes.io/name: egress-sink pod label (the core render's
//     NetworkPolicy sink egress rule podSelector matches it exactly —
//     pkg/render render.go) and the kubernetes.io/h2c appProtocol on the
//     Service gRPC port (Envoy dials h2c, no TLS),
//   - template guards: NO RBAC objects of any kind,
//     automountServiceAccountToken: false, hardened container
//     (readOnlyRootFilesystem, drop ALL), and NO writable volume at all
//     (the v1 sink is a pure-Go stdout JSONL receiver — no emptyDir),
//   - rendered output (when helm is on PATH; the render tests skip
//     otherwise): the default render wires EGRESS_SINK_* env from values,
//     the NetworkPolicy admits runner pods from runner.namespace on
//     :50051 only, helm lint + helm package (no crds/) pass.
package egresssink

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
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
	if chart.Name != "egress-sink" {
		t.Errorf("chart name = %q, want egress-sink", chart.Name)
	}
	if chart.Version == "" {
		t.Error("chart version must be set")
	}

	// No crds/ directory: egress-sink watches zero CRDs; Helm crds/ never
	// upgrades anyway.
	if _, err := os.Stat(filepath.Join(chartDir, "crds")); err == nil {
		t.Error("chart must not ship a crds/ directory (egress-sink watches zero CRDs)")
	}
}

func TestValuesDefaults(t *testing.T) {
	v := parseValues(t)
	image, _ := v["image"].(map[string]any)
	if image == nil || image["repository"] != "ghcr.io/wrossmorrow/agentrunner-egress-sink" {
		t.Errorf("image.repository default = %v, want ghcr.io/wrossmorrow/agentrunner-egress-sink", image)
	}
	if image == nil || toString(image["tag"]) != "latest" {
		t.Errorf("image.tag default = %v, want latest", image)
	}
	if image == nil || toString(image["pullPolicy"]) != "IfNotPresent" {
		t.Errorf("image.pullPolicy default = %v, want IfNotPresent", image)
	}

	// Defaults must equal the documented binary defaults so the default
	// render matches the addons/egress-sink README env-var table.
	for key, want := range map[string]string{
		"alsPort":    "50051", // EGRESS_SINK_GRPC_ADDR :50051
		"healthPort": "9090",  // EGRESS_SINK_HTTP_ADDR :9090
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
	if got := toString(v["runner"].(map[string]any)["namespace"]); got == "" {
		t.Error("runner.namespace must have a non-empty default (NetworkPolicy runner-namespace selector)")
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

// TestNoRBACAnywhere guards the zero-RBAC posture: the receiver never talks
// to the Kubernetes API, so no template may define or reference RBAC
// objects, and the Deployment must never mount a token. It also guards the
// no-writable-volume invariant: the v1 sink is a pure-Go stdout JSONL
// receiver, so an emptyDir creeping back in is a regression.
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
		"readOnlyRootFilesystem: true",
		"allowPrivilegeEscalation: false",
		"RuntimeDefault",
		"app.kubernetes.io/name: {{ include \"egress-sink.name\" . }}", // via selectorLabels
	} {
		if needle == "app.kubernetes.io/name: {{ include \"egress-sink.name\" . }}" {
			continue // rendered labels come from _helpers.tpl; asserted in the render tests
		}
		if !strings.Contains(deployment, needle) {
			t.Errorf("deployment template missing %q", needle)
		}
	}
	// drop ALL capabilities.
	if !strings.Contains(deployment, "drop:\n                - ALL") {
		t.Error("deployment container must drop ALL capabilities")
	}
	// Pure-Go stdout JSONL v1: no writable volume anywhere.
	if strings.Contains(deployment, "emptyDir") || strings.Contains(deployment, "volumeMounts") || strings.Contains(deployment, "volumes:") {
		t.Error("deployment must not carry any volume (the v1 sink is a stdout JSONL receiver — no writable volume)")
	}
}

func TestTemplateGuards(t *testing.T) {
	helpers := readFile(t, filepath.Join("templates", "_helpers.tpl"))
	service := readFile(t, filepath.Join("templates", "service.yaml"))
	netpol := readFile(t, filepath.Join("templates", "networkpolicy.yaml"))

	// Wire contract 1: the pod label the core render's NetworkPolicy sink
	// egress rule podSelector matches exactly (pkg/render render.go).
	if !strings.Contains(helpers, "app.kubernetes.io/name: {{ include \"egress-sink.name\" . }}") {
		t.Error("selectorLabels must carry app.kubernetes.io/name: egress-sink (the core render's netpol podSelector depends on it)")
	}

	// Wire contract 2: h2c appProtocol on the ALS port (Envoy dials h2c
	// with no transport socket); the metrics port is advertised too.
	for _, needle := range []string{
		"name: grpc-als",
		"appProtocol: kubernetes.io/h2c",
		"name: metrics",
		".Values.alsPort",
		".Values.healthPort",
	} {
		if !strings.Contains(service, needle) {
			t.Errorf("service template missing %q", needle)
		}
	}

	// NetworkPolicy: Ingress-only posture (policyTypes: [Ingress], egress
	// unrestricted per the usage-sink chart), :50051 from runner pods
	// (app.kubernetes.io/managed-by: agentrunner) in runner.namespace,
	// podSelector + namespaceSelector pair, podSelector keeps
	// app.kubernetes.io/name.
	for _, needle := range []string{
		"policyTypes:",
		"- Ingress",
		"app.kubernetes.io/managed-by: agentrunner",
		"namespaceSelector:",
		".Values.runner.namespace",
		".Values.alsPort",
	} {
		if !strings.Contains(netpol, needle) {
			t.Errorf("networkpolicy template missing %q", needle)
		}
	}
	if !strings.Contains(netpol, "policyTypes:\n    - Ingress") {
		t.Error("networkpolicy must keep policyTypes: [Ingress] only (egress unrestricted, usage-sink chart posture)")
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
	args := append([]string{"template", "test-release", chartDir, "--namespace", "egress-sink"}, setArgs...)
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
		t.Fatal("missing Deployment/egress-sink")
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
	if _, ok := docs["Deployment/egress-sink"]; !ok {
		t.Fatal("missing Deployment/egress-sink")
	}
	if _, ok := docs["Service/egress-sink"]; !ok {
		t.Fatal("missing Service/egress-sink")
	}
	if _, ok := docs["NetworkPolicy/egress-sink"]; !ok {
		t.Fatal("missing NetworkPolicy/egress-sink")
	}

	// Wire contract 1 (rendered): the pod template MUST carry
	// app.kubernetes.io/name: egress-sink — the core render's NetworkPolicy
	// sink egress rule podSelector matches this exact label
	// (pkg/render render.go); without it Envoy's h2c dials fail closed and
	// the audit trail goes dark.
	dep := docs["Deployment/egress-sink"]
	podLabels := dep["spec"].(map[string]any)["template"].(map[string]any)["metadata"].(map[string]any)["labels"].(map[string]any)
	if podLabels["app.kubernetes.io/name"] != "egress-sink" {
		t.Errorf("pod template label app.kubernetes.io/name = %v, want egress-sink (the core render's netpol podSelector depends on this exact label)", podLabels["app.kubernetes.io/name"])
	}

	// Deployment: zero-RBAC + hardened posture.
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
	// Pure-Go stdout JSONL v1: no volumes at all — an emptyDir creeping in
	// would break the read-only, stateless contract.
	if vols, ok := podSpec["volumes"]; ok {
		t.Errorf("pod spec must carry no volumes, got %v", vols)
	}
	c := containerOf(t, dep)
	if c["image"] != "ghcr.io/wrossmorrow/agentrunner-egress-sink:latest" {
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
	if _, ok := c["volumeMounts"]; ok {
		t.Errorf("container must carry no volumeMounts, got %v", c["volumeMounts"])
	}
	// Probes on :9090/healthz.
	for _, probe := range []string{"readinessProbe", "livenessProbe"} {
		pr := c[probe].(map[string]any)["httpGet"].(map[string]any)
		if pr["path"] != "/healthz" || pr["port"] != "metrics" {
			t.Errorf("%s httpGet = %v, want /healthz on the metrics port", probe, pr)
		}
	}

	// Env: documented defaults wired from values.
	env := envMap(c)
	for name, want := range map[string]string{
		"EGRESS_SINK_GRPC_ADDR": ":50051",
		"EGRESS_SINK_HTTP_ADDR": ":9090",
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

	// Service: grpc-als 50051 with the h2c appProtocol Envoy's STRICT_DNS
	// h2c dial requires, plus the advertised metrics port.
	svc, ok := docs["Service/egress-sink"]
	if !ok {
		t.Fatal("missing Service/egress-sink")
	}
	ports := svc["spec"].(map[string]any)["ports"].([]any)
	if len(ports) != 2 {
		t.Fatalf("service must expose exactly two ports (grpc-als + metrics), got %d", len(ports))
	}
	byName := map[string]map[string]any{}
	for _, p := range ports {
		pm := p.(map[string]any)
		byName[toString(pm["name"])] = pm
	}
	p, ok := byName["grpc-als"]
	if !ok {
		t.Fatalf("service ports missing grpc-als, got %v", ports)
	}
	if p["port"] != float64(50051) || p["targetPort"] != "grpc-als" {
		t.Errorf("grpc-als port = %v, want port 50051 -> targetPort grpc-als", p)
	}
	// Wire contract 2 (rendered): Envoy dials h2c with no transport socket,
	// so the Service port must carry appProtocol: kubernetes.io/h2c.
	if p["appProtocol"] != "kubernetes.io/h2c" {
		t.Errorf("grpc-als appProtocol = %v, want kubernetes.io/h2c (Envoy h2c dial requirement)", p["appProtocol"])
	}
	m, ok := byName["metrics"]
	if !ok {
		t.Fatalf("service ports missing metrics, got %v", ports)
	}
	if m["port"] != float64(9090) || m["targetPort"] != "metrics" {
		t.Errorf("metrics port = %v, want port 9090 -> targetPort metrics", m)
	}
	if _, has := m["appProtocol"]; has {
		t.Error("metrics port must not carry the h2c appProtocol")
	}

	// NetworkPolicy: Ingress-only, :50051 from runner pods in the runner
	// namespace, egress unrestricted.
	np, ok := docs["NetworkPolicy/egress-sink"]
	if !ok {
		t.Fatal("missing NetworkPolicy/egress-sink")
	}
	spec := np["spec"].(map[string]any)
	if types := toStringSlice(spec["policyTypes"]); len(types) != 1 || types[0] != "Ingress" {
		t.Errorf("policyTypes = %v, want [Ingress] only (egress unrestricted, usage-sink chart posture)", spec["policyTypes"])
	}
	npPodSel, ok := spec["podSelector"].(map[string]any)["matchLabels"].(map[string]any)
	if !ok || npPodSel["app.kubernetes.io/name"] != "egress-sink" {
		t.Errorf("networkpolicy podSelector = %v, must carry app.kubernetes.io/name: egress-sink (core render podSelector dependency)", spec["podSelector"])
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
		t.Fatal("ingress from rule must carry a podSelector (app.kubernetes.io/managed-by: agentrunner runner pods)")
	}
	if podSel["matchLabels"].(map[string]any)["app.kubernetes.io/managed-by"] != "agentrunner" {
		t.Errorf("podSelector = %v, want app.kubernetes.io/managed-by: agentrunner", podSel)
	}
	nsSel, ok := peer["namespaceSelector"].(map[string]any)
	if !ok {
		t.Fatal("ingress from rule must pair the podSelector with a namespaceSelector (rendered from runner.namespace)")
	}
	if nsSel["matchLabels"].(map[string]any)["kubernetes.io/metadata.name"] != "actions-runners" {
		t.Errorf("namespaceSelector = %v, want kubernetes.io/metadata.name: actions-runners (default runner.namespace)", nsSel)
	}
	rulePorts := rule["ports"].([]any)
	if len(rulePorts) != 1 || rulePorts[0].(map[string]any)["port"] != float64(50051) {
		t.Errorf("ingress ports = %v, want :50051 only (:9090 stays default-denied)", rule["ports"])
	}
}

func TestRenderRunnerNamespaceOverride(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	docs := renderDocs(t, "--set", "runner.namespace=runners-prod")
	np := docs["NetworkPolicy/egress-sink"]
	if np == nil {
		t.Fatal("missing NetworkPolicy/egress-sink")
	}
	peer := np["spec"].(map[string]any)["ingress"].([]any)[0].(map[string]any)["from"].([]any)[0].(map[string]any)
	if peer["namespaceSelector"].(map[string]any)["matchLabels"].(map[string]any)["kubernetes.io/metadata.name"] != "runners-prod" {
		t.Error("namespaceSelector must follow runner.namespace")
	}
}

func TestRenderPortOverrides(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	docs := renderDocs(t, "--set", "alsPort=50151", "--set", "healthPort=9191")
	c := containerOf(t, docs["Deployment/egress-sink"])
	env := envMap(c)
	if got := toString(env["EGRESS_SINK_GRPC_ADDR"]["value"]); got != ":50151" {
		t.Errorf("EGRESS_SINK_GRPC_ADDR = %q, want :50151", got)
	}
	if got := toString(env["EGRESS_SINK_HTTP_ADDR"]["value"]); got != ":9191" {
		t.Errorf("EGRESS_SINK_HTTP_ADDR = %q, want :9191", got)
	}
	svc := docs["Service/egress-sink"]["spec"].(map[string]any)["ports"].([]any)
	var als map[string]any
	for _, p := range svc {
		if pm := p.(map[string]any); toString(pm["name"]) == "grpc-als" {
			als = pm
		}
	}
	if als == nil || als["port"] != float64(50151) {
		t.Errorf("grpc-als service port = %v, want 50151", als)
	}
	if als["appProtocol"] != "kubernetes.io/h2c" {
		t.Errorf("grpc-als appProtocol = %v, want kubernetes.io/h2c after override too", als["appProtocol"])
	}
	np := docs["NetworkPolicy/egress-sink"]["spec"].(map[string]any)["ingress"].([]any)[0].(map[string]any)["ports"].([]any)
	if len(np) != 1 || np[0].(map[string]any)["port"] != float64(50151) {
		t.Errorf("networkpolicy ingress ports = %v, want :50151", np)
	}
}

// TestPackageShipsNoCRDs packages the chart and asserts the tarball carries
// neither crds/ entries nor Go test sources (excluded via .helmignore).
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
	// helm package writes a .tgz, so decompress before reading the tar body.
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	seen := 0
	for {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		seen++
		name := filepath.ToSlash(hdr.Name)
		if strings.HasPrefix(name, "egress-sink/crds") {
			t.Errorf("chart package must not contain crds/ entries, found %q", hdr.Name)
		}
		if strings.HasSuffix(name, "_test.go") {
			t.Errorf("chart package must not contain test sources, found %q", hdr.Name)
		}
	}
	if seen == 0 {
		t.Fatal("chart package tarball contained no entries (gzip/tar decode broken)")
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
		out = append(out, toString(item))
	}
	return out
}

func containsString(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}
