package deploytest

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

const deployDir = "../../deploy"

// loadYAMLFile parses a single YAML document into a generic map and
// asserts it carries apiVersion/kind.
func loadYAMLFile(t *testing.T, name string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(deployDir, name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	if v, _ := doc["apiVersion"].(string); v == "" {
		t.Errorf("%s: missing apiVersion", name)
	}
	if v, _ := doc["kind"].(string); v == "" {
		t.Errorf("%s: missing kind", name)
	}
	return doc
}

// TestAllDeployManifestsParse asserts every deploy/*.yaml is a parseable
// manifest.
func TestAllDeployManifestsParse(t *testing.T) {
	matches, err := filepath.Glob(filepath.Join(deployDir, "*.yaml"))
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	if len(matches) == 0 {
		t.Fatalf("no YAML files found under %s", deployDir)
	}
	for _, path := range matches {
		name := filepath.Base(path)
		loadYAMLFile(t, name)
	}
}

func containerMounts(t *testing.T, ctr map[string]any) []map[string]any {
	t.Helper()
	vms, ok := ctr["volumeMounts"].([]any)
	if !ok {
		t.Fatal("container has no volumeMounts")
	}
	out := make([]map[string]any, 0, len(vms))
	for _, vm := range vms {
		m, ok := vm.(map[string]any)
		if !ok {
			t.Fatalf("volumeMount entry is not an object: %#v", vm)
		}
		out = append(out, m)
	}
	return out
}

func nested(t *testing.T, doc map[string]any, path ...string) map[string]any {
	t.Helper()
	cur := doc
	for _, key := range path {
		next, ok := cur[key].(map[string]any)
		if !ok {
			t.Fatalf("field %v: expected object at %q (got %#v)", path, key, cur[key])
		}
		cur = next
	}
	return cur
}

func TestDeploymentHardening(t *testing.T) {
	doc := loadYAMLFile(t, "deployment.yaml")
	if kind, _ := doc["kind"].(string); kind != "Deployment" {
		t.Fatalf("kind = %q, want Deployment", kind)
	}
	pod := nested(t, doc, "spec", "template", "spec")

	if v, ok := pod["automountServiceAccountToken"].(bool); !ok || v {
		t.Errorf("automountServiceAccountToken = %#v, want false", pod["automountServiceAccountToken"])
	}
	sc := nested(t, pod, "securityContext")
	if v, ok := sc["runAsNonRoot"].(bool); !ok || !v {
		t.Errorf("runAsNonRoot = %#v, want true", sc["runAsNonRoot"])
	}
	if v, _ := sc["runAsUser"].(float64); v != 65532 {
		t.Errorf("runAsUser = %#v, want 65532", sc["runAsUser"])
	}
	if got := nested(t, sc, "seccompProfile")["type"]; got != "RuntimeDefault" {
		t.Errorf("seccompProfile.type = %#v, want RuntimeDefault", got)
	}

	containers, ok := pod["containers"].([]any)
	if !ok || len(containers) != 1 {
		t.Fatalf("expected exactly one container, got %#v", pod["containers"])
	}
	ctr := containers[0].(map[string]any)
	csc := nested(t, ctr, "securityContext")
	if v, ok := csc["readOnlyRootFilesystem"].(bool); !ok || !v {
		t.Errorf("readOnlyRootFilesystem = %#v, want true", csc["readOnlyRootFilesystem"])
	}
	if v, ok := csc["allowPrivilegeEscalation"].(bool); !ok || v {
		t.Errorf("allowPrivilegeEscalation = %#v, want false", csc["allowPrivilegeEscalation"])
	}
	drop, ok := nested(t, csc, "capabilities")["drop"].([]any)
	if !ok || len(drop) != 1 || drop[0] != "ALL" {
		t.Errorf("capabilities.drop = %#v, want [ALL]", nested(t, csc, "capabilities")["drop"])
	}

	// Ports: MCP on :8080, health/metrics on :9090.
	ports := map[float64]bool{}
	for _, p := range ctr["ports"].([]any) {
		ports[p.(map[string]any)["containerPort"].(float64)] = true
	}
	if !ports[8080] || !ports[9090] {
		t.Errorf("container ports = %v, want 8080 and 9090", ctr["ports"])
	}

	// Probes hit /healthz on :9090.
	for _, probe := range []string{"readinessProbe", "livenessProbe"} {
		p := nested(t, ctr, probe)
		httpGet := nested(t, p, "httpGet")
		if httpGet["path"] != "/healthz" {
			t.Errorf("%s httpGet.path = %#v, want /healthz", probe, httpGet["path"])
		}
		if v, _ := httpGet["port"].(float64); v != 9090 {
			t.Errorf("%s httpGet.port = %#v, want 9090", probe, httpGet["port"])
		}
	}

	// /tmp is a size-limited emptyDir (readOnlyRootFilesystem compatible).
	mounted := false
	for _, vm := range containerMounts(t, ctr) {
		if vm["mountPath"] == "/tmp" {
			mounted = true
		}
	}
	if !mounted {
		t.Fatal("no volumeMount at /tmp")
	}
	var found bool
	for _, v := range pod["volumes"].([]any) {
		vol := v.(map[string]any)
		if vol["name"] != "tmp" {
			continue
		}
		found = true
		ed := nested(t, vol, "emptyDir")
		if ed["sizeLimit"] != "64Mi" {
			t.Errorf("emptyDir.sizeLimit = %#v, want 64Mi", ed["sizeLimit"])
		}
	}
	if !found {
		t.Fatal("no emptyDir volume named tmp")
	}
}

func TestService(t *testing.T) {
	doc := loadYAMLFile(t, "service.yaml")
	if kind, _ := doc["kind"].(string); kind != "Service" {
		t.Fatalf("kind = %q, want Service", kind)
	}
	ports := map[float64]bool{}
	list, ok := nested(t, doc, "spec")["ports"].([]any)
	if !ok || len(list) != 1 {
		t.Fatalf("expected exactly one Service port (:8080 only), got %#v", nested(t, doc, "spec")["ports"])
	}
	for _, p := range list {
		ports[p.(map[string]any)["port"].(float64)] = true
	}
	if !ports[8080] {
		t.Error("Service missing :8080 (MCP) port")
	}
	// :9090 (health/metrics) must NOT be advertised via the Service: the
	// NetworkPolicy admits no ingress on :9090 from anywhere, so the port
	// would be unreachable through the Service (only direct kubelet probes
	// work). The egress-gate Service follows the same precedent.
	if ports[9090] {
		t.Error("Service must not advertise :9090; the NetworkPolicy denies all :9090 ingress (kubelet probes hit the pod directly)")
	}
}

func TestNetworkPolicyAirGap(t *testing.T) {
	doc := loadYAMLFile(t, "networkpolicy.yaml")
	if kind, _ := doc["kind"].(string); kind != "NetworkPolicy" {
		t.Fatalf("kind = %q, want NetworkPolicy", kind)
	}
	spec := nested(t, doc, "spec")

	types := map[string]bool{}
	for _, pt := range spec["policyTypes"].([]any) {
		types[pt.(string)] = true
	}
	if !types["Ingress"] || !types["Egress"] {
		t.Fatalf("policyTypes = %v, want Ingress and Egress", spec["policyTypes"])
	}

	// egress must be present and strictly empty ([]), not absent. Without an
	// explicit `egress: []`, an Egress policyType with no rules is already
	// deny-all, but an omitted key with only Ingress in policyTypes is not
	// the contract we test here; the issue requires egress: [].
	egress, present := spec["egress"]
	if !present {
		t.Fatal("spec.egress missing; want explicit empty list (egress: [])")
	}
	list, ok := egress.([]any)
	if !ok || len(list) != 0 {
		t.Errorf("spec.egress = %#v, want []", egress)
	}

	// Ingress: :8080 only, from agentrunner-managed runner pods.
	ingress, ok := spec["ingress"].([]any)
	if !ok || len(ingress) != 1 {
		t.Fatalf("expected exactly one ingress rule, got %#v", spec["ingress"])
	}
	rule := ingress[0].(map[string]any)
	ports, ok := rule["ports"].([]any)
	if !ok || len(ports) != 1 {
		t.Fatalf("expected exactly one ingress port rule, got %#v", rule["ports"])
	}
	if v, _ := ports[0].(map[string]any)["port"].(float64); v != 8080 {
		t.Errorf("ingress port = %#v, want 8080", ports[0])
	}
	from, ok := rule["from"].([]any)
	if !ok || len(from) == 0 {
		t.Fatalf("ingress rule has no `from` selector: %#v", rule["from"])
	}
	found := false
	for _, f := range from {
		fm, ok := f.(map[string]any)
		if !ok {
			t.Errorf("ingress `from` entry is not an object: %#v", f)
			continue
		}
		ps, ok := fm["podSelector"].(map[string]any)
		if !ok {
			continue
		}
		if nested(t, ps, "matchLabels")["app.kubernetes.io/managed-by"] != "agentrunner" {
			continue
		}
		// The managed-by podSelector must be paired with a
		// namespaceSelector selecting the runner namespaces: a bare
		// podSelector would only match pods in the config-validator-mcp
		// namespace and silently deny every runner pod (which run in
		// their own namespaces and opt in via the
		// agentrunner.io/config-validator-peers=true namespace label).
		nsSel, ok := fm["namespaceSelector"].(map[string]any)
		if !ok {
			t.Error("managed-by podSelector must be paired with a namespaceSelector (runner pods run in other namespaces)")
			continue
		}
		nsLabels := nested(t, nsSel, "matchLabels")
		if len(nsLabels) == 0 {
			t.Error("ingress namespaceSelector must select the runner namespaces, got empty matchLabels")
		}
		found = true
	}
	if !found {
		t.Error("no ingress `from` selector matches app.kubernetes.io/managed-by: agentrunner")
	}
}

func TestMCPServerExample(t *testing.T) {
	doc := loadYAMLFile(t, "mcpserver.yaml")
	if kind, _ := doc["kind"].(string); kind != "AgenticRunnerMCPServer" {
		t.Fatalf("kind = %q, want AgenticRunnerMCPServer", kind)
	}
	if apiVersion, _ := doc["apiVersion"].(string); apiVersion != "agentrunner.wrossmorrow.org/v1alpha1" {
		t.Errorf("apiVersion = %q, want agentrunner.wrossmorrow.org/v1alpha1", apiVersion)
	}

	// The spec must unmarshal against AgenticRunnerMCPServerSpec
	// (api/v1alpha1/types.go): only known fields are allowed, and the
	// remote-URL wiring fields must be populated.
	known := map[string]bool{
		"url": true, "command": true, "args": true, "headers": true,
		"authSecretRef": true, "egressAllowlist": true, "agentsMd": true,
	}
	spec := nested(t, doc, "spec")
	for k := range spec {
		if !known[k] {
			t.Errorf("unknown spec field %q (not in AgenticRunnerMCPServerSpec)", k)
		}
	}
	url, _ := spec["url"].(string)
	if url == "" {
		t.Fatal("spec.url is required for the remote HTTP transport")
	}
	if !strings.Contains(url, "config-validator-mcp") || !strings.Contains(url, ":8080") || !strings.HasSuffix(url, "/mcp") {
		t.Errorf("spec.url = %q, want the in-cluster config-validator-mcp :8080/mcp endpoint", url)
	}
	agentsMD, _ := spec["agentsMd"].(string)
	for _, tool := range []string{"validate_envoy_bootstrap", "validate_k8s_manifests", "validate_helm_chart", "validate_github_workflow"} {
		if !strings.Contains(agentsMD, tool) {
			t.Errorf("spec.agentsMd does not mention %q", tool)
		}
	}
}

func TestDockerfileRuntimeBase(t *testing.T) {
	raw, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}
	lines := strings.Split(string(raw), "\n")
	var fromLines []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(trimmed), "from ") {
			fromLines = append(fromLines, trimmed)
		}
	}
	if len(fromLines) == 0 {
		t.Fatal("Dockerfile has no FROM instructions")
	}

	// No stage may use a static-only base: envoy is dynamically linked
	// against glibc + libstdc++, so distroless/static or scratch would
	// fail at pod-boot with "no such file or directory".
	staticOnly := regexp.MustCompile(`(?i)\b(scratch|distroless/static)\b`)
	for _, from := range fromLines {
		if staticOnly.MatchString(from) {
			t.Errorf("stage base must not be static-only: %q", from)
		}
	}

	// The final (runtime) stage must be debian:bookworm-slim or
	// gcr.io/distroless/cc-debian12 (both ship glibc + libstdc++).
	final := fromLines[len(fromLines)-1]
	fields := strings.Fields(final)
	if len(fields) < 2 {
		t.Fatalf("malformed final FROM: %q", final)
	}
	base := fields[1]
	if base != "debian:bookworm-slim" && !strings.HasPrefix(base, "gcr.io/distroless/cc-debian12") {
		t.Errorf("final stage base = %q, want debian:bookworm-slim or gcr.io/distroless/cc-debian12:nonroot", base)
	}

	// Build-time smoke check so a wrong base fails at build, not boot.
	if !strings.Contains(string(raw), "envoy --version") {
		t.Error("Dockerfile missing a build-time `envoy --version` smoke check in the runtime stage")
	}
	// Nonroot runtime user, matching runAsUser in deployment.yaml.
	if !strings.Contains(string(raw), "USER 65532:65532") {
		t.Error("Dockerfile missing USER 65532:65532")
	}
}

// TestDockerfileEnvoyPin locks in the policy that every baked envoy binary
// is pinned to an exact patch release (never a drifting tag like
// v1.40-latest), so validated bootstraps model the Envoy the controller
// actually renders. Multiple versioned copies are allowed (version
// selection in validate_envoy_bootstrap), but the default
// /usr/local/bin/envoy copy must exist and every baked copy must get a
// build-time `--version` smoke check.
func TestDockerfileEnvoyPin(t *testing.T) {
	raw, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}

	type envoyCopy struct{ ref, dest string }
	var pins []envoyCopy
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "COPY --from=envoyproxy/envoy:") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(trimmed, "COPY --from=envoyproxy/envoy:"))
		// fields: <tag> <src> <dest>
		if len(fields) != 3 || fields[1] != "/usr/local/bin/envoy" {
			t.Fatalf("malformed envoy COPY line: %q", trimmed)
		}
		pins = append(pins, envoyCopy{ref: fields[0], dest: fields[2]})
	}
	if len(pins) == 0 {
		t.Fatal("expected at least one COPY --from=envoyproxy/envoy:... line")
	}

	// Exact-patch semantic-version pin (e.g. v1.40.2); reject floating tags
	// (v1.40-latest, v1.40) which would drift away from the runtime line.
	exactPatch := regexp.MustCompile(`^v\d+\.\d+\.\d+$`)
	defaultPin := ""
	for _, p := range pins {
		if !exactPatch.MatchString(p.ref) {
			t.Errorf("envoy pin %q (-> %s) is not an exact-patch tag like v1.40.2 (no -latest/drift)", p.ref, p.dest)
		}
		if p.dest == "/usr/local/bin/envoy" {
			defaultPin = p.ref
		}
		// Every baked copy must be smoke-checked at build time so an
		// incompatible binary fails the build, not the pod boot.
		if !strings.Contains(string(raw), p.dest+" --version") {
			t.Errorf("baked envoy binary %s has no build-time `--version` smoke check", p.dest)
		}
	}
	if defaultPin == "" {
		t.Error("missing default envoy copy at /usr/local/bin/envoy")
	}
	// Versioned copies (envoy-<major.minor>) back the optional `version`
	// input; at least one must exist alongside the default.
	versioned := regexp.MustCompile(`^/usr/local/bin/envoy-\d+\.\d+$`)
	versionedCount := 0
	for _, p := range pins {
		if versioned.MatchString(p.dest) {
			versionedCount++
		}
	}
	if len(pins) > 1 && versionedCount == 0 {
		t.Error("multiple envoy COPY lines but no versioned copies (envoy-<major.minor>) for version selection")
	}
}
