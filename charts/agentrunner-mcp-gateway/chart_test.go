// Structural tests for the agentrunner-mcp-gateway Helm chart.
//
// These tests guard the invariants the chart must not regress:
//
//   - chart identity: name agentrunner-mcp-gateway, shipping
//     crds/toolgrants.yaml byte-identical to config/crd/toolgrants.yaml,
//   - values.yaml defaults (image repo, empty tag falling back to
//     Chart.AppVersion, fail-closed unroutable API server CIDR placeholder,
//     healthIngress default closed),
//   - template guards: the Deployment carries enableServiceLinks: false +
//     automountServiceAccountToken: false with the projected kube-api-token
//     trio, the hardened security context (runAsUser/Group 65532,
//     readOnlyRootFilesystem, drop ALL capabilities), the NetworkPolicy has
//     no default-allow ingress/egress, and the healthIngress/mcpIngress/
//     upstreamCidr paths fail closed on empty peers or wildcard CIDRs,
//   - rendered output (when helm is on PATH): the default render produces
//     the expected Deployment/Service/NetworkPolicy/RBAC/ConfigMap
//     semantics, the fail-closed guards fail the render, and
//     `helm package` includes crds/toolgrants.yaml.
package mcpgateway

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
		AppVersion string `json:"appVersion"`
	}
	if err := yaml.Unmarshal([]byte(readFile(t, "Chart.yaml")), &chart); err != nil {
		t.Fatalf("parse Chart.yaml: %v", err)
	}
	if chart.APIVersion != "v2" {
		t.Errorf("apiVersion = %q, want v2", chart.APIVersion)
	}
	if chart.Name != "agentrunner-mcp-gateway" {
		t.Errorf("chart name = %q, want agentrunner-mcp-gateway", chart.Name)
	}
	if chart.Version == "" || chart.AppVersion == "" {
		t.Errorf("chart version/appVersion must be set (got %q/%q)", chart.Version, chart.AppVersion)
	}

	// Chart ships crds/toolgrants.yaml byte-identical to
	// config/crd/toolgrants.yaml (matching
	// charts/agentrunner-egress-proctor/crds/egressgrants.yaml).
	chartCRD := readFile(t, filepath.Join("crds", "toolgrants.yaml"))
	repoCRD, err := os.ReadFile(filepath.Join("..", "..", "config", "crd", "toolgrants.yaml"))
	if err != nil {
		t.Fatalf("read config/crd/toolgrants.yaml: %v", err)
	}
	if chartCRD != string(repoCRD) {
		t.Error("charts/agentrunner-mcp-gateway/crds/toolgrants.yaml drifted from config/crd/toolgrants.yaml")
	}
}

func TestValuesDefaults(t *testing.T) {
	var v map[string]any
	if err := yaml.Unmarshal([]byte(readFile(t, "values.yaml")), &v); err != nil {
		t.Fatalf("parse values.yaml: %v", err)
	}
	image, _ := v["image"].(map[string]any)
	if image == nil || image["repository"] != "ghcr.io/wrossmorrow/agentrunner-mcp-gateway" {
		t.Errorf("image.repository default = %v, want ghcr.io/wrossmorrow/agentrunner-mcp-gateway", image)
	}
	if image == nil || image["tag"] != "" {
		t.Errorf("image.tag default = %v, want empty string (falls back to Chart.AppVersion)", image["tag"])
	}
	for key, want := range map[string]string{
		"replicas":      "2",
		"authAudience":  "agentrunner-mcp-gateway",
		"apiServerCidr": "192.0.2.1/32", // fail-closed unroutable placeholder
		"apiServerPort": "443",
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
	// The default inline config must define at least one upstream so the
	// default render is a valid (but inert: .invalid URL, empty ACL) config.
	cm, _ := v["configMap"].(map[string]any)
	upstreams, _ := cm["upstreams"].([]any)
	if len(upstreams) == 0 {
		t.Error("configMap.upstreams default must define at least one (inert placeholder) upstream")
	}
	acl, _ := cm["acl"].([]any)
	if len(acl) != 0 {
		t.Errorf("configMap.acl default = %v, want empty list (no caller is granted tools by default)", cm["acl"])
	}
	if existing, ok := v["existingConfigMap"].(string); !ok || existing != "" {
		t.Errorf("existingConfigMap default = %v, want empty string", v["existingConfigMap"])
	}
	if mounts, ok := v["upstreamSecretsMounts"].([]any); !ok || len(mounts) != 0 {
		t.Errorf("upstreamSecretsMounts default = %v, want empty list", v["upstreamSecretsMounts"])
	}
	// :8080 ingress must default closed (mirrors the sibling chart posture).
	hi, _ := v["healthIngress"].(map[string]any)
	if hi == nil || hi["enabled"] != false {
		t.Errorf("healthIngress.enabled default = %v, want false (:8080 ingress defaults closed)", hi)
	}
	// MCP ingress must default to no peers (deny-all ingress at render).
	mi, _ := v["mcpIngress"].(map[string]any)
	if mi != nil {
		for _, key := range []string{"namespaces", "ipBlockCidrs"} {
			if list, ok := mi[key].([]any); ok && len(list) != 0 {
				t.Errorf("mcpIngress.%s default = %v, want empty list (no default-allow ingress)", key, list)
			}
		}
	}
	// Upstream egress must default to nothing (no default-allow egress).
	ue, _ := v["upstreamEgress"].(map[string]any)
	if ue != nil {
		for _, key := range []string{"cidrs", "namespaces"} {
			if list, ok := ue[key].([]any); ok && len(list) != 0 {
				t.Errorf("upstreamEgress.%s default = %v, want empty list (no default-allow egress)", key, list)
			}
		}
	}
	// The optional approver ClusterRole must not render by default.
	sa, _ := v["serviceAccount"].(map[string]any)
	if sa == nil || sa["approver"] != false {
		t.Errorf("serviceAccount.approver default = %v, want false (approver role is opt-in)", sa)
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
	deployment := readFile(t, filepath.Join("templates", "deployment.yaml"))
	netpol := readFile(t, filepath.Join("templates", "networkpolicy.yaml"))
	configmap := readFile(t, filepath.Join("templates", "configmap.yaml"))
	rbac := readFile(t, filepath.Join("templates", "rbac.yaml"))

	// Hardened Deployment posture: service links off, automount off with
	// the projected kube-api-token trio as the only API credential, 65532
	// non-root, read-only rootfs, all capabilities dropped, image tag falls
	// back to Chart.AppVersion.
	for _, needle := range []string{
		"enableServiceLinks: false",
		"automountServiceAccountToken: false",
		"runAsNonRoot: true",
		"runAsUser: 65532",
		"runAsGroup: 65532",
		"readOnlyRootFilesystem: true",
		`drop: ["ALL"]`,
		"seccompProfile:",
		"RuntimeDefault",
		// projected kube-api-token trio (client-go InClusterConfig needs all
		// three, not just the token).
		"serviceAccountToken:",
		"expirationSeconds: 3600",
		"kube-root-ca.crt",
		"downwardAPI:",
		// image tag default fallback.
		`| default .Chart.AppVersion`,
		// upstream secrets mount root + TLS mount root (tls.secretName) +
		// config-checksum rollout annotation + upstreamSecretsMounts DNS-label
		// fail guard.
		"/etc/mcp-gateway/secrets/",
		"/etc/mcp-gateway/tls/",
		"checksum/config",
		"must be a DNS label",
	} {
		if !strings.Contains(deployment, needle) {
			t.Errorf("deployment template missing %q", needle)
		}
	}

	// NetworkPolicy: fail-closed guards. The :8080 healthIngress rule must
	// refuse zero peers and wildcard CIDRs; every CIDR list must pass the
	// wildcard guard; the API server egress CIDR must be parameterized.
	for _, needle := range []string{
		"at least one peer", // zero-peers fail guard (healthIngress)
		"wildcard CIDR",     // wildcard-CIDR fail guard (validateCidrs)
		".Values.apiServerCidr",
		".Values.healthIngress.enabled",
		".Values.mcpIngress",
		".Values.upstreamEgress",
	} {
		if !strings.Contains(netpol, needle) {
			t.Errorf("networkpolicy template missing %q (fail-closed guards)", needle)
		}
	}
	gate := strings.Index(netpol, ".Values.healthIngress.enabled")
	portIdx := strings.Index(netpol, "port: 8080")
	if gate < 0 || portIdx < 0 {
		t.Error("networkpolicy template must gate the :8080 rule on healthIngress.enabled")
	} else if gate > portIdx {
		t.Error("port: 8080 must render only under the healthIngress.enabled gate")
	}

	// ConfigMap: fail closed on an empty inline upstream list without an
	// existingConfigMap (the gateway config loader requires >=1 upstream).
	for _, needle := range []string{
		"configMap.upstreams must define at least one upstream",
		"existingConfigMap",
		"config.yaml",
	} {
		if !strings.Contains(configmap, needle) {
			t.Errorf("configmap template missing %q", needle)
		}
	}

	// RBAC: TokenReview create; least-privilege toolgrants verbs
	// (get/list/watch/create/delete — no patch, no status subresource);
	// the approver role is gated behind serviceAccount.approver.
	for _, needle := range []string{
		`resources: ["tokenreviews"]`,
		`verbs: ["create"]`,
		`resources: ["toolgrants"]`,
		`"get", "list", "watch", "create", "delete"`,
		".Values.serviceAccount.approver",
		"-approver",
	} {
		if !strings.Contains(rbac, needle) {
			t.Errorf("rbac template missing %q", needle)
		}
	}
	// Least privilege: the gateway role ships neither patch nor a
	// toolgrants/status rule (status writes are approver-only).
	gatewayPart := rbac[:strings.Index(rbac, "-approver")]
	if strings.Contains(gatewayPart, `"patch"`) {
		t.Error("gateway ClusterRole must not grant patch on toolgrants (unused by the reconciliation path)")
	}
	if strings.Contains(gatewayPart, `"toolgrants/status"`) {
		t.Error("gateway ClusterRole must not touch toolgrants/status (reserved for observation)")
	}
}

// helmPresent reports whether the helm binary is available (it is NOT in
// CI; the render tests skip there and run locally, per the chart README).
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
	args := append([]string{"template", "test-release", chartDir, "--namespace", "agentrunner-mcp"}, setArgs...)
	out := runHelm(t, args...)
	docs := map[string]map[string]any{}
	for _, chunk := range strings.Split(out, "\n---") {
		if !strings.Contains(chunk, "apiVersion:") {
			continue
		}
		var doc map[string]any
		if err := yaml.Unmarshal([]byte(chunk), &doc); err != nil || doc["kind"] == nil {
			continue
		}
		name, _ := doc["metadata"].(map[string]any)["name"].(string)
		docs[doc["kind"].(string)+"/"+name] = doc
	}
	if len(docs) == 0 {
		t.Fatalf("helm template produced no documents:\n%s", out)
	}
	return docs
}

func TestHelmLint(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (not required in CI; run locally per chart README)")
	}
	runHelm(t, "lint", chartDir)
}

func TestRenderDefaults(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (not required in CI; run locally per chart README)")
	}
	docs := renderDocs(t)

	// ServiceAccount: the single gateway identity.
	sa, ok := docs["ServiceAccount/mcp-gateway"]
	if !ok {
		t.Fatal("missing ServiceAccount/mcp-gateway")
	}
	if ns, _ := sa["metadata"].(map[string]any)["namespace"].(string); ns != "agentrunner-mcp" {
		t.Errorf("ServiceAccount/mcp-gateway namespace = %q, want agentrunner-mcp", ns)
	}

	// ClusterRole: TokenReview create + least-privilege toolgrants verbs
	// (get/list/watch/create/delete — no patch, no status subresource);
	// the approver role does NOT render by default.
	cr, ok := docs["ClusterRole/agentrunner-mcp-gateway"]
	if !ok {
		t.Fatal("missing ClusterRole/agentrunner-mcp-gateway")
	}
	if !rulesHaveVerbs(t, cr, "tokenreviews", "create") {
		t.Error("gateway ClusterRole missing tokenreviews create")
	}
	if !rulesHaveVerbs(t, cr, "toolgrants", "get", "list", "watch", "create", "delete") {
		t.Error("gateway ClusterRole missing toolgrants get/list/watch/create/delete")
	}
	if rulesHaveVerbs(t, cr, "toolgrants", "patch") {
		t.Error("gateway ClusterRole must not grant patch on toolgrants (the gateway never patches)")
	}
	if rulesHaveVerbs(t, cr, "toolgrants/status", "update") {
		t.Error("gateway ClusterRole must not touch toolgrants/status (reserved for observation)")
	}
	if _, ok := docs["ClusterRole/agentrunner-mcp-gateway-approver"]; ok {
		t.Error("approver ClusterRole must not render by default (serviceAccount.approver defaults false)")
	}
	if _, ok := docs["ClusterRoleBinding/agentrunner-mcp-gateway"]; !ok {
		t.Error("missing ClusterRoleBinding/agentrunner-mcp-gateway")
	}
	for key := range docs {
		if strings.HasPrefix(key, "ClusterRoleBinding/") && strings.Contains(key, "approver") {
			t.Errorf("approver role must be UNBOUND, found %s", key)
		}
	}

	// Service: ClusterIP with exactly the MCP listener port.
	svc, ok := docs["Service/agentrunner-mcp-gateway"]
	if !ok {
		t.Fatal("missing Service/agentrunner-mcp-gateway")
	}
	ports := svc["spec"].(map[string]any)["ports"].([]any)
	if len(ports) != 1 {
		t.Fatalf("service must expose exactly one port, got %d", len(ports))
	}
	p := ports[0].(map[string]any)
	if p["port"] != float64(8443) || p["name"] != "mcp" {
		t.Errorf("service port = %v, want mcp/8443", p)
	}

	// NetworkPolicy: NO ingress rule at all (deny-all, no default-allow);
	// egress DNS + API server with the fail-closed default CIDR; no upstream
	// egress rule (upstreamEgress is empty).
	np, ok := docs["NetworkPolicy/agentrunner-mcp-gateway"]
	if !ok {
		t.Fatal("missing NetworkPolicy/agentrunner-mcp-gateway")
	}
	spec := np["spec"].(map[string]any)
	ingress, _ := spec["ingress"].([]any)
	if len(ingress) != 0 {
		t.Errorf("default render must ship zero ingress rules (no default-allow), got %v", ingress)
	}
	egress := spec["egress"].([]any)
	if len(egress) != 2 {
		t.Fatalf("networkpolicy egress must be DNS + API server only, got %d rules", len(egress))
	}
	apiRule := egress[len(egress)-1].(map[string]any)
	ipBlock := apiRule["to"].([]any)[0].(map[string]any)["ipBlock"].(map[string]any)
	if ipBlock["cidr"] != "192.0.2.1/32" {
		t.Errorf("api server egress cidr = %v, want the 192.0.2.1/32 fail-closed placeholder", ipBlock["cidr"])
	}

	// ConfigMap: the inline config renders under key config.yaml.
	cm, ok := docs["ConfigMap/agentrunner-mcp-gateway"]
	if !ok {
		t.Fatal("missing ConfigMap/agentrunner-mcp-gateway (inline configMap default)")
	}
	configYAML, _ := cm["data"].(map[string]any)["config.yaml"].(string)
	var cfg map[string]any
	if err := yaml.Unmarshal([]byte(configYAML), &cfg); err != nil {
		t.Fatalf("parse rendered config.yaml: %v\n%s", err, configYAML)
	}
	if upstreams, _ := cfg["upstreams"].([]any); len(upstreams) == 0 {
		t.Errorf("rendered config.yaml must carry the default upstream, got %v", cfg)
	}
	if acl, _ := cfg["acl"].([]any); len(acl) != 0 {
		t.Errorf("rendered config.yaml acl = %v, want empty", cfg["acl"])
	}

	// Deployment: hardened posture + AppVersion-pinned image.
	dep, ok := docs["Deployment/agentrunner-mcp-gateway"]
	if !ok {
		t.Fatal("missing Deployment/agentrunner-mcp-gateway")
	}
	podSpec := dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	if dep["spec"].(map[string]any)["replicas"] != float64(2) {
		t.Errorf("replicas = %v, want 2", dep["spec"].(map[string]any)["replicas"])
	}
	if sa := podSpec["serviceAccountName"]; sa != "mcp-gateway" {
		t.Errorf("serviceAccountName = %v, want mcp-gateway", sa)
	}
	if podSpec["automountServiceAccountToken"] != false {
		t.Error("automountServiceAccountToken must be false (projected trio is the API credential)")
	}
	if podSpec["enableServiceLinks"] != false {
		t.Error("enableServiceLinks must be false")
	}
	podSC := podSpec["securityContext"].(map[string]any)
	if podSC["runAsNonRoot"] != true || podSC["runAsUser"] != float64(65532) || podSC["runAsGroup"] != float64(65532) {
		t.Errorf("pod securityContext = %v, want runAsNonRoot 65532/65532", podSC)
	}
	if seccomp, _ := podSC["seccompProfile"].(map[string]any)["type"]; seccomp != "RuntimeDefault" {
		t.Errorf("seccompProfile = %v, want RuntimeDefault", seccomp)
	}
	containers := podSpec["containers"].([]any)
	if len(containers) != 1 {
		t.Fatalf("exactly one container expected, got %d", len(containers))
	}
	c := containers[0].(map[string]any)
	if c["image"] != "ghcr.io/wrossmorrow/agentrunner-mcp-gateway:0.0.0" {
		t.Errorf("image = %v, want the Chart.AppVersion-pinned default", c["image"])
	}
	args := toStringSlice(c["args"])
	for _, want := range []string{
		"--config=/etc/mcp-gateway/config/config.yaml",
		"--addr=:8443",
		"--health-addr=:8080",
		"--auth-audience=agentrunner-mcp-gateway",
		"--approval-wait=0s",
	} {
		if !containsString(args, want) {
			t.Errorf("deployment args missing %q (got %v)", want, args)
		}
	}
	// Default render: no TLS args (tls.secretName defaults empty).
	for _, want := range []string{"--tls-cert=/etc/mcp-gateway/tls/tls.crt", "--tls-key=/etc/mcp-gateway/tls/tls.key"} {
		if containsString(args, want) {
			t.Errorf("default render must not pass %q (tls.secretName defaults empty)", want)
		}
	}
	// The pod template carries a checksum/config annotation (sha256 of the
	// rendered inline ConfigMap) so config changes roll the pods.
	podAnnotations, _ := dep["spec"].(map[string]any)["template"].(map[string]any)["metadata"].(map[string]any)["annotations"].(map[string]any)
	checksum, _ := podAnnotations["checksum/config"].(string)
	if len(checksum) != 64 {
		t.Errorf("pod annotation checksum/config = %v, want a sha256 hex digest", podAnnotations)
	}
	csc := c["securityContext"].(map[string]any)
	if csc["readOnlyRootFilesystem"] != true || csc["allowPrivilegeEscalation"] != false {
		t.Errorf("container securityContext = %v, want readOnlyRootFilesystem + no privilege escalation", csc)
	}
	caps, _ := csc["capabilities"].(map[string]any)
	if dropped := toStringSlice(caps["drop"]); !containsString(dropped, "ALL") {
		t.Errorf("container capabilities drop = %v, want [ALL]", caps["drop"])
	}
	// Projected kube-api-token trio + config + tmpfs volumes.
	volumes := podSpec["volumes"].([]any)
	var projectedFound bool
	for _, vol := range volumes {
		v := vol.(map[string]any)
		if v["name"] == "kube-api-token" {
			projectedFound = true
			sources := v["projected"].(map[string]any)["sources"].([]any)
			if len(sources) != 3 {
				t.Errorf("projected volume must carry the InClusterConfig trio (3 sources), got %d", len(sources))
			}
		}
	}
	if !projectedFound {
		t.Errorf("deployment volumes missing kube-api-token projection (got %v)", volumes)
	}
	// Probes ride the plain-HTTP health listener.
	for _, probe := range []string{"readinessProbe", "livenessProbe"} {
		httpGet, _ := c[probe].(map[string]any)["httpGet"].(map[string]any)
		if httpGet == nil || httpGet["path"] != "/healthz" || httpGet["port"] != "health" {
			t.Errorf("%s = %v, want httpGet /healthz on the health port", probe, c[probe])
		}
	}
}

func TestRenderMinimalValues(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (not required in CI; run locally per chart README)")
	}
	docs := renderDocs(t, "--set", "image.tag=test", "--set", "apiServerCidr=10.0.0.0/8")

	dep := docs["Deployment/agentrunner-mcp-gateway"]
	if dep == nil {
		t.Fatal("missing Deployment/agentrunner-mcp-gateway")
	}
	c := dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)
	if c["image"] != "ghcr.io/wrossmorrow/agentrunner-mcp-gateway:test" {
		t.Errorf("image = %v, want the --set tag override applied", c["image"])
	}
	np := docs["NetworkPolicy/agentrunner-mcp-gateway"]
	if np == nil {
		t.Fatal("missing NetworkPolicy/agentrunner-mcp-gateway")
	}
	egress := np["spec"].(map[string]any)["egress"].([]any)
	apiRule := egress[len(egress)-1].(map[string]any)
	ipBlock := apiRule["to"].([]any)[0].(map[string]any)["ipBlock"].(map[string]any)
	if ipBlock["cidr"] != "10.0.0.0/8" {
		t.Errorf("api server egress cidr = %v, want 10.0.0.0/8", ipBlock["cidr"])
	}
}

func TestRenderExistingConfigMap(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (not required in CI; run locally per chart README)")
	}
	// existingConfigMap wins: no inline ConfigMap renders and the Deployment
	// mounts the named one.
	docs := renderDocs(t, "--set", "existingConfigMap=ops-gateway-config")
	if _, ok := docs["ConfigMap/agentrunner-mcp-gateway"]; ok {
		t.Error("existingConfigMap render must not ship the inline ConfigMap")
	}
	dep := docs["Deployment/agentrunner-mcp-gateway"]
	if dep == nil {
		t.Fatal("missing Deployment/agentrunner-mcp-gateway")
	}
	var mounted string
	for _, vol := range dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)["volumes"].([]any) {
		v := vol.(map[string]any)
		if v["name"] == "config" {
			mounted, _ = v["configMap"].(map[string]any)["name"].(string)
		}
	}
	if mounted != "ops-gateway-config" {
		t.Errorf("config volume configMap name = %q, want ops-gateway-config", mounted)
	}
}

// TestRenderEmptyUpstreamsFails guards the config fail-closed guard: an
// empty inline upstream list without existingConfigMap must fail the render
// (the gateway config loader requires at least one upstream).
func TestRenderEmptyUpstreamsFails(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (not required in CI; run locally per chart README)")
	}
	cmd := exec.Command("helm", "template", "test-release", chartDir, "--namespace", "agentrunner-mcp",
		"--set", "configMap.upstreams=null")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err == nil {
		t.Fatal("helm template must fail when configMap.upstreams is empty and no existingConfigMap is set")
	}
	if !strings.Contains(stderr.String(), "configMap.upstreams") {
		t.Errorf("render failure must name configMap.upstreams, got:\n%s", stderr.String())
	}
}

func TestRenderUpstreamSecretsMounts(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (not required in CI; run locally per chart README)")
	}
	docs := renderDocs(t, "--set", "upstreamSecretsMounts={upstream-token,upstream-basic}")
	dep := docs["Deployment/agentrunner-mcp-gateway"]
	if dep == nil {
		t.Fatal("missing Deployment/agentrunner-mcp-gateway")
	}
	podSpec := dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	mounts := map[string]string{}
	readOnly := map[string]bool{}
	for _, vm := range podSpec["containers"].([]any)[0].(map[string]any)["volumeMounts"].([]any) {
		m := vm.(map[string]any)
		mounts[m["name"].(string)] = m["mountPath"].(string)
		if ro, ok := m["readOnly"].(bool); ok {
			readOnly[m["name"].(string)] = ro
		}
	}
	for _, secret := range []string{"upstream-token", "upstream-basic"} {
		name := "upstream-secret-" + secret
		if got := mounts[name]; got != "/etc/mcp-gateway/secrets/"+secret {
			t.Errorf("mount %s path = %q, want /etc/mcp-gateway/secrets/%s", name, got, secret)
		}
		if !readOnly[name] {
			t.Errorf("mount %s must be readOnly", name)
		}
		var secretFound bool
		for _, vol := range podSpec["volumes"].([]any) {
			v := vol.(map[string]any)
			if v["name"] == name && v["secret"].(map[string]any)["secretName"] == secret {
				secretFound = true
			}
		}
		if !secretFound {
			t.Errorf("missing secret volume for %s", secret)
		}
	}
}

// TestRenderMcpIngress guards the caller-peer ingress knob: the default
// render ships zero ingress rules (deny-all), configured peers render
// exactly one 8443 rule with the declared peers, and wildcard CIDRs fail
// the render.
func TestRenderMcpIngress(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (not required in CI; run locally per chart README)")
	}
	docs := renderDocs(t,
		"--set", "mcpIngress.namespaces={runners,sandbox}",
		"--set", "mcpIngress.ipBlockCidrs={10.96.0.0/16}")
	np, ok := docs["NetworkPolicy/agentrunner-mcp-gateway"]
	if !ok {
		t.Fatal("missing NetworkPolicy/agentrunner-mcp-gateway")
	}
	ingress := np["spec"].(map[string]any)["ingress"].([]any)
	if len(ingress) != 1 {
		t.Fatalf("want exactly one 8443 ingress rule, got %d", len(ingress))
	}
	rule := ingress[0].(map[string]any)
	ports := rule["ports"].([]any)
	if len(ports) != 1 || ports[0].(map[string]any)["port"] != float64(8443) {
		t.Errorf("mcp ingress ports = %v, want only 8443", ports)
	}
	peers := rule["from"].([]any)
	if len(peers) != 2 {
		t.Fatalf("want namespace + ipBlock peers (2), got %d: %v", len(peers), peers)
	}
	nsPeer, ok := peers[0].(map[string]any)["namespaceSelector"].(map[string]any)
	if !ok {
		t.Fatalf("namespaces peer must be a namespaceSelector, got %v", peers[0])
	}
	exprs, _ := nsPeer["matchExpressions"].([]any)
	if len(exprs) != 1 {
		t.Fatalf("namespaces peer must be one matchExpressions entry, got %v", nsPeer)
	}
	expr := exprs[0].(map[string]any)
	if expr["key"] != "kubernetes.io/metadata.name" || expr["operator"] != "In" {
		t.Errorf("namespaces peer expression = %v, want kubernetes.io/metadata.name In", expr)
	}
	if got := toStringSlice(expr["values"]); len(got) != 2 || got[0] != "runners" || got[1] != "sandbox" {
		t.Errorf("namespaces peer values = %v, want [runners sandbox]", got)
	}
	block, _ := peers[1].(map[string]any)["ipBlock"].(map[string]any)
	if block == nil || block["cidr"] != "10.96.0.0/16" {
		t.Errorf("ipBlock peer = %v, want cidr 10.96.0.0/16", peers[1])
	}

	// Wildcard CIDR fails closed.
	cmd := exec.Command("helm", "template", "test-release", chartDir, "--namespace", "agentrunner-mcp",
		"--set", "mcpIngress.ipBlockCidrs[0]=0.0.0.0/0")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err == nil {
		t.Fatal("mcpIngress.ipBlockCidrs=0.0.0.0/0 must fail the render (no any-source rule)")
	}
	if !strings.Contains(stderr.String(), "wildcard") {
		t.Errorf("render failure must carry the wildcard-CIDR guard message, got:\n%s", stderr.String())
	}
}

// TestRenderMcpIngressCombinedSelectors guards the documented selector
// semantics: namespaceSelector and podSelector set together must render as
// ONE combined (intersected) peer — not two OR'd sibling peers, which would
// over-grant ingress relative to the values.yaml contract.
func TestRenderMcpIngressCombinedSelectors(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (not required in CI; run locally per chart README)")
	}
	docs := renderDocs(t,
		"--set", `mcpIngress.namespaceSelector.team=foo`,
		"--set", `mcpIngress.podSelector.role=runner`)
	np, ok := docs["NetworkPolicy/agentrunner-mcp-gateway"]
	if !ok {
		t.Fatal("missing NetworkPolicy/agentrunner-mcp-gateway")
	}
	ingress := np["spec"].(map[string]any)["ingress"].([]any)
	if len(ingress) != 1 {
		t.Fatalf("want exactly one 8443 ingress rule, got %d", len(ingress))
	}
	peers := ingress[0].(map[string]any)["from"].([]any)
	if len(peers) != 1 {
		t.Fatalf("namespaceSelector + podSelector must render as ONE combined peer, got %d: %v", len(peers), peers)
	}
	peer := peers[0].(map[string]any)
	nsLabels, _ := peer["namespaceSelector"].(map[string]any)["matchLabels"].(map[string]any)
	if nsLabels["team"] != "foo" {
		t.Errorf("combined peer namespaceSelector = %v, want matchLabels team=foo", peer["namespaceSelector"])
	}
	podLabels, _ := peer["podSelector"].(map[string]any)["matchLabels"].(map[string]any)
	if podLabels["role"] != "runner" {
		t.Errorf("combined peer podSelector = %v, want matchLabels role=runner", peer["podSelector"])
	}
}

// TestRenderApiServerCidrWildcardFails guards the API-server egress CIDR
// with the same wildcard guard the ingress/upstream CIDR lists get: a /0
// spelling must fail the render instead of allowing anywhere egress on the
// API-server port.
func TestRenderApiServerCidrWildcardFails(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (not required in CI; run locally per chart README)")
	}
	for _, cidr := range []string{"0.0.0.0/0", "::/0"} {
		cmd := exec.Command("helm", "template", "test-release", chartDir, "--namespace", "agentrunner-mcp",
			"--set", "apiServerCidr="+cidr)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err == nil {
			t.Fatalf("apiServerCidr=%s must fail the render (no allow-anywhere API-server egress)", cidr)
		}
		if !strings.Contains(stderr.String(), "wildcard") {
			t.Errorf("apiServerCidr=%s render failure must carry the wildcard-CIDR guard message, got:\n%s", cidr, stderr.String())
		}
	}
}

// TestRenderTLS guards the :8443 listener TLS knob: the default render is
// plaintext (no --tls-cert/--tls-key args, no tls-certs volume), and
// tls.secretName renders the Secret mount + args with the Secret keys
// normalized to tls.crt/tls.key.
func TestRenderTLS(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (not required in CI; run locally per chart README)")
	}
	docs := renderDocs(t, "--set", "tls.secretName=gateway-tls")
	dep := docs["Deployment/agentrunner-mcp-gateway"]
	if dep == nil {
		t.Fatal("missing Deployment/agentrunner-mcp-gateway")
	}
	podSpec := dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	c := podSpec["containers"].([]any)[0].(map[string]any)
	args := toStringSlice(c["args"])
	for _, want := range []string{
		"--tls-cert=/etc/mcp-gateway/tls/tls.crt",
		"--tls-key=/etc/mcp-gateway/tls/tls.key",
	} {
		if !containsString(args, want) {
			t.Errorf("deployment args missing %q (got %v)", want, args)
		}
	}
	var mountFound bool
	for _, vm := range c["volumeMounts"].([]any) {
		m := vm.(map[string]any)
		if m["name"] == "tls-certs" {
			mountFound = true
			if m["mountPath"] != "/etc/mcp-gateway/tls" || m["readOnly"] != true {
				t.Errorf("tls-certs mount = %v, want readOnly at /etc/mcp-gateway/tls", m)
			}
		}
	}
	if !mountFound {
		t.Error("deployment volumeMounts missing the read-only tls-certs mount")
	}
	var secretFound bool
	for _, vol := range podSpec["volumes"].([]any) {
		v := vol.(map[string]any)
		if v["name"] != "tls-certs" {
			continue
		}
		secretFound = true
		sec := v["secret"].(map[string]any)
		if sec["secretName"] != "gateway-tls" {
			t.Errorf("tls-certs secret secretName = %v, want gateway-tls", sec["secretName"])
		}
		items := sec["items"].([]any)
		if len(items) != 2 {
			t.Fatalf("tls-certs secret items = %v, want the two key normalizations", items)
		}
		if items[0].(map[string]any)["key"] != "tls.crt" || items[0].(map[string]any)["path"] != "tls.crt" ||
			items[1].(map[string]any)["key"] != "tls.key" || items[1].(map[string]any)["path"] != "tls.key" {
			t.Errorf("tls-certs secret items = %v, want tls.crt/tls.key -> tls.crt/tls.key", items)
		}
	}
	if !secretFound {
		t.Error("deployment volumes missing the tls-certs Secret volume")
	}
}

// TestRenderUpstreamSecretsInvalidNameFails guards the volume-name
// constraint: an upstreamSecretsMounts entry that is not a DNS label (e.g.
// contains a dot) must fail the render rather than produce a pod that
// fails validation at apply time.
func TestRenderUpstreamSecretsInvalidNameFails(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (not required in CI; run locally per chart README)")
	}
	cmd := exec.Command("helm", "template", "test-release", chartDir, "--namespace", "agentrunner-mcp",
		"--set", "upstreamSecretsMounts={my.secret}")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err == nil {
		t.Fatal("upstreamSecretsMounts entry with a dot must fail the render (volume names are DNS labels)")
	}
	if !strings.Contains(stderr.String(), "DNS label") {
		t.Errorf("render failure must name the DNS-label constraint, got:\n%s", stderr.String())
	}
}

// TestRenderHealthIngress guards the opt-in :8080 ingress knob: the default
// render keeps zero :8080 rules, enabled+peers renders exactly one
// hardcoded-8080 rule, and enabled-without-peers or wildcard CIDRs FAIL the
// render (an any-source :8080 rule is impossible by construction).
func TestRenderHealthIngress(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (not required in CI; run locally per chart README)")
	}

	// Default render: no :8080 ingress rule at all.
	if out := runHelm(t, "template", "test-release", chartDir, "--namespace", "agentrunner-mcp"); strings.Contains(out, "port: 8080") {
		t.Error("default render must contain no port: 8080 (healthIngress defaults closed)")
	}

	// Namespace peer: exactly one additional rule, port 8080, the flat
	// label map wrapped in matchLabels.
	docs := renderDocs(t,
		"--set", "healthIngress.enabled=true",
		"--set", `healthIngress.namespaceSelector.kubernetes\.io/metadata\.name=monitoring`)
	np, ok := docs["NetworkPolicy/agentrunner-mcp-gateway"]
	if !ok {
		t.Fatal("missing NetworkPolicy/agentrunner-mcp-gateway")
	}
	ingress := np["spec"].(map[string]any)["ingress"].([]any)
	if len(ingress) != 1 {
		t.Fatalf("want exactly one healthIngress rule (no mcpIngress peers), got %d", len(ingress))
	}
	rule := ingress[0].(map[string]any)
	ports := rule["ports"].([]any)
	if len(ports) != 1 || ports[0].(map[string]any)["port"] != float64(8080) {
		t.Errorf("healthIngress rule ports = %v, want exactly hardcoded 8080", ports)
	}
	peers := rule["from"].([]any)
	if len(peers) != 1 {
		t.Fatalf("want exactly one peer, got %d: %v", len(peers), peers)
	}
	nsSel, ok := peers[0].(map[string]any)["namespaceSelector"].(map[string]any)
	if !ok {
		t.Fatalf("peer missing namespaceSelector: %v", peers[0])
	}
	labels, ok := nsSel["matchLabels"].(map[string]any)
	if !ok || labels["kubernetes.io/metadata.name"] != "monitoring" {
		t.Errorf("namespaceSelector = %v, want matchLabels-only with kubernetes.io/metadata.name=monitoring", nsSel)
	}

	// Fail-closed guards: enabled with no peers, and wildcard/empty CIDRs,
	// must FAIL the render.
	mustFailRender := func(setArgs ...string) string {
		t.Helper()
		args := append([]string{"template", "test-release", chartDir, "--namespace", "agentrunner-mcp"}, setArgs...)
		cmd := exec.Command("helm", args...)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err == nil {
			t.Fatalf("helm %v must fail the render", args[1:])
		}
		return stderr.String()
	}
	if msg := mustFailRender("--set", "healthIngress.enabled=true"); !strings.Contains(msg, "at least one peer") {
		t.Errorf("no-peers render failure must carry the zero-peers guard message, got:\n%s", msg)
	}
	for _, cidr := range []string{"0.0.0.0/0", "::/0", "", "0000::/0", "::ffff:0.0.0.0/0", "0.0.0.0/00"} {
		msg := mustFailRender("--set", "healthIngress.enabled=true", "--set", "healthIngress.ipBlockCidrs[0]="+cidr)
		if !strings.Contains(msg, "wildcard") {
			t.Errorf("ipBlockCidrs[0]=%q render failure must carry the wildcard-CIDR guard message, got:\n%s", cidr, msg)
		}
	}
}

// TestRenderUpstreamEgress guards the upstream egress knob: configured CIDRs
// and namespaces render one narrowed egress rule; empty config renders none
// (no default-allow).
func TestRenderUpstreamEgress(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (not required in CI; run locally per chart README)")
	}
	docs := renderDocs(t,
		"--set", "upstreamEgress.cidrs={198.51.100.0/24}",
		"--set", "upstreamEgress.namespaces={mcp-upstreams}")
	np := docs["NetworkPolicy/agentrunner-mcp-gateway"]
	if np == nil {
		t.Fatal("missing NetworkPolicy/agentrunner-mcp-gateway")
	}
	egress := np["spec"].(map[string]any)["egress"].([]any)
	if len(egress) != 3 {
		t.Fatalf("want DNS + API server + one upstream egress rule, got %d", len(egress))
	}
	rule := egress[2].(map[string]any)
	targets := rule["to"].([]any)
	if len(targets) != 2 {
		t.Fatalf("upstream egress rule must target the CIDR + namespace (2), got %d: %v", len(targets), targets)
	}
	block, _ := targets[0].(map[string]any)["ipBlock"].(map[string]any)
	if block == nil || block["cidr"] != "198.51.100.0/24" {
		t.Errorf("upstream ipBlock = %v, want cidr 198.51.100.0/24", targets[0])
	}
	nsSel, _ := targets[1].(map[string]any)["namespaceSelector"].(map[string]any)
	exprs, _ := nsSel["matchExpressions"].([]any)
	if len(exprs) != 1 {
		t.Fatalf("upstream namespace peer = %v, want one matchExpressions entry", nsSel)
	}
	if got := toStringSlice(exprs[0].(map[string]any)["values"]); len(got) != 1 || got[0] != "mcp-upstreams" {
		t.Errorf("upstream namespace values = %v, want [mcp-upstreams]", got)
	}

	// Wildcard upstream CIDR fails closed.
	cmd := exec.Command("helm", "template", "test-release", chartDir, "--namespace", "agentrunner-mcp",
		"--set", "upstreamEgress.cidrs[0]=0.0.0.0/0")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err == nil {
		t.Fatal("upstreamEgress.cidrs=0.0.0.0/0 must fail the render (no any-destination rule)")
	}
}

func TestRenderApproverRole(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (not required in CI; run locally per chart README)")
	}
	docs := renderDocs(t, "--set", "serviceAccount.approver=true")
	approver, ok := docs["ClusterRole/agentrunner-mcp-gateway-approver"]
	if !ok {
		t.Fatal("missing ClusterRole/agentrunner-mcp-gateway-approver (serviceAccount.approver=true)")
	}
	if !rulesHaveVerbs(t, approver, "toolgrants", "get", "list", "update", "patch") {
		t.Error("approver ClusterRole must carry get/list/update/patch on toolgrants")
	}
	for key := range docs {
		if strings.HasPrefix(key, "ClusterRoleBinding/") && strings.Contains(key, "approver") {
			t.Errorf("approver ClusterRole must be UNBOUND, found %s", key)
		}
	}
}

// TestRenderACLGlobRule guards the ACL glob selector contract (issue
// #488): configMap.acl entries with a path.Match glob serviceAccount
// round-trip verbatim into the rendered config.yaml (the gateway then
// matches the SA glob within the one exact namespace).
func TestRenderACLGlobRule(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (not required in CI; run locally per chart README)")
	}
	docs := renderDocs(t, "--set-json", `configMap.acl=[{"namespace":"runners","serviceAccount":"arc-runner-*","tools":["config-validator__*"]}]`)
	cm, ok := docs["ConfigMap/agentrunner-mcp-gateway"]
	if !ok {
		t.Fatal("missing ConfigMap/agentrunner-mcp-gateway")
	}
	configYAML, _ := cm["data"].(map[string]any)["config.yaml"].(string)
	var cfg map[string]any
	if err := yaml.Unmarshal([]byte(configYAML), &cfg); err != nil {
		t.Fatalf("parse rendered config.yaml: %v\n%s", err, configYAML)
	}
	acl, _ := cfg["acl"].([]any)
	if len(acl) != 1 {
		t.Fatalf("rendered config.yaml acl = %v, want one rule", cfg["acl"])
	}
	rule, _ := acl[0].(map[string]any)
	if rule["namespace"] != "runners" {
		t.Errorf("acl[0].namespace = %v, want runners (exact)", rule["namespace"])
	}
	if rule["serviceAccount"] != "arc-runner-*" {
		t.Errorf("acl[0].serviceAccount = %v, want the glob arc-runner-*", rule["serviceAccount"])
	}
	if got := toStringSlice(rule["tools"]); len(got) != 1 || got[0] != "config-validator__*" {
		t.Errorf("acl[0].tools = %v, want [config-validator__*]", rule["tools"])
	}
}

// TestRenderACLNamespaceWildcard guards the issue #490 contract: a
// configMap.acl entry with namespace: "*" (the explicit cross-namespace
// opt-in) round-trips verbatim into the rendered config.yaml.
func TestRenderACLNamespaceWildcard(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (not required in CI; run locally per chart README)")
	}
	docs := renderDocs(t, "--set-json", `configMap.acl=[{"namespace":"*","serviceAccount":"arc-runner-*","tools":["config-validator__*"]}]`)
	cm, ok := docs["ConfigMap/agentrunner-mcp-gateway"]
	if !ok {
		t.Fatal("missing ConfigMap/agentrunner-mcp-gateway")
	}
	configYAML, _ := cm["data"].(map[string]any)["config.yaml"].(string)
	var cfg map[string]any
	if err := yaml.Unmarshal([]byte(configYAML), &cfg); err != nil {
		t.Fatalf("parse rendered config.yaml: %v\n%s", err, configYAML)
	}
	acl, _ := cfg["acl"].([]any)
	if len(acl) != 1 {
		t.Fatalf("rendered config.yaml acl = %v, want one rule", cfg["acl"])
	}
	rule, _ := acl[0].(map[string]any)
	if rule["namespace"] != "*" {
		t.Errorf("acl[0].namespace = %v, want the literal * opt-in", rule["namespace"])
	}
	if rule["serviceAccount"] != "arc-runner-*" {
		t.Errorf("acl[0].serviceAccount = %v, want the glob arc-runner-*", rule["serviceAccount"])
	}
	if got := toStringSlice(rule["tools"]); len(got) != 1 || got[0] != "config-validator__*" {
		t.Errorf("acl[0].tools = %v, want [config-validator__*]", rule["tools"])
	}
}

func TestPackageShipsCRD(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (not required in CI; run locally per chart README)")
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
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gunzip package: %v", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	foundCRD := false
	for {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		if filepath.ToSlash(hdr.Name) == "agentrunner-mcp-gateway/crds/toolgrants.yaml" {
			foundCRD = true
		}
	}
	if !foundCRD {
		t.Error("chart package missing agentrunner-mcp-gateway/crds/toolgrants.yaml")
	}
}

// --- helpers ---

func rulesHaveVerbs(t *testing.T, obj map[string]any, resource string, verbs ...string) bool {
	t.Helper()
	rules, _ := obj["rules"].([]any)
	for _, r := range rules {
		rule := r.(map[string]any)
		resources := toStringSlice(rule["resources"])
		if !containsString(resources, resource) {
			continue
		}
		have := toStringSlice(rule["verbs"])
		if allContain(have, verbs) {
			return true
		}
	}
	return false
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

func allContain(haystack []string, needles []string) bool {
	for _, n := range needles {
		if !containsString(haystack, n) {
			return false
		}
	}
	return true
}
