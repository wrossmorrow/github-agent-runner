// Structural tests for the agentrunner-test-proof Helm chart (issue #459).
//
// The chart packages addons/test-proof (the DSSE test-proof claims service);
// the defaults codify the wiring documented in addons/test-proof/README.md.
// These tests guard the invariants the chart must not regress:
//
//   - chart identity: name agentrunner-test-proof, and NO crds/ directory,
//   - values.yaml defaults reproduce the documented binary defaults
//     (httpPort :8080, dbPath /tmp/test-proof/claims.db, claimTtl 24h,
//     leaseTtl 10m, empty persistence + trustedKeys + signingKey + mcp +
//     oidc defaults),
//   - template guards: NO RBAC objects of any kind,
//     automountServiceAccountToken: false, hardened container
//     (readOnlyRootFilesystem, drop ALL), signing + trusted keys sourced
//     ONLY from Secret references (never plaintext values), and the
//     oidc-enabled-gated JWKS egress rule in the NetworkPolicy,
//   - rendered output (when helm is on PATH; the render tests skip
//     otherwise): the default render carries the emptyDir data volume, no
//     notary env, and a deny-all egress policy; persistence renders force
//     replicas: 1 + strategy: Recreate; oidc.enabled renders the allowlist
//     env + Secret-sourced signing key + DNS/:443 egress,
//   - env parity with the binary: every TESTPROOF_* env rendered by the
//     chart templates must actually be read by test-proofd (issue #473).
package testproof

import (
	"archive/tar"
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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
	if chart.Name != "agentrunner-test-proof" {
		t.Errorf("chart name = %q, want agentrunner-test-proof (agentrunner- prefix like the newest charts)", chart.Name)
	}
	if chart.Version == "" {
		t.Error("chart version must be set")
	}

	// No crds/ directory: the service watches zero CRDs; Helm crds/ never
	// upgrades anyway.
	if _, err := os.Stat(filepath.Join(chartDir, "crds")); err == nil {
		t.Error("chart must not ship a crds/ directory (zero-CRD chart)")
	}
}

func TestValuesDefaults(t *testing.T) {
	v := parseValues(t)
	image, _ := v["image"].(map[string]any)
	if image == nil || image["repository"] != "ghcr.io/wrossmorrow/agentrunner-test-proof" {
		t.Errorf("image.repository default = %v, want ghcr.io/wrossmorrow/agentrunner-test-proof", image)
	}
	if image == nil || toString(image["tag"]) != "latest" {
		t.Errorf("image.tag default = %v, want latest", image)
	}
	if image == nil || toString(image["pullPolicy"]) != "IfNotPresent" {
		t.Errorf("image.pullPolicy default = %v, want IfNotPresent", image)
	}

	// Defaults must equal the documented binary defaults so the default
	// render matches the addons/test-proof README env-var table.
	for key, want := range map[string]string{
		"httpPort": "8080", // TESTPROOF_HTTP_ADDR :8080
		"dbPath":   "/tmp/test-proof/claims.db",
		"claimTtl": "24h", // TESTPROOF_CLAIM_TTL default
		"leaseTtl": "10m", // documented lease TTL (design note §4)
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

	// Persistence defaults off: emptyDir is the v1 default (claims are
	// ephemeral, consumers fail open on a miss).
	p, _ := v["persistence"].(map[string]any)
	if p == nil {
		t.Fatal("values.yaml missing persistence block")
	}
	for _, key := range []string{"existingClaim", "size"} {
		if got := toString(p[key]); got != "" {
			t.Errorf("persistence.%s default = %q, want empty (emptyDir is the default)", key, got)
		}
	}

	// OIDC notary mode defaults off (pre-signed-only posture: egress []).
	oidc, _ := v["oidc"].(map[string]any)
	if oidc == nil {
		t.Fatal("values.yaml missing oidc block")
	}
	if oidc["enabled"] != false {
		t.Errorf("oidc.enabled = %v, want false (deny-all egress by default)", oidc["enabled"])
	}
	for _, key := range []string{"repositories", "jobWorkflowRefs", "refs", "events"} {
		list, ok := oidc[key].([]any)
		if !ok || len(list) != 0 {
			t.Errorf("oidc.%s default must be an empty list, got %v", key, oidc[key])
		}
	}

	// Secret-only key wiring: the trustedKeys/signingKey/mcp blocks may carry
	// no key beyond the Secret reference knobs, and no value may look like
	// key material.
	for _, block := range []string{"trustedKeys", "signingKey", "mcp"} {
		b, _ := v[block].(map[string]any)
		if b == nil {
			t.Fatalf("values.yaml missing %s block", block)
		}
		allowed := map[string]bool{"existingSecret": true, "existingSecretKey": true}
		for key, val := range b {
			if !allowed[key] {
				t.Errorf("%s block must not carry key %q (key material via Secret reference only)", block, key)
			}
			if toString(val) != "" && key != "existingSecretKey" {
				t.Errorf("%s.%s default = %q, want empty (opt-in via Secret reference only)", block, key, toString(val))
			}
			low := strings.ToLower(toString(val))
			if strings.Contains(low, "ed25519:") || strings.Contains(low, "-----begin") {
				t.Errorf("%s.%s must never carry key material (Secret reference only)", block, key)
			}
		}
		if toString(b["existingSecretKey"]) == "" {
			t.Errorf("%s.existingSecretKey must have a default key name", block)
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

// TestNoRBACAnywhere guards the zero-RBAC posture: the service never touches
// the Kubernetes API (token auth for /mcp callers is handled upstream by
// addons/mcp-gateway), so no template may define or reference RBAC objects,
// and the Deployment must never mount a token.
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
	// Key material must be sourced from Secret references, never literals:
	// TESTPROOF_TRUSTED_KEYS / TESTPROOF_SIGNING_KEY may only appear inside
	// valueFrom/secretKeyRef branches keyed on the existingSecret values.
	for _, needle := range []string{
		".Values.trustedKeys.existingSecret",
		".Values.signingKey.existingSecret",
		".Values.mcp.existingSecret",
	} {
		if !strings.Contains(deployment, needle) {
			t.Errorf("deployment must wire key env through %s", needle)
		}
	}
	for _, forbiddenValue := range []string{
		".Values.trustedKeys.value",
		".Values.trustedKeys.keys",
		".Values.signingKey.value",
		".Values.signingKey.keyMaterial",
		".Values.signingKey.privateKey",
		".Values.mcp.token",
		".Values.mcp.value",
	} {
		if strings.Contains(deployment, forbiddenValue) {
			t.Errorf("deployment must not read plaintext key material from %s (Secret reference only)", forbiddenValue)
		}
	}
	// Notary mode without a signing key Secret would countersign with
	// nothing: fail the render.
	if !strings.Contains(deployment, "oidc.enabled is set but signingKey.existingSecret is empty") {
		t.Error("deployment must fail the render when oidc.enabled lacks signingKey.existingSecret")
	}
	// Persistence forces single-replica + Recreate (SQLite has no
	// multi-writer support).
	if !strings.Contains(deployment, "type: Recreate") {
		t.Error("deployment must render strategy: Recreate under persistence")
	}
}

func TestTemplateGuards(t *testing.T) {
	service := readFile(t, filepath.Join("templates", "service.yaml"))
	netpol := readFile(t, filepath.Join("templates", "networkpolicy.yaml"))

	// Service: ClusterIP on the http port (the /v1/claims + well-known +
	// /healthz listener), port name rendered from values.
	for _, needle := range []string{
		"type: ClusterIP",
		"name: http",
		".Values.httpPort",
	} {
		if !strings.Contains(service, needle) {
			t.Errorf("service template missing %q", needle)
		}
	}

	// NetworkPolicy: Ingress+Egress policyTypes; ingress on httpPort;
	// egress deny-all ([] ) unless oidc.enabled, which adds DNS :53
	// (UDP+TCP to kube-dns / node-local-dns) and TCP :443 JWKS egress.
	for _, needle := range []string{
		"policyTypes:",
		"- Ingress",
		"- Egress",
		".Values.httpPort",
		".Values.oidc.enabled",
		"port: 53",
		"protocol: UDP",
		"protocol: TCP",
		"port: 443",
		"k8s-app: kube-dns",
		"k8s-app: node-local-dns",
		"169.254.20.10/32",
		".Values.oidc.jwksCidrs",
	} {
		if !strings.Contains(netpol, needle) {
			t.Errorf("networkpolicy template missing %q", needle)
		}
	}
	// The egress list must collapse to [] when oidc is disabled.
	if !strings.Contains(netpol, "[]") {
		t.Error("networkpolicy must render egress: [] when oidc.enabled is false (pre-signed-only posture)")
	}
	// Kubernetes API egress must never be granted (check the renderable
	// template body, ignoring comments that merely describe the posture).
	netpolCode := netpol
	for {
		start := strings.Index(netpolCode, "{{/*")
		if start < 0 {
			break
		}
		end := strings.Index(netpolCode[start:], "*/}}")
		if end < 0 {
			break
		}
		netpolCode = netpolCode[:start] + netpolCode[start+end+4:]
	}
	var codeLines []string
	for _, line := range strings.Split(netpolCode, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		codeLines = append(codeLines, line)
	}
	netpolCode = strings.Join(codeLines, "\n")
	for _, forbidden := range []string{"6443", "apiServerCidr", "kubernetes.default"} {
		if strings.Contains(netpolCode, forbidden) {
			t.Errorf("networkpolicy must not grant Kubernetes API egress (found %q)", forbidden)
		}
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
	args := append([]string{"template", "test-release", chartDir, "--namespace", "agentrunner-system"}, setArgs...)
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
		t.Fatal("missing Deployment/agentrunner-test-proof")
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
	// ServiceAccount/Role/RoleBinding, no PVC (emptyDir default).
	for key := range docs {
		kind := strings.SplitN(key, "/", 2)[0]
		switch kind {
		case "Deployment", "Service", "NetworkPolicy":
		default:
			t.Errorf("default render must ship Deployment/Service/NetworkPolicy only, found %s", key)
		}
	}
	for _, want := range []string{
		"Deployment/agentrunner-test-proof",
		"Service/agentrunner-test-proof",
		"NetworkPolicy/agentrunner-test-proof",
	} {
		if _, ok := docs[want]; !ok {
			t.Fatalf("missing %s", want)
		}
	}

	// Deployment: zero-RBAC + hardened posture, ephemeral data volume.
	dep := docs["Deployment/agentrunner-test-proof"]
	if got := toString(dep["spec"].(map[string]any)["replicas"]); got != "1" {
		t.Errorf("replicas = %v, want 1", dep["spec"].(map[string]any)["replicas"])
	}
	if strat, ok := dep["spec"].(map[string]any)["strategy"]; ok {
		t.Errorf("default render must not pin a strategy, got %v", strat)
	}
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
	if podSC["fsGroup"] != float64(65532) {
		t.Errorf("pod securityContext fsGroup = %v, want 65532 (data volume writability)", podSC["fsGroup"])
	}
	if seccomp, _ := podSC["seccompProfile"].(map[string]any)["type"]; seccomp != "RuntimeDefault" {
		t.Errorf("seccompProfile = %v, want RuntimeDefault", seccomp)
	}
	c := containerOf(t, dep)
	if c["image"] != "ghcr.io/wrossmorrow/agentrunner-test-proof:latest" {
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
	// The data volume must be an emptyDir mounted at the SQLite data dir.
	var dataDir bool
	for _, vol := range podSpec["volumes"].([]any) {
		v := vol.(map[string]any)
		if v["name"] == "data" {
			dataDir = true
			if _, ok := v["emptyDir"]; !ok {
				t.Errorf("data volume must be an emptyDir by default, got %v", v)
			}
		}
	}
	if !dataDir {
		t.Error("deployment must carry a data emptyDir (SQLite DB + -wal/-shm sidecars)")
	}
	for _, m := range c["volumeMounts"].([]any) {
		mv := m.(map[string]any)
		if mv["name"] == "data" && mv["mountPath"] != "/tmp" {
			t.Errorf("data mountPath = %v, want /tmp", mv["mountPath"])
		}
	}
	// Probes on /healthz.
	for _, probe := range []string{"readinessProbe", "livenessProbe"} {
		pr := c[probe].(map[string]any)["httpGet"].(map[string]any)
		if pr["path"] != "/healthz" || pr["port"] != "http" {
			t.Errorf("%s httpGet = %v, want /healthz on the http port", probe, pr)
		}
	}

	// Env: documented defaults wired from values; pre-signed-only posture —
	// no trusted-keys Secret configured, so no key env at all.
	env := envMap(c)
	for name, want := range map[string]string{
		"TESTPROOF_HTTP_ADDR": ":8080",
		"TESTPROOF_DB_PATH":   "/tmp/test-proof/claims.db",
		"TESTPROOF_CLAIM_TTL": "24h",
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
	for _, forbidden := range []string{
		"TESTPROOF_TRUSTED_KEYS", "TESTPROOF_SIGNING_KEY", "TESTPROOF_LEASE_TTL",
		"TESTPROOF_OIDC_REPOSITORIES", "TESTPROOF_OIDC_WORKFLOW_REFS",
		"TESTPROOF_OIDC_REFS", "TESTPROOF_OIDC_EVENTS",
	} {
		if _, ok := env[forbidden]; ok {
			t.Errorf("default render (pre-signed-only, no keys configured) must omit %s entirely", forbidden)
		}
	}

	// Service: exactly one port — http on httpPort.
	svc := docs["Service/agentrunner-test-proof"]
	ports := svc["spec"].(map[string]any)["ports"].([]any)
	if len(ports) != 1 {
		t.Fatalf("service must expose exactly one port, got %d", len(ports))
	}
	p := ports[0].(map[string]any)
	if p["name"] != "http" || p["port"] != float64(8080) {
		t.Errorf("service port = %v, want http/8080", p)
	}

	// NetworkPolicy: egress deny-all ([]), ingress on :8080 only.
	np := docs["NetworkPolicy/agentrunner-test-proof"]
	spec := np["spec"].(map[string]any)
	types := toStringSlice(spec["policyTypes"])
	if len(types) != 2 || types[0] != "Ingress" || types[1] != "Egress" {
		t.Errorf("policyTypes = %v, want [Ingress Egress]", spec["policyTypes"])
	}
	if eg, ok := spec["egress"]; !ok || len(eg.([]any)) != 0 {
		t.Errorf("egress = %v, want [] (deny-all when oidc.enabled is false)", spec["egress"])
	}
	ingress := spec["ingress"].([]any)
	if len(ingress) != 1 {
		t.Fatalf("networkpolicy must have exactly one ingress rule, got %d", len(ingress))
	}
	rulePorts := ingress[0].(map[string]any)["ports"].([]any)
	if len(rulePorts) != 1 || rulePorts[0].(map[string]any)["port"] != float64(8080) {
		t.Errorf("ingress ports = %v, want :8080 only", ingress[0])
	}
}

func TestRenderTrustedKeys(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	docs := renderDocs(t,
		"--set", "trustedKeys.existingSecret=test-proof-keys")
	env := envMap(containerOf(t, docs["Deployment/agentrunner-test-proof"]))

	tk, ok := env["TESTPROOF_TRUSTED_KEYS"]
	if !ok {
		t.Fatal("TESTPROOF_TRUSTED_KEYS env missing with trustedKeys.existingSecret set")
	}
	if _, inline := tk["value"]; inline {
		t.Error("TESTPROOF_TRUSTED_KEYS must never render as a literal value")
	}
	ref, _ := tk["valueFrom"].(map[string]any)["secretKeyRef"].(map[string]any)
	if ref == nil {
		t.Fatalf("TESTPROOF_TRUSTED_KEYS must wire through secretKeyRef, got %v", tk)
	}
	if ref["name"] != "test-proof-keys" || ref["key"] != "trusted-keys" {
		t.Errorf("secretKeyRef = %v, want name test-proof-keys key trusted-keys", ref)
	}

	// Custom secret + key renders through.
	docs = renderDocs(t,
		"--set", "trustedKeys.existingSecret=other-secret",
		"--set", "trustedKeys.existingSecretKey=keys")
	env = envMap(containerOf(t, docs["Deployment/agentrunner-test-proof"]))
	ref, _ = env["TESTPROOF_TRUSTED_KEYS"]["valueFrom"].(map[string]any)["secretKeyRef"].(map[string]any)
	if ref == nil || ref["name"] != "other-secret" || ref["key"] != "keys" {
		t.Errorf("secretKeyRef = %v, want name other-secret key keys", ref)
	}
}

func TestRenderMCP(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	docs := renderDocs(t, "--set", "mcp.existingSecret=test-proof-mcp")
	dep := docs["Deployment/agentrunner-test-proof"]
	c := containerOf(t, dep)
	env := envMap(c)

	// The env carries the FILE PATH only — never the token itself, never a
	// valueFrom reference.
	e, ok := env["TESTPROOF_MCP_AUTH_TOKEN_FILE"]
	if !ok {
		t.Fatal("TESTPROOF_MCP_AUTH_TOKEN_FILE env missing with mcp.existingSecret set")
	}
	if got := toString(e["value"]); got != "/var/run/test-proof/mcp/token" {
		t.Errorf("TESTPROOF_MCP_AUTH_TOKEN_FILE = %q, want /var/run/test-proof/mcp/token", got)
	}
	if _, inline := e["valueFrom"]; inline {
		t.Errorf("TESTPROOF_MCP_AUTH_TOKEN_FILE must be a plain path value, not valueFrom, got %v", e)
	}

	// A read-only Secret volume mounted at /var/run/test-proof/mcp, scoped
	// to the bearer key and mode 0440: the kubelet writes Secret files
	// root:root, and the pod's fsGroup: 65532 group-owns them, so 0440
	// (group read) is what lets the nonroot 65532 container open the token —
	// 0400 alone would EACCES and /mcp would fail closed forever.
	podSpec := dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	var secretName string
	var sec map[string]any
	for _, vol := range podSpec["volumes"].([]any) {
		v := vol.(map[string]any)
		if v["name"] == "mcp-auth" {
			sec, _ = v["secret"].(map[string]any)
			if sec == nil {
				t.Fatalf("mcp-auth volume must be a secret volume, got %v", v)
			}
			secretName, _ = sec["secretName"].(string)
		}
	}
	if secretName != "test-proof-mcp" {
		t.Errorf("mcp-auth volume secretName = %q, want test-proof-mcp", secretName)
	}
	if sec["defaultMode"] != float64(288) { // 0440
		t.Errorf("mcp-auth volume defaultMode = %v, want 0440 (288) paired with fsGroup 65532", sec["defaultMode"])
	}
	items, _ := sec["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("mcp-auth volume must project exactly one item (least privilege), got %v", sec["items"])
	}
	if it, _ := items[0].(map[string]any); it["key"] != "token" || it["path"] != "token" {
		t.Errorf("mcp-auth items[0] = %v, want key/token path/token", it)
	}
	var mounted bool
	for _, m := range c["volumeMounts"].([]any) {
		mv := m.(map[string]any)
		if mv["name"] == "mcp-auth" {
			mounted = true
			if mv["mountPath"] != "/var/run/test-proof/mcp" {
				t.Errorf("mcp-auth mountPath = %v, want /var/run/test-proof/mcp", mv["mountPath"])
			}
			if mv["readOnly"] != true {
				t.Errorf("mcp-auth mount must be readOnly, got %v", mv)
			}
		}
	}
	if !mounted {
		t.Error("mcp-auth volume must be mounted into the container")
	}

	// Custom key name renders through.
	docs = renderDocs(t,
		"--set", "mcp.existingSecret=other-mcp",
		"--set", "mcp.existingSecretKey=bearer")
	c = containerOf(t, docs["Deployment/agentrunner-test-proof"])
	if got := toString(envMap(c)["TESTPROOF_MCP_AUTH_TOKEN_FILE"]["value"]); got != "/var/run/test-proof/mcp/bearer" {
		t.Errorf("TESTPROOF_MCP_AUTH_TOKEN_FILE = %q, want /var/run/test-proof/mcp/bearer", got)
	}
	// The items-scoped projection follows the custom key on both key and path.
	for _, vol := range docs["Deployment/agentrunner-test-proof"]["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)["volumes"].([]any) {
		v := vol.(map[string]any)
		if v["name"] != "mcp-auth" {
			continue
		}
		items, _ := v["secret"].(map[string]any)["items"].([]any)
		it, _ := items[0].(map[string]any)
		if it["key"] != "bearer" || it["path"] != "bearer" {
			t.Errorf("mcp-auth items[0] = %v, want key/bearer path/bearer", it)
		}
	}
}

func TestRenderMCPDisabledByDefault(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	docs := renderDocs(t)
	dep := docs["Deployment/agentrunner-test-proof"]
	c := containerOf(t, dep)

	// Default (mcp.existingSecret unset): no env, no volume, no mount —
	// /mcp stays disabled, fail closed by omission.
	if _, ok := envMap(c)["TESTPROOF_MCP_AUTH_TOKEN_FILE"]; ok {
		t.Error("default render must omit TESTPROOF_MCP_AUTH_TOKEN_FILE (mcp.existingSecret unset)")
	}
	for _, m := range c["volumeMounts"].([]any) {
		if m.(map[string]any)["name"] == "mcp-auth" {
			t.Error("default render must not mount the mcp-auth volume")
		}
	}
	for _, vol := range dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)["volumes"].([]any) {
		if vol.(map[string]any)["name"] == "mcp-auth" {
			t.Error("default render must not carry the mcp-auth volume")
		}
	}
}

func TestRenderOIDCEnabled(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	docs := renderDocs(t,
		"--set", "oidc.enabled=true",
		"--set", "signingKey.existingSecret=test-proof-signer",
		"--set", "oidc.repositories={wrossmorrow/github-agent-runner}",
		"--set", "oidc.jobWorkflowRefs={wrossmorrow/github-agent-runner/.github/workflows/ci.yml@refs/heads/main}",
		"--set", "oidc.refs={refs/heads/main}",
		"--set", "oidc.events={pull_request}",
		"--set", "trustedKeys.existingSecret=test-proof-keys")
	c := containerOf(t, docs["Deployment/agentrunner-test-proof"])
	env := envMap(c)

	// Signing key: Secret reference only, never a literal.
	sk, ok := env["TESTPROOF_SIGNING_KEY"]
	if !ok {
		t.Fatal("TESTPROOF_SIGNING_KEY env missing with oidc.enabled set")
	}
	if _, inline := sk["value"]; inline {
		t.Error("TESTPROOF_SIGNING_KEY must never render as a literal value")
	}
	ref, _ := sk["valueFrom"].(map[string]any)["secretKeyRef"].(map[string]any)
	if ref == nil || ref["name"] != "test-proof-signer" || ref["key"] != "signing-key" {
		t.Errorf("TESTPROOF_SIGNING_KEY secretKeyRef = %v, want name test-proof-signer key signing-key", ref)
	}

	// Lease TTL + allowlist env rendered from values (comma-joined).
	for name, want := range map[string]string{
		"TESTPROOF_LEASE_TTL":          "10m",
		"TESTPROOF_OIDC_REPOSITORIES":  "wrossmorrow/github-agent-runner",
		"TESTPROOF_OIDC_WORKFLOW_REFS": "wrossmorrow/github-agent-runner/.github/workflows/ci.yml@refs/heads/main",
		"TESTPROOF_OIDC_REFS":          "refs/heads/main",
		"TESTPROOF_OIDC_EVENTS":        "pull_request",
	} {
		e, ok := env[name]
		if !ok {
			t.Errorf("oidc render missing env %s", name)
			continue
		}
		if got := toString(e["value"]); got != want {
			t.Errorf("env %s = %q, want %q", name, got, want)
		}
	}

	// NetworkPolicy: DNS + :443 JWKS egress now present, still no Kubernetes
	// API egress.
	np := docs["NetworkPolicy/agentrunner-test-proof"]
	egress := np["spec"].(map[string]any)["egress"].([]any)
	if len(egress) != 2 {
		t.Fatalf("oidc render must ship exactly two egress rules (DNS + JWKS), got %d", len(egress))
	}
	dnsPorts := egress[0].(map[string]any)["ports"].([]any)
	if len(dnsPorts) != 2 {
		t.Errorf("DNS egress rule must carry :53 UDP+TCP, got %v", dnsPorts)
	}
	jwks := egress[1].(map[string]any)
	jwksPorts := jwks["ports"].([]any)
	if len(jwksPorts) != 1 || jwksPorts[0].(map[string]any)["port"] != float64(443) ||
		jwksPorts[0].(map[string]any)["protocol"] != "TCP" {
		t.Errorf("JWKS egress must be TCP :443 only, got %v", jwksPorts)
	}
	if _, unrestricted := jwks["to"]; unrestricted {
		t.Error("default oidc render should leave :443 destination unrestricted only when jwksCidrs is empty")
	}
	for _, rule := range egress {
		for _, port := range rule.(map[string]any)["ports"].([]any) {
			if port.(map[string]any)["port"] == float64(6443) {
				t.Error("egress must never grant Kubernetes API (:6443)")
			}
		}
	}
}

func TestRenderOIDCJWKSCidrs(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	docs := renderDocs(t,
		"--set", "oidc.enabled=true",
		"--set", "signingKey.existingSecret=test-proof-signer",
		"--set", "oidc.jwksCidrs={192.0.2.0/24}")
	np := docs["NetworkPolicy/agentrunner-test-proof"]
	egress := np["spec"].(map[string]any)["egress"].([]any)
	jwks := egress[1].(map[string]any)
	to := jwks["to"].([]any)
	if len(to) != 1 {
		t.Fatalf("jwksCidrs must render one ipBlock peer, got %v", to)
	}
	block, _ := to[0].(map[string]any)["ipBlock"].(map[string]any)
	if block == nil || block["cidr"] != "192.0.2.0/24" {
		t.Errorf("jwks egress ipBlock = %v, want cidr 192.0.2.0/24", to[0])
	}
}

func TestRenderOIDCMissingSigningKey(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	cmd := exec.Command("helm", "template", "test-release", chartDir, "--namespace", "agentrunner-system",
		"--set", "oidc.enabled=true")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err == nil {
		t.Fatal("helm template must fail when oidc.enabled lacks signingKey.existingSecret")
	}
	if !strings.Contains(stderr.String(), "signingKey.existingSecret") {
		t.Errorf("render failure must name signingKey.existingSecret, got:\n%s", stderr.String())
	}
}

func TestRenderPersistence(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	// Existing claim: PVC volume mount, forced single replica + Recreate
	// (even with replicas: 3 in values — SQLite has no multi-writer).
	docs := renderDocs(t,
		"--set", "replicas=3",
		"--set", "persistence.existingClaim=test-proof-db")
	dep := docs["Deployment/agentrunner-test-proof"]
	spec := dep["spec"].(map[string]any)
	if got := toString(spec["replicas"]); got != "1" {
		t.Errorf("persistence render replicas = %v, want forced 1", spec["replicas"])
	}
	if strat, _ := spec["strategy"].(map[string]any)["type"]; strat != "Recreate" {
		t.Errorf("persistence render strategy = %v, want Recreate", spec["strategy"])
	}
	podSpec := spec["template"].(map[string]any)["spec"].(map[string]any)
	var claim string
	for _, vol := range podSpec["volumes"].([]any) {
		v := vol.(map[string]any)
		if v["name"] == "data" {
			if pvc, ok := v["persistentVolumeClaim"].(map[string]any); ok {
				claim, _ = pvc["claimName"].(string)
			}
		}
	}
	if claim != "test-proof-db" {
		t.Errorf("data volume claimName = %q, want test-proof-db", claim)
	}
	if _, ok := docs["PersistentVolumeClaim/agentrunner-test-proof-data"]; ok {
		t.Error("rendering persistence.existingClaim must not create a chart-managed PVC")
	}

	// persistence.size: chart provisions the PVC at that size.
	docs = renderDocs(t, "--set", "persistence.size=2Gi")
	pvc, ok := docs["PersistentVolumeClaim/agentrunner-test-proof-data"]
	if !ok {
		t.Fatal("persistence.size render must ship a chart-managed PVC")
	}
	storage := pvc["spec"].(map[string]any)["resources"].(map[string]any)["requests"].(map[string]any)["storage"]
	if toString(storage) != "2Gi" {
		t.Errorf("PVC storage = %v, want 2Gi", storage)
	}
	dep = docs["Deployment/agentrunner-test-proof"]
	spec = dep["spec"].(map[string]any)
	if got := toString(spec["replicas"]); got != "1" {
		t.Errorf("persistence.size render replicas = %v, want forced 1", spec["replicas"])
	}
	if strat, _ := spec["strategy"].(map[string]any)["type"]; strat != "Recreate" {
		t.Errorf("persistence.size render strategy = %v, want Recreate", strat)
	}
	podSpec = spec["template"].(map[string]any)["spec"].(map[string]any)
	var provisioned string
	for _, vol := range podSpec["volumes"].([]any) {
		v := vol.(map[string]any)
		if v["name"] == "data" {
			if pvcRef, ok := v["persistentVolumeClaim"].(map[string]any); ok {
				provisioned, _ = pvcRef["claimName"].(string)
			}
		}
	}
	if provisioned != "agentrunner-test-proof-data" {
		t.Errorf("data volume claimName = %q, want agentrunner-test-proof-data", provisioned)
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
		if strings.HasPrefix(filepath.ToSlash(hdr.Name), "agentrunner-test-proof/crds") {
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

// TestEnvParityWithBinary guards the chart-vs-binary env contract (issue
// #473): every TESTPROOF_* env name rendered by the chart templates must be
// read by addons/test-proof/cmd/test-proofd. A chart env the binary never
// reads is silently dropped — with oidc.enabled that means an operator's
// allowlist pin (e.g. oidc.jobWorkflowRefs) is ignored while the chart
// appears to be enforcing it. This test runs unconditionally (no helm
// required): it scans the raw templates, not rendered output.
func TestEnvParityWithBinary(t *testing.T) {
	tmplDir := filepath.Join(chartDir, "templates")
	entries, err := os.ReadDir(tmplDir)
	if err != nil {
		t.Fatalf("read templates dir: %v", err)
	}
	envRE := regexp.MustCompile(`(?m)^\s*- name: (TESTPROOF_[A-Z0-9_]+)\s*$`)
	rendered := map[string]bool{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		src, err := os.ReadFile(filepath.Join(tmplDir, e.Name()))
		if err != nil {
			t.Fatalf("read template %s: %v", e.Name(), err)
		}
		for _, m := range envRE.FindAllSubmatch(src, -1) {
			rendered[string(m[1])] = true
		}
	}
	if len(rendered) == 0 {
		t.Fatal("no TESTPROOF_* env names found in chart templates; did the naming convention change?")
	}

	mainSrc, err := os.ReadFile(filepath.Join(chartDir, "..", "..", "addons", "test-proof", "cmd", "test-proofd", "main.go"))
	if err != nil {
		t.Fatalf("read test-proofd main.go: %v", err)
	}
	for name := range rendered {
		if !strings.Contains(string(mainSrc), `"`+name+`"`) {
			t.Errorf("chart renders env %s but test-proofd never reads it (env would be silently dropped; see issue #473)", name)
		}
	}
}

func containsString(haystack []string, needle string) bool {
	for _, s := range haystack {
		if s == needle {
			return true
		}
	}
	return false
}
