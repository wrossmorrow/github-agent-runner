// Structural tests for the egress-gate Helm chart (issue #301).
//
// The chart mirrors the reference manifests under addons/egress-gate/deploy/
// following the envoyegress-proctor chart pattern (cert-manager PKI, hook-job
// CA distribution, fail-closed apiServerCidr); these tests guard the
// invariants the chart must not regress:
//
//   - chart identity: name egress-gate, and NO crds/ directory,
//   - values.yaml defaults reproduce the deploy/ manifest behavior
//     (image repo, replicas, server tunables, the fail-closed unroutable
//     API server CIDR placeholder, pki.enabled=true, empty
//     tlsDistributionNamespaces, digest-required CA-distribution image),
//   - template guards: PKI gated on pki.enabled, NetworkPolicy ships the
//     pod+namespace selector PAIR for :8443 ingress, and the
//     ClusterRoleBinding grants exactly system:auth-delegator,
//   - rendered output (when helm is on PATH; the render tests skip
//     otherwise): default and minimal-values renders produce the
//     reference semantics, and the CA-distribution hook posture matches the
//     proctor chart's.
//
// addons/egress-gate/deploy/ stays the operational source of truth and is
// intentionally untouched (issue #301, same decision as envoyegress-proctor
// #45).
package egressgate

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
	if chart.Name != "egress-gate" {
		t.Errorf("chart name = %q, want egress-gate", chart.Name)
	}
	if chart.Version == "" {
		t.Error("chart version must be set")
	}

	// No crds/ directory: egress-gate watches zero CRDs; Helm crds/ never
	// upgrades anyway.
	if _, err := os.Stat(filepath.Join(chartDir, "crds")); err == nil {
		t.Error("chart must not ship a crds/ directory (egress-gate watches zero CRDs)")
	}
}

func TestValuesDefaults(t *testing.T) {
	var v map[string]any
	if err := yaml.Unmarshal([]byte(readFile(t, "values.yaml")), &v); err != nil {
		t.Fatalf("parse values.yaml: %v", err)
	}
	image, _ := v["image"].(map[string]any)
	if image == nil || image["repository"] != "ghcr.io/wrossmorrow/agentrunner-egress-gate" {
		t.Errorf("image.repository default = %v, want ghcr.io/wrossmorrow/agentrunner-egress-gate", image)
	}
	if image == nil || toString(image["tag"]) == "" {
		t.Errorf("image.tag default must be set (got %v)", image)
	}
	// Server tunables must equal the addons/egress-gate binary defaults so
	// the default render is semantically identical to deploy/.
	for key, want := range map[string]string{
		"replicas":        "2",
		"audience":        "agentrunner-egress-gate",
		"allowedPorts":    "443",
		"listenAddr":      ":8443",
		"healthAddr":      ":9090",
		"apiServerCidr":   "192.0.2.1/32", // fail-closed unroutable placeholder
		"caConfigMapName": "egress-gate-ca",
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
	// apiServerPorts covers both API server ports the deploy/ manifest
	// allows (6443 and 443).
	if ports := toStringSlice(v["apiServerPorts"]); len(ports) != 2 ||
		!containsString(ports, "6443") || !containsString(ports, "443") {
		t.Errorf("apiServerPorts default = %v, want [6443, 443]", v["apiServerPorts"])
	}
	pki, _ := v["pki"].(map[string]any)
	if pki == nil || pki["enabled"] != true {
		t.Errorf("pki.enabled default = %v, want true", pki)
	}
	if ns, ok := v["tlsDistributionNamespaces"].([]any); !ok || len(ns) != 0 {
		t.Errorf("tlsDistributionNamespaces default = %v, want empty list", v["tlsDistributionNamespaces"])
	}
	// Peer-namespace selector for the NetworkPolicy ingress rule (required,
	// fail-closed render when empty), extra consumers off by default, and
	// the GKE NodeLocal DNSCache resolver in the DNS egress allow-list
	// (gkeNodeLocalDNSCacheCIDR in pkg/render).
	if got := toString(v["peerNamespaceLabelKey"]); got != "agentrunner.io/egress-gate-peers" {
		t.Errorf("peerNamespaceLabelKey default = %q, want agentrunner.io/egress-gate-peers", got)
	}
	if got := toString(v["peerNamespaceLabelValue"]); got != "true" {
		t.Errorf("peerNamespaceLabelValue default = %q, want \"true\"", got)
	}
	if peers := toStringSlice(v["extraIngressPeers"]); len(peers) != 0 {
		t.Errorf("extraIngressPeers default = %v, want empty list", v["extraIngressPeers"])
	}
	if cidrs := toStringSlice(v["dnsAllowCidrs"]); len(cidrs) != 1 || cidrs[0] != "169.254.20.10/32" {
		t.Errorf("dnsAllowCidrs default = %v, want [169.254.20.10/32] (GKE NodeLocal DNSCache)", v["dnsAllowCidrs"])
	}
	if got, ok := v["allowedNamespaces"]; !ok || toString(got) != "" {
		t.Errorf("allowedNamespaces default = %v, want \"\" (any namespace, binary default)", got)
	}
	// The CA-distribution hook job holds a token that can read the CA
	// secret (CA key material) and write into runner namespaces: its image
	// must be pinned by @sha256 digest by default, never a mutable tag
	// alone.
	cd, _ := v["caDistribution"].(map[string]any)
	cdImage, _ := cd["image"].(map[string]any)
	digest, _ := cdImage["digest"].(string)
	if !strings.HasPrefix(digest, "sha256:") || len(digest) != len("sha256:")+64 {
		t.Errorf("caDistribution.image.digest default = %q, want a full sha256:<64 hex> pin", digest)
	}
	if got := toString(cd["readyRetries"]); got != "60" {
		t.Errorf("caDistribution.readyRetries = %q, want 60", got)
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
	pki := readFile(t, filepath.Join("templates", "pki.yaml"))
	netpol := readFile(t, filepath.Join("templates", "networkpolicy.yaml"))
	crb := readFile(t, filepath.Join("templates", "clusterrolebinding.yaml"))
	deployment := readFile(t, filepath.Join("templates", "deployment.yaml"))

	// PKI gated on pki.enabled and mirroring the cert-manager chain.
	if !strings.Contains(pki, "pki.enabled") {
		t.Error("pki template must be gated on pki.enabled")
	}
	for _, kind := range []string{
		"kind: Issuer", "kind: Certificate",
		"name: egress-gate-selfsigned", "name: egress-gate-ca",
		"name: egress-gate-ca-issuer", "name: egress-gate-tls",
	} {
		if !strings.Contains(pki, kind) {
			t.Errorf("pki template missing %q (egress-gate-selfsigned -> egress-gate-ca -> egress-gate-tls chain)", kind)
		}
	}

	// NetworkPolicy: :8443 ingress from the pod+namespace selector PAIR
	// (a bare podSelector only matches pods in this namespace — the peer
	// namespaces must opt in with the peer label), the peer label
	// parameterized with fail-closed required guards, additional shared
	// consumers admitted via extraIngressPeers, and the API server CIDR
	// parameterized (fail-closed placeholder).
	for _, needle := range []string{
		"podSelector:",
		"app.kubernetes.io/managed-by: agentrunner",
		"namespaceSelector:",
		".Values.peerNamespaceLabelKey",
		".Values.peerNamespaceLabelValue",
		".Values.extraIngressPeers",
		".Values.dnsAllowCidrs",
		"port: 8443",
		".Values.apiServerCidr",
	} {
		if !strings.Contains(netpol, needle) {
			t.Errorf("networkpolicy template missing %q", needle)
		}
	}
	if strings.Contains(netpol, "agentrunner.io/egress-gate-peers:") {
		t.Error("networkpolicy template must not hardcode the peer label; render it from peerNamespaceLabelKey")
	}
	// :9090 must stay default-denied (no ingress rule opens it).
	if strings.Contains(netpol, "port: 9090") {
		t.Error("networkpolicy template must not admit :9090 ingress (EGR-07a)")
	}

	// ClusterRoleBinding grants exactly the built-in system:auth-delegator
	// (egress-gate is a policy-free gate with no cluster-state read access).
	if !strings.Contains(crb, "name: system:auth-delegator") {
		t.Error("clusterrolebinding template must bind system:auth-delegator")
	}
	// The only "kind: ClusterRole" line may be the roleRef (a
	// ClusterRoleBinding referencing the built-in role); no ClusterRole
	// object may be defined, and no broader role may be granted.
	if n := strings.Count(crb, "kind: ClusterRole\n"); n != 1 {
		t.Errorf("clusterrolebinding template must reference exactly one ClusterRole (roleRef only), found %d", n)
	}
	for _, forbidden := range []string{"cluster-admin", "secrets"} {
		if strings.Contains(crb, forbidden) {
			t.Errorf("clusterrolebinding template must not widen beyond system:auth-delegator (found %q)", forbidden)
		}
	}

	// Deployment: automountServiceAccountToken is required for the
	// in-cluster TokenReview client (deliberate difference from the
	// proctor chart, which projects the token instead). The tls-certs
	// Secret mounts 0440 with fsGroup 65532 (the kubelet writes Secret
	// volumes root:root; group read is what lets UID 65532 open tls.key —
	// 0400 crashloops on EACCES).
	for _, needle := range []string{
		"automountServiceAccountToken: true",
		"enableServiceLinks: false",
		"secretName: egress-gate-tls",
		"defaultMode: 0440",
		"fsGroup: 65532",
		"runAsNonRoot: true",
		"readOnlyRootFilesystem: true",
		"seccompProfile:",
		"RuntimeDefault",
		".Values.allowedNamespaces",
	} {
		if !strings.Contains(deployment, needle) {
			t.Errorf("deployment template missing %q", needle)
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
	args := append([]string{"template", "test-release", chartDir, "--namespace", "egress-gate"}, setArgs...)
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

	// ServiceAccount + the system:auth-delegator-only binding.
	if _, ok := docs["ServiceAccount/egress-gate"]; !ok {
		t.Fatal("missing ServiceAccount/egress-gate")
	}
	crb, ok := docs["ClusterRoleBinding/egress-gate-auth-delegator"]
	if !ok {
		t.Fatal("missing ClusterRoleBinding/egress-gate-auth-delegator")
	}
	roleRef := crb["roleRef"].(map[string]any)
	if roleRef["name"] != "system:auth-delegator" || roleRef["kind"] != "ClusterRole" {
		t.Errorf("ClusterRoleBinding roleRef = %v, want ClusterRole/system:auth-delegator", roleRef)
	}

	// Service: ClusterIP 8443 (CONNECT), the only exposed port.
	svc, ok := docs["Service/egress-gate"]
	if !ok {
		t.Fatal("missing Service/egress-gate")
	}
	ports := svc["spec"].(map[string]any)["ports"].([]any)
	if len(ports) != 1 {
		t.Fatalf("service must expose exactly one port, got %d", len(ports))
	}
	p := ports[0].(map[string]any)
	if p["port"] != float64(8443) || p["name"] != "connect" {
		t.Errorf("service port = %v, want connect/8443", p)
	}
	sel := svc["spec"].(map[string]any)["selector"].(map[string]any)
	if sel["app.kubernetes.io/name"] != "egress-gate" || len(sel) != 1 {
		t.Errorf("service selector = %v, want app.kubernetes.io/name only (deploy/ semantics)", sel)
	}

	// NetworkPolicy: the ingress rule pairs podSelector with
	// namespaceSelector; egress is public-443 + DNS + API server.
	np, ok := docs["NetworkPolicy/egress-gate"]
	if !ok {
		t.Fatal("missing NetworkPolicy/egress-gate")
	}
	spec := np["spec"].(map[string]any)
	ingress, _ := spec["ingress"].([]any)
	if len(ingress) != 1 {
		t.Fatalf("networkpolicy must have exactly one ingress rule, got %d", len(ingress))
	}
	from := ingress[0].(map[string]any)["from"].([]any)
	peer := from[0].(map[string]any)
	if _, ok := peer["podSelector"]; !ok {
		t.Error("ingress from rule must carry a podSelector (app.kubernetes.io/managed-by: agentrunner)")
	}
	nsSel, ok := peer["namespaceSelector"].(map[string]any)
	if !ok {
		t.Fatal("ingress from rule must pair the podSelector with a namespaceSelector (agentrunner.io/egress-gate-peers)")
	}
	if nsSel["matchLabels"].(map[string]any)["agentrunner.io/egress-gate-peers"] != "true" {
		t.Errorf("namespaceSelector = %v, want agentrunner.io/egress-gate-peers: \"true\"", nsSel)
	}
	egress, _ := spec["egress"].([]any)
	if len(egress) != 3 {
		t.Fatalf("networkpolicy egress must be public-443 + DNS + API server, got %d rules", len(egress))
	}
	// DNS rule: kube-system namespaceSelector PLUS the dnsAllowCidrs
	// ipBlocks (GKE NodeLocal DNSCache resolver by default).
	dnsRule := egress[1].(map[string]any)
	var sawKubeSystem, sawNodeLocal bool
	for _, to := range dnsRule["to"].([]any) {
		tm := to.(map[string]any)
		if nsSel, ok := tm["namespaceSelector"].(map[string]any); ok {
			if nsSel["matchLabels"].(map[string]any)["kubernetes.io/metadata.name"] == "kube-system" {
				sawKubeSystem = true
			}
		}
		if blk, ok := tm["ipBlock"].(map[string]any); ok {
			if blk["cidr"] == "169.254.20.10/32" {
				sawNodeLocal = true
			}
		}
	}
	if !sawKubeSystem {
		t.Error("DNS egress rule must allow kube-system namespaceSelector")
	}
	if !sawNodeLocal {
		t.Error("DNS egress rule must allow the 169.254.20.10/32 ipBlock (GKE NodeLocal DNSCache, dnsAllowCidrs default)")
	}

	// Deployment: reference-manifest semantics (deploy/deployment.yaml).
	dep, ok := docs["Deployment/egress-gate"]
	if !ok {
		t.Fatal("missing Deployment/egress-gate")
	}
	podSpec := dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	if sa := podSpec["serviceAccountName"]; sa != "egress-gate" {
		t.Errorf("serviceAccountName = %v, want egress-gate", sa)
	}
	// Required for the in-cluster TokenReview client (deliberate
	// difference from the proctor chart, which projects the token).
	if podSpec["automountServiceAccountToken"] != true {
		t.Error("automountServiceAccountToken must be true (in-cluster TokenReview client)")
	}
	if podSpec["enableServiceLinks"] != false {
		t.Error("enableServiceLinks must be false (no namespace Service env injection)")
	}
	podSC := podSpec["securityContext"].(map[string]any)
	if podSC["runAsNonRoot"] != true || podSC["runAsUser"] != float64(65532) {
		t.Errorf("pod securityContext = %v, want runAsNonRoot 65532", podSC)
	}
	// fsGroup makes the kubelet-written root:root Secret volume files
	// group-owned by 65532 so the 0440 tls-certs mode grants the container
	// user read (0400 alone crashloops on EACCES).
	if podSC["fsGroup"] != float64(65532) {
		t.Errorf("pod securityContext fsGroup = %v, want 65532 (group-readable Secret volumes)", podSC["fsGroup"])
	}
	if seccomp, _ := podSC["seccompProfile"].(map[string]any)["type"]; seccomp != "RuntimeDefault" {
		t.Errorf("seccompProfile = %v, want RuntimeDefault", seccomp)
	}
	containers := podSpec["containers"].([]any)
	if len(containers) != 1 {
		t.Fatalf("exactly one container expected, got %d", len(containers))
	}
	c := containers[0].(map[string]any)
	if c["image"] != "ghcr.io/wrossmorrow/agentrunner-egress-gate:latest" {
		t.Errorf("image = %v, want the default image", c["image"])
	}
	args := toStringSlice(c["args"])
	for _, want := range []string{
		"--tls-cert=/etc/egress-gate/certs/tls.crt",
		"--tls-key=/etc/egress-gate/certs/tls.key",
		"--audience=agentrunner-egress-gate",
		"--allowed-ports=443",
		"--listen-addr=:8443",
		"--health-addr=:9090",
	} {
		if !containsString(args, want) {
			t.Errorf("deployment args missing %q (got %v)", want, args)
		}
	}
	csc := c["securityContext"].(map[string]any)
	if csc["readOnlyRootFilesystem"] != true || csc["allowPrivilegeEscalation"] != false {
		t.Errorf("container securityContext = %v, want readOnlyRootFilesystem + no privilege escalation", csc)
	}
	caps, _ := csc["capabilities"].(map[string]any)
	if !containsString(toStringSlice(caps["drop"]), "ALL") {
		t.Errorf("container capabilities drop = %v, want [ALL]", caps)
	}
	// Probes on the :9090 health listener; egress-gate-tls Secret at 0440
	// (group read via fsGroup, not 0400 owner-only).
	for _, probe := range []string{"readinessProbe", "livenessProbe"} {
		pr := c[probe].(map[string]any)["httpGet"].(map[string]any)
		if pr["path"] != "/healthz" || pr["port"] != "metrics" {
			t.Errorf("%s httpGet = %v, want /healthz on the metrics port", probe, pr)
		}
	}
	volumes := podSpec["volumes"].([]any)
	var secretFound bool
	for _, vol := range volumes {
		v := vol.(map[string]any)
		if v["name"] == "tls-certs" {
			secretFound = true
			sec := v["secret"].(map[string]any)
			if sec["secretName"] != "egress-gate-tls" {
				t.Errorf("tls-certs volume secretName = %v, want egress-gate-tls", sec["secretName"])
			}
			if sec["defaultMode"] != float64(288) { // 0440
				t.Errorf("tls-certs volume defaultMode = %v, want 0440 (288, group read via fsGroup)", sec["defaultMode"])
			}
		}
	}
	if !secretFound {
		t.Errorf("deployment volumes missing tls-certs secret, got %v", volumes)
	}

	// PKI: the cert-manager chain renders by default.
	for _, key := range []string{
		"Issuer/egress-gate-selfsigned", "Certificate/egress-gate-ca",
		"Issuer/egress-gate-ca-issuer", "Certificate/egress-gate-tls",
	} {
		if _, ok := docs[key]; !ok {
			t.Errorf("missing %s (pki.enabled defaults to true)", key)
		}
	}
	tlsCert := docs["Certificate/egress-gate-tls"]
	dnsNames := toStringSlice(tlsCert["spec"].(map[string]any)["dnsNames"])
	wantSANs := []string{"egress-gate.egress-gate.svc", "egress-gate.egress-gate.svc.cluster.local"}
	for _, want := range wantSANs {
		if !containsString(dnsNames, want) {
			t.Errorf("Certificate/egress-gate-tls dnsNames missing %q (got %v)", want, dnsNames)
		}
	}

	// Default tlsDistributionNamespaces is empty: no hook job renders.
	for key := range docs {
		if strings.Contains(key, "ca-dist") {
			t.Errorf("CA-distribution hook must not render with empty tlsDistributionNamespaces, found %s", key)
		}
	}
}

func TestRenderMinimalValues(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	docs := renderDocs(t,
		"--set", "image.tag=test",
		"--set", "apiServerCidr=10.0.0.0/8",
		"--set", "audience=", "--set", "allowedPorts=",
		"--set", "listenAddr=", "--set", "healthAddr=")

	dep := docs["Deployment/egress-gate"]
	if dep == nil {
		t.Fatal("missing Deployment/egress-gate")
	}
	c := dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)
	if c["image"] != "ghcr.io/wrossmorrow/agentrunner-egress-gate:test" {
		t.Errorf("image = %v, want the --set tag override applied", c["image"])
	}
	// Empty tunables omit the flag entirely (binary default applies).
	args := toStringSlice(c["args"])
	for _, want := range []string{"--audience=", "--allowed-ports=", "--listen-addr=", "--health-addr=", "--allowed-namespaces="} {
		if containsString(args, want) {
			t.Errorf("empty server tunable must omit the flag, found %q in %v", want, args)
		}
	}
	// An empty dnsAllowCidrs list leaves only the kube-system namespaceSelector.
	dir := t.TempDir()
	dnsFile := filepath.Join(dir, "values.yaml")
	if err := os.WriteFile(dnsFile, []byte("dnsAllowCidrs: []\n"), 0o600); err != nil {
		t.Fatalf("write dns values file: %v", err)
	}
	var np0 map[string]any
	for _, doc := range parseDocs(runHelm(t, "template", "test-release", chartDir,
		"--namespace", "egress-gate", "-f", dnsFile)) {
		if doc["kind"] == "NetworkPolicy" {
			np0 = doc
		}
	}
	if np0 == nil {
		t.Fatal("missing NetworkPolicy/egress-gate")
	}
	dnsTo := np0["spec"].(map[string]any)["egress"].([]any)[1].(map[string]any)["to"].([]any)
	if len(dnsTo) != 1 {
		t.Errorf("empty dnsAllowCidrs must render only the kube-system namespaceSelector, got %v", dnsTo)
	}
	np := docs["NetworkPolicy/egress-gate"]
	if np == nil {
		t.Fatal("missing NetworkPolicy/egress-gate")
	}
	egress := np["spec"].(map[string]any)["egress"].([]any)
	apiRule := egress[len(egress)-1].(map[string]any)
	ipBlock := apiRule["to"].([]any)[0].(map[string]any)["ipBlock"].(map[string]any)
	if ipBlock["cidr"] != "10.0.0.0/8" {
		t.Errorf("api server egress cidr = %v, want 10.0.0.0/8", ipBlock["cidr"])
	}
	apiPorts := apiRule["ports"].([]any)
	if len(apiPorts) != 2 || apiPorts[0].(map[string]any)["port"] != float64(6443) {
		t.Errorf("api server egress ports = %v, want [6443, 443]", apiPorts)
	}
}

// TestRenderPeerLabelParameterized guards the config-validator-mcp-derived
// peer-label pattern: the ingress namespaceSelector renders from
// peerNamespaceLabelKey/peerNamespaceLabelValue, and the render fails
// closed (required guards) when the key is empty — an unfiltered
// namespaceSelector would admit the whole cluster.
func TestRenderPeerLabelParameterized(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	docs := renderDocs(t,
		"--set", "peerNamespaceLabelKey=example.io/peers",
		"--set", "peerNamespaceLabelValue=yes")
	np := docs["NetworkPolicy/egress-gate"]
	if np == nil {
		t.Fatal("missing NetworkPolicy/egress-gate")
	}
	ingress := np["spec"].(map[string]any)["ingress"].([]any)
	if len(ingress) != 1 {
		t.Fatalf("networkpolicy must have exactly one ingress rule, got %d", len(ingress))
	}
	from := ingress[0].(map[string]any)["from"].([]any)
	nsSel := from[0].(map[string]any)["namespaceSelector"].(map[string]any)
	if nsSel["matchLabels"].(map[string]any)["example.io/peers"] != "yes" {
		t.Errorf("namespaceSelector = %v, want example.io/peers: \"yes\"", nsSel)
	}

	cmd := exec.Command("helm", "template", "test-release", chartDir, "--namespace", "egress-gate",
		"--set", "peerNamespaceLabelKey=")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err == nil {
		t.Fatal("helm template must fail when peerNamespaceLabelKey is empty (fail closed)")
	}
	if !strings.Contains(stderr.String(), "peerNamespaceLabelKey") {
		t.Errorf("render failure must name the missing value, got:\n%s", stderr.String())
	}
}

// TestRenderExtraIngressPeers guards the multi-consumer ingress knob: each
// extraIngressPeers entry adds a from: peer (podSelector + namespaceSelector
// pair) on the SAME single :8443 ingress rule, so shared consumers like
// interactive-sessions sandboxes are admitted via values alone.
func TestRenderExtraIngressPeers(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	docs := renderDocs(t, "--set-json", `extraIngressPeers=[`+
		`{"podSelector":{"app.kubernetes.io/component":"sandbox"},`+
		`"namespaceSelector":{"kubernetes.io/metadata.name":"interactive-sessions"}}]`)
	np := docs["NetworkPolicy/egress-gate"]
	if np == nil {
		t.Fatal("missing NetworkPolicy/egress-gate")
	}
	ingress := np["spec"].(map[string]any)["ingress"].([]any)
	if len(ingress) != 1 {
		t.Fatalf("extraIngressPeers must add peers on the same :8443 rule, got %d rules", len(ingress))
	}
	rule := ingress[0].(map[string]any)
	if ports := rule["ports"].([]any); len(ports) != 1 || ports[0].(map[string]any)["port"] != float64(8443) {
		t.Errorf("ingress ports = %v, want only 8443", ports)
	}
	from := rule["from"].([]any)
	if len(from) != 2 {
		t.Fatalf("ingress from peers = %d, want 2 (ARC default + extraIngressPeers entry)", len(from))
	}
	extra := from[1].(map[string]any)
	podSel, _ := extra["podSelector"].(map[string]any)["matchLabels"].(map[string]any)
	if podSel["app.kubernetes.io/component"] != "sandbox" {
		t.Errorf("extra peer podSelector = %v, want app.kubernetes.io/component: sandbox", podSel)
	}
	nsSel, _ := extra["namespaceSelector"].(map[string]any)["matchLabels"].(map[string]any)
	if nsSel["kubernetes.io/metadata.name"] != "interactive-sessions" {
		t.Errorf("extra peer namespaceSelector = %v, want kubernetes.io/metadata.name: interactive-sessions", nsSel)
	}
}

// TestRenderExtraIngressPeersEmptySelectorsFailClosed guards against the
// fail-open gap fixed per review on PR #323: helm's `required` accepts an
// EMPTY map, which would render `matchLabels: {}` — matching ALL pods in
// the target namespaces (podSelector) or ALL namespaces (namespaceSelector).
// The template must reject empty maps via sprig `empty` + `fail`.
func TestRenderExtraIngressPeersEmptySelectorsFailClosed(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	cases := []struct {
		name    string
		value   string
		wantErr string
	}{
		{
			name:    "empty podSelector",
			value:   `[{"podSelector":{},"namespaceSelector":{"a":"b"}}]`,
			wantErr: "non-empty podSelector",
		},
		{
			name:    "missing podSelector",
			value:   `[{"namespaceSelector":{"a":"b"}}]`,
			wantErr: "non-empty podSelector",
		},
		{
			name:    "empty namespaceSelector",
			value:   `[{"podSelector":{"a":"b"},"namespaceSelector":{}}]`,
			wantErr: "non-empty namespaceSelector",
		},
		{
			name:    "missing namespaceSelector",
			value:   `[{"podSelector":{"a":"b"}}]`,
			wantErr: "non-empty namespaceSelector",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("helm", "template", "test-release", chartDir,
				"--namespace", "egress-gate",
				"--set-json", "extraIngressPeers="+tc.value)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if err := cmd.Run(); err == nil {
				t.Fatal("helm template must fail when an extraIngressPeers selector map is empty (fail closed)")
			}
			if !strings.Contains(stderr.String(), tc.wantErr) {
				t.Errorf("render failure must name the empty selector (%q), got:\n%s", tc.wantErr, stderr.String())
			}
		})
	}
}

// TestRenderAllowedNamespaces guards the --allowed-namespaces wiring:
// the value feeds the container arg (empty = omitted, binary default).
func TestRenderAllowedNamespaces(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	docs := renderDocs(t, "--set", "allowedNamespaces=interactive-sessions\\,arc-runners")
	dep := docs["Deployment/egress-gate"]
	if dep == nil {
		t.Fatal("missing Deployment/egress-gate")
	}
	args := toStringSlice(dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)["args"])
	if !containsString(args, "--allowed-namespaces=interactive-sessions,arc-runners") {
		t.Errorf("deployment args missing --allowed-namespaces wiring (got %v)", args)
	}
}

func TestRenderPkiDisabled(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	docs := renderDocs(t, "--set", "pki.enabled=false",
		"--set", "tlsDistributionNamespaces={agents}")
	for key := range docs {
		if strings.HasPrefix(key, "Certificate/") || strings.HasPrefix(key, "Issuer/") {
			t.Errorf("pki.enabled=false must render no cert-manager objects, found %s", key)
		}
		if strings.Contains(key, "ca-dist") {
			t.Errorf("pki.enabled=false must skip CA distribution (manual), found %s", key)
		}
	}
}

// TestRenderPkiSanPinnedToControllerSni guards the fix from review on PR
// #302: pkg/render's egressGateSNI (pkg/render/envoy_egress_gate.go) hardcodes
// the service-name component of the SNI to "egress-gate" (only the namespace
// derives from config), so the leaf cert SANs must not follow nameOverride —
// a renamed install would otherwise mint a cert whose SANs never match the
// client SNI, dead on arrival.
func TestRenderPkiSanPinnedToControllerSni(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	docs := renderDocs(t, "--set", "nameOverride=foo", "--namespace", "gates")
	cert := docs["Certificate/egress-gate-tls"]
	if cert == nil {
		t.Fatal("missing Certificate/egress-gate-tls")
	}
	dnsNames := toStringSlice(cert["spec"].(map[string]any)["dnsNames"])
	wantSANs := []string{"egress-gate.gates.svc", "egress-gate.gates.svc.cluster.local"}
	for _, want := range wantSANs {
		if !containsString(dnsNames, want) {
			t.Errorf("leaf dnsNames missing %q with nameOverride set (got %v)", want, dnsNames)
		}
	}
	for _, got := range dnsNames {
		if strings.HasPrefix(got, "foo.") {
			t.Errorf("leaf dnsNames %q follows nameOverride; SANs must be pinned to the controller's hardcoded egress-gate SNI", got)
		}
	}
}

// TestRenderCaDistribution guards the CA-distribution hook RBAC and job
// posture: the caller-namespace Role is name-scoped to the CA ConfigMap
// (except create), the Job has backoffLimit 0 (the in-container loop owns
// the wait budget), and the hook image is pinned by @sha256 digest.
func TestRenderCaDistribution(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	out := runHelm(t, "template", "test-release", chartDir, "--namespace", "egress-gate",
		"--set", "tlsDistributionNamespaces={agents}")

	const distName = "egress-gate-ca-dist"
	var callerRole, job map[string]any
	var secretRole map[string]any
	for _, doc := range parseDocs(out) {
		md, _ := doc["metadata"].(map[string]any)
		if md["name"] != distName {
			continue
		}
		switch doc["kind"] {
		case "Role":
			if ns, _ := md["namespace"].(string); ns == "agents" {
				callerRole = doc
			} else {
				secretRole = doc
			}
		case "Job":
			job = doc
		}
	}
	if callerRole == nil {
		t.Fatalf("no Role/%s rendered in namespace agents", distName)
	}
	var scopedWriteOK, createOK bool
	for _, r := range callerRole["rules"].([]any) {
		rule := r.(map[string]any)
		if !containsString(toStringSlice(rule["resources"]), "configmaps") {
			continue
		}
		names := toStringSlice(rule["resourceNames"])
		verbs := toStringSlice(rule["verbs"])
		switch {
		case allContain(verbs, []string{"get", "update", "patch"}):
			// Reads/writes must be name-scoped to the CA ConfigMap: a
			// standing all-ConfigMaps grant in runner namespaces is a
			// review finding.
			if !containsString(names, "egress-gate-ca") || len(names) > 1 {
				t.Errorf("get/update/patch on configmaps must be resourceNames-scoped to [egress-gate-ca], got %v", names)
			}
			scopedWriteOK = true
		case containsString(verbs, "create"):
			if len(verbs) > 1 || verbs[0] != "create" {
				t.Errorf("create rule must grant only create, got %v", verbs)
			}
			createOK = true
		default:
			t.Errorf("unexpected configmaps rule in caller-namespace Role: %v", rule)
		}
	}
	if !scopedWriteOK {
		t.Error("caller-namespace Role must scope get/update/patch to resourceNames [egress-gate-ca]")
	}
	if !createOK {
		t.Error("caller-namespace Role must grant create on configmaps (create is exempt from resourceNames)")
	}

	// Release-namespace Role: name-scoped get on the CA Secret only.
	if secretRole == nil {
		t.Fatal("no release-namespace Role rendered")
	}
	scopedSecretGet := false
	for _, r := range secretRole["rules"].([]any) {
		rule := r.(map[string]any)
		if containsString(toStringSlice(rule["resources"]), "secrets") {
			if !containsString(toStringSlice(rule["resourceNames"]), "egress-gate-ca") ||
				!containsString(toStringSlice(rule["verbs"]), "get") {
				t.Errorf("CA secret rule = %v, want get on resourceNames [egress-gate-ca]", rule)
			}
			scopedSecretGet = true
		}
	}
	if !scopedSecretGet {
		t.Error("release-namespace Role must grant get on the egress-gate-ca Secret only")
	}

	if job == nil {
		t.Fatalf("missing Job/%s", distName)
	}
	if bl := job["spec"].(map[string]any)["backoffLimit"]; bl != float64(0) {
		t.Errorf("hook Job backoffLimit = %v, want 0 (in-container retry owns the wait budget)", bl)
	}

	// The hook pod spec sets enableServiceLinks: false like every other
	// pod in this chart: the kubectl helper only needs the always-injected
	// KUBERNETES_SERVICE_HOST/PORT.
	jobPodSpec := job["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	if jobPodSpec["enableServiceLinks"] != false {
		t.Errorf("hook Job enableServiceLinks = %#v, want false (no namespace Service env injection)", jobPodSpec["enableServiceLinks"])
	}

	// Hook image digest pin: the tag alone is a mutable upstream reference.
	containers := job["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)["containers"].([]any)
	if len(containers) != 1 {
		t.Fatalf("hook Job must have exactly one container, got %d", len(containers))
	}
	img, _ := containers[0].(map[string]any)["image"].(string)
	at := strings.LastIndex(img, "@sha256:")
	if at < 0 || len(img)-at != len("@sha256:")+64 {
		t.Errorf("hook image = %q, want repository:tag@sha256:<64 hex> (digest-pinned)", img)
	}

	// Hook RBAC lifecycle: SA/Role/RoleBinding carry hook-succeeded (the
	// CA-write grant must not stand in caller namespaces between runs);
	// the Job keeps only before-hook-creation (ttlSecondsAfterFinished
	// owns its cleanup, keeping logs readable).
	rbacKinds := map[string]bool{"ServiceAccount": true, "Role": true, "RoleBinding": true}
	for _, doc := range parseDocs(out) {
		md, _ := doc["metadata"].(map[string]any)
		if md["name"] != distName {
			continue
		}
		kind, _ := doc["kind"].(string)
		ann, _ := md["annotations"].(map[string]any)
		policy, _ := ann["helm.sh/hook-delete-policy"].(string)
		switch {
		case rbacKinds[kind]:
			if !strings.Contains(policy, "hook-succeeded") || !strings.Contains(policy, "before-hook-creation") {
				t.Errorf("%s/%s hook-delete-policy = %q, want before-hook-creation,hook-succeeded", kind, distName, policy)
			}
		case kind == "Job":
			if strings.Contains(policy, "hook-succeeded") {
				t.Errorf("Job/%s hook-delete-policy = %q, want only before-hook-creation", kind, policy)
			}
		}
	}
}

// TestRenderCaDistributionRequiresDigest guards the template-level digest
// guard: an empty caDistribution.image.digest must fail the render rather
// than silently fall back to a mutable tag for the CA-key-read hook job.
func TestRenderCaDistributionRequiresDigest(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (run locally per chart README)")
	}
	cmd := exec.Command("helm", "template", "test-release", chartDir, "--namespace", "egress-gate",
		"--set", "tlsDistributionNamespaces={agents}", "--set", "caDistribution.image.digest=")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err == nil {
		t.Fatal("helm template must fail when caDistribution.image.digest is empty (mutable-tag fallback)")
	}
	if !strings.Contains(stderr.String(), "caDistribution.image.digest") {
		t.Errorf("render failure must name the missing digest value, got:\n%s", stderr.String())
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
		if strings.HasPrefix(filepath.ToSlash(hdr.Name), "egress-gate/crds") {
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

func allContain(haystack []string, needles []string) bool {
	for _, n := range needles {
		if !containsString(haystack, n) {
			return false
		}
	}
	return true
}
