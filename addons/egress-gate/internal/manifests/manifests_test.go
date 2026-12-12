package manifests

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const deployDir = "../../deploy"

func readDeploy(t *testing.T, name string) any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(deployDir, name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	doc := parseYAML(string(data))
	m, ok := doc.(map[string]any)
	if !ok {
		t.Fatalf("%s: top-level document is not a YAML mapping", name)
	}
	return m
}

func asMap(t *testing.T, v any, path string) map[string]any {
	t.Helper()
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("%s: expected mapping, got %T", path, v)
	}
	return m
}

func asSlice(t *testing.T, v any, path string) []any {
	t.Helper()
	s, ok := v.([]any)
	if !ok {
		t.Fatalf("%s: expected sequence, got %T", path, v)
	}
	return s
}

func asStr(t *testing.T, v any, path string) string {
	t.Helper()
	s, ok := v.(string)
	if !ok {
		t.Fatalf("%s: expected string, got %T", path, v)
	}
	return s
}

// dig walks a dotted path through nested maps and slices.
func dig(t *testing.T, root any, path string) any {
	t.Helper()
	cur := root
	for _, part := range strings.Split(path, ".") {
		if idx, ok := sliceIndex(part); ok {
			cur = asSlice(t, cur, path)[idx]
			continue
		}
		cur = asMap(t, cur, path)[part]
		if cur == nil {
			t.Fatalf("%s: missing key %q", path, part)
		}
	}
	return cur
}

func sliceIndex(part string) (int, bool) {
	if part == "" || part[0] < '0' || part[0] > '9' {
		return 0, false
	}
	n := 0
	for _, c := range part {
		n = n*10 + int(c-'0')
	}
	return n, true
}

func has[T comparable](list []T, want T) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// TestAllDeployManifestsParse ensures every reference manifest is present
// and parses as a single YAML mapping document.
func TestAllDeployManifestsParse(t *testing.T) {
	entries, err := os.ReadDir(deployDir)
	if err != nil {
		t.Fatalf("read deploy dir: %v", err)
	}
	want := map[string]bool{
		"serviceaccount.yaml":     false,
		"clusterrolebinding.yaml": false,
		"deployment.yaml":         false,
		"service.yaml":            false,
		"networkpolicy.yaml":      false,
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		if _, ok := want[e.Name()]; !ok {
			t.Errorf("unexpected manifest deploy/%s", e.Name())
		}
		readDeploy(t, e.Name())
		want[e.Name()] = true
	}
	for name, seen := range want {
		if !seen {
			t.Errorf("missing manifest deploy/%s", name)
		}
	}
}

func TestServiceAccount(t *testing.T) {
	doc := readDeploy(t, "serviceaccount.yaml")
	if got := asStr(t, dig(t, doc, "kind"), "kind"); got != "ServiceAccount" {
		t.Errorf("kind = %q, want ServiceAccount", got)
	}
	if got := asStr(t, dig(t, doc, "metadata.name"), "metadata.name"); got != "egress-gate" {
		t.Errorf("name = %q, want egress-gate", got)
	}
	if got := asStr(t, dig(t, doc, "metadata.namespace"), "metadata.namespace"); got != "egress-gate" {
		t.Errorf("namespace = %q, want egress-gate", got)
	}
}

func TestClusterRoleBindingGrantsOnlyAuthDelegator(t *testing.T) {
	doc := readDeploy(t, "clusterrolebinding.yaml")
	if got := asStr(t, dig(t, doc, "kind"), "kind"); got != "ClusterRoleBinding" {
		t.Fatalf("kind = %q, want ClusterRoleBinding", got)
	}
	if got := asStr(t, dig(t, doc, "roleRef.name"), "roleRef.name"); got != "system:auth-delegator" {
		t.Errorf("roleRef.name = %q, want system:auth-delegator", got)
	}
	if got := asStr(t, dig(t, doc, "roleRef.kind"), "roleRef.kind"); got != "ClusterRole" {
		t.Errorf("roleRef.kind = %q, want ClusterRole", got)
	}
	subjects := asSlice(t, dig(t, doc, "subjects"), "subjects")
	if len(subjects) != 1 {
		t.Fatalf("subjects = %d, want exactly 1", len(subjects))
	}
	sub := asMap(t, subjects[0], "subjects[0]")
	if got := asStr(t, sub["kind"], "subjects[0].kind"); got != "ServiceAccount" {
		t.Errorf("subject kind = %q, want ServiceAccount", got)
	}
	if got := asStr(t, sub["name"], "subjects[0].name"); got != "egress-gate" {
		t.Errorf("subject name = %q, want egress-gate", got)
	}
	if got := asStr(t, sub["namespace"], "subjects[0].namespace"); got != "egress-gate" {
		t.Errorf("subject namespace = %q, want egress-gate", got)
	}
}

// TestNoBroaderClusterPermissions walks every manifest under deploy/ and
// asserts the only cluster role referenced anywhere is the built-in
// system:auth-delegator: no Rules blocks, no other ClusterRoles, no Secrets
// reads.
func TestNoBroaderClusterPermissions(t *testing.T) {
	entries, err := os.ReadDir(deployDir)
	if err != nil {
		t.Fatalf("read deploy dir: %v", err)
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(deployDir, e.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		src := string(data)
		if strings.Contains(src, "\nrules:") {
			t.Errorf("deploy/%s defines role rules; only system:auth-delegator is allowed", e.Name())
		}
		for _, line := range strings.Split(src, "\n") {
			if line == "kind: ClusterRole" {
				t.Errorf("deploy/%s defines a ClusterRole; only the built-in system:auth-delegator may be referenced", e.Name())
			}
		}
	}
	// Cross-check: every roleRef across all files names system:auth-delegator.
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		doc := readDeploy(t, e.Name())
		m := asMap(t, doc, e.Name())
		rr, ok := m["roleRef"].(map[string]any)
		if !ok {
			continue
		}
		if got := asStr(t, rr["name"], "roleRef.name"); got != "system:auth-delegator" {
			t.Errorf("deploy/%s roleRef.name = %q; only system:auth-delegator is allowed", e.Name(), got)
		}
	}
}

func TestService(t *testing.T) {
	doc := readDeploy(t, "service.yaml")
	if got := asStr(t, dig(t, doc, "kind"), "kind"); got != "Service" {
		t.Fatalf("kind = %q, want Service", got)
	}
	if got := asStr(t, dig(t, doc, "spec.type"), "spec.type"); got != "ClusterIP" {
		t.Errorf("spec.type = %q, want ClusterIP", got)
	}
	ports := asSlice(t, dig(t, doc, "spec.ports"), "spec.ports")
	if len(ports) == 0 {
		t.Fatal("spec.ports is empty")
	}
	p := asMap(t, ports[0], "spec.ports[0]")
	if got := asStr(t, p["port"], "spec.ports[0].port"); got != "8443" {
		t.Errorf("port = %q, want 8443", got)
	}
	if got := asStr(t, p["targetPort"], "spec.ports[0].targetPort"); got != "8443" {
		t.Errorf("targetPort = %q, want 8443", got)
	}
}

func TestDeploymentHardening(t *testing.T) {
	doc := readDeploy(t, "deployment.yaml")
	spec := asMap(t, dig(t, doc, "spec.template.spec"), "spec.template.spec")
	if got := asStr(t, spec["serviceAccountName"], "serviceAccountName"); got != "egress-gate" {
		t.Errorf("serviceAccountName = %q, want egress-gate", got)
	}
	// automountServiceAccountToken: true is required for the in-cluster
	// TokenReview client (projected token + CA).
	if v, ok := spec["automountServiceAccountToken"]; !ok || v != "true" {
		t.Errorf("automountServiceAccountToken = %v, want true", v)
	}
	podSC := asMap(t, spec["securityContext"], "spec.template.spec.securityContext")
	if podSC["runAsNonRoot"] != "true" {
		t.Errorf("runAsNonRoot = %v, want true", podSC["runAsNonRoot"])
	}
	if got := asStr(t, podSC["runAsUser"], "runAsUser"); got != "65532" {
		t.Errorf("runAsUser = %q, want 65532", got)
	}
	// fsGroup makes the kubelet-written root:root Secret volume files
	// group-owned by 65532 so the 0440 tls-certs mode grants the container
	// user read (0400 alone crashloops on EACCES).
	if got := asStr(t, podSC["fsGroup"], "fsGroup"); got != "65532" {
		t.Errorf("fsGroup = %q, want 65532 (group-readable Secret volumes)", got)
	}
	seccomp := asMap(t, podSC["seccompProfile"], "seccompProfile")
	if got := asStr(t, seccomp["type"], "seccompProfile.type"); got != "RuntimeDefault" {
		t.Errorf("seccompProfile.type = %q, want RuntimeDefault", got)
	}

	containers := asSlice(t, spec["containers"], "containers")
	if len(containers) != 1 {
		t.Fatalf("containers = %d, want 1", len(containers))
	}
	c := asMap(t, containers[0], "containers[0]")
	sc := asMap(t, c["securityContext"], "containers[0].securityContext")
	if sc["allowPrivilegeEscalation"] != "false" {
		t.Errorf("allowPrivilegeEscalation = %v, want false", sc["allowPrivilegeEscalation"])
	}
	if sc["readOnlyRootFilesystem"] != "true" {
		t.Errorf("readOnlyRootFilesystem = %v, want true", sc["readOnlyRootFilesystem"])
	}
	caps := asMap(t, sc["capabilities"], "capabilities")
	if !has(asSlice(t, caps["drop"], "capabilities.drop"), "ALL") {
		t.Errorf("capabilities.drop must include ALL, got %v", caps["drop"])
	}

	for _, probe := range []string{"readinessProbe", "livenessProbe"} {
		httpGet := asMap(t, dig(t, c, probe+".httpGet"), probe+".httpGet")
		if got := asStr(t, httpGet["path"], probe+".httpGet.path"); got != "/healthz" {
			t.Errorf("%s path = %q, want /healthz", probe, got)
		}
		if got := asStr(t, httpGet["port"], probe+".httpGet.port"); got != "9090" {
			t.Errorf("%s port = %q, want 9090", probe, got)
		}
	}

	res := asMap(t, c["resources"], "resources")
	for _, section := range []string{"requests", "limits"} {
		r := asMap(t, res[section], "resources."+section)
		for _, key := range []string{"cpu", "memory"} {
			if _, ok := r[key]; !ok {
				t.Errorf("resources.%s.%s missing", section, key)
			}
		}
	}

	ports := asSlice(t, c["ports"], "containers[0].ports")
	var sawConnect bool
	for _, p := range ports {
		pm := asMap(t, p, "port")
		if asStr(t, pm["containerPort"], "containerPort") == "8443" {
			sawConnect = true
		}
	}
	if !sawConnect {
		t.Error("container must expose :8443")
	}

	// Cert material must be mounted (read-only), with a writable /tmp.
	vars := asSlice(t, spec["volumes"], "spec.template.spec.volumes")
	var sawCerts, sawTmp bool
	for _, v := range vars {
		vm := asMap(t, v, "volume")
		if sec, ok := vm["secret"].(map[string]any); ok {
			sawCerts = true
			// tls.key must not be world-readable, and the nonroot user
			// must be able to read it: pin defaultMode 0440 (group read via
			// fsGroup — the kubelet writes Secret volumes root:root, so
			// 0400 alone crashloops on EACCES).
			if got := asStr(t, sec["defaultMode"], "secret.defaultMode"); got != "0440" {
				t.Errorf("tls secret volume defaultMode = %q, want 0440 (group read via fsGroup)", got)
			}
		}
		if _, ok := vm["emptyDir"]; ok {
			sawTmp = true
		}
	}
	if !sawCerts || !sawTmp {
		t.Errorf("volumes must include cert material (secret/projected) and an emptyDir, got %v", vars)
	}
}

func TestNetworkPolicy(t *testing.T) {
	doc := readDeploy(t, "networkpolicy.yaml")

	types := asSlice(t, dig(t, doc, "spec.policyTypes"), "spec.policyTypes")
	var gotTypes []string
	for _, v := range types {
		gotTypes = append(gotTypes, asStr(t, v, "policyTypes item"))
	}
	sort.Strings(gotTypes)
	if strings.Join(gotTypes, ",") != "Egress,Ingress" {
		t.Errorf("policyTypes = %v, want [Ingress Egress] (EGR-07a default-deny ingress)", gotTypes)
	}

	// Ingress: TCP 8443 only, only from agentrunner-managed pods.
	ingress := asSlice(t, dig(t, doc, "spec.ingress"), "spec.ingress")
	if len(ingress) != 1 {
		t.Fatalf("ingress rules = %d, want 1", len(ingress))
	}
	rule := asMap(t, ingress[0], "ingress[0]")
	ports := asSlice(t, rule["ports"], "ingress[0].ports")
	if len(ports) != 1 {
		t.Fatalf("ingress ports = %d, want exactly 1 (8443 only)", len(ports))
	}
	p := asMap(t, ports[0], "ingress[0].ports[0]")
	if got := asStr(t, p["port"], "ingress port"); got != "8443" {
		t.Errorf("ingress port = %q, want 8443", got)
	}
	if got := asStr(t, p["protocol"], "ingress protocol"); got != "TCP" {
		t.Errorf("ingress protocol = %q, want TCP", got)
	}
	// The managed-by podSelector must be paired with a namespaceSelector:
	// a bare podSelector would only match pods in the egress-gate namespace
	// and silently deny every runner pod (which run in their own namespaces).
	froms := asSlice(t, rule["from"], "ingress[0].from")
	var sawManagedBy bool
	for _, f := range froms {
		fm := asMap(t, f, "from")
		ps, ok := fm["podSelector"].(map[string]any)
		if !ok {
			continue
		}
		labels := asMap(t, ps["matchLabels"], "podSelector.matchLabels")
		if asStr(t, labels["app.kubernetes.io/managed-by"], "managed-by") != "agentrunner" {
			continue
		}
		nsSel, ok := fm["namespaceSelector"].(map[string]any)
		if !ok {
			t.Error("ingress podSelector must be paired with a namespaceSelector (runner pods run in other namespaces)")
			continue
		}
		nsLabels := asMap(t, nsSel["matchLabels"], "namespaceSelector.matchLabels")
		if len(nsLabels) == 0 {
			t.Error("ingress namespaceSelector must select the runner namespaces, got empty matchLabels")
		}
		sawManagedBy = true
	}
	if !sawManagedBy {
		t.Error("ingress must allow 8443 only from pods labeled app.kubernetes.io/managed-by: agentrunner")
	}

	egress := asSlice(t, dig(t, doc, "spec.egress"), "spec.egress")
	var saw443Except, sawDNS, sawAPI bool
	for i, item := range egress {
		r := asMap(t, item, "egress rule")
		rulePorts := asSlice(t, r["ports"], "egress ports")
		var protocols, portNums []string
		for _, pp := range rulePorts {
			pm := asMap(t, pp, "egress port")
			protocols = append(protocols, asStr(t, pm["protocol"], "protocol"))
			portNums = append(portNums, asStr(t, pm["port"], "port"))
		}

		// 443 to 0.0.0.0/0 with the except list mirroring the internal/dialer
		// blocklist (RFC1918/CGNAT/link-local/loopback/this-network/multicast/reserved).
		if has(portNums, "443") {
			for _, to := range asSlice(t, r["to"], "egress to") {
				tm := asMap(t, to, "egress to")
				blk, ok := tm["ipBlock"].(map[string]any)
				if !ok {
					continue
				}
				if asStr(t, blk["cidr"], "ipBlock.cidr") != "0.0.0.0/0" {
					continue
				}
				except := map[string]bool{}
				for _, e := range asSlice(t, blk["except"], "ipBlock.except") {
					except[asStr(t, e, "except item")] = true
				}
				for _, cidr := range []string{
					"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", // RFC1918
					"100.64.0.0/10",  // CGNAT (RFC 6598)
					"169.254.0.0/16", // link-local incl. cloud IMDS
					"127.0.0.0/8",    // loopback
					"0.0.0.0/8",      // this-network
					"224.0.0.0/4",    // multicast
					"240.0.0.0/4",    // reserved
				} {
					if !except[cidr] {
						t.Errorf("egress 443 except list (rule %d) missing %s (EGR-04/EGR-05a)", i, cidr)
					}
				}
				saw443Except = true
			}
		}

		// DNS: UDP+TCP 53 scoped to kube-system plus the GKE NodeLocal
		// DNSCache link-local resolver (EGR-02).
		if has(portNums, "53") {
			var sawUDP, sawTCP, sawKubeSystem, sawNodeLocalDNS bool
			for _, proto := range protocols {
				switch proto {
				case "UDP":
					sawUDP = true
				case "TCP":
					sawTCP = true
				}
			}
			if !sawUDP || !sawTCP {
				t.Errorf("egress DNS rule %d must cover UDP and TCP 53, got %v", i, protocols)
			}
			for _, to := range asSlice(t, r["to"], "egress to") {
				tm := asMap(t, to, "egress to")
				nsSel, ok := tm["namespaceSelector"].(map[string]any)
				if !ok {
					continue
				}
				labels := asMap(t, nsSel["matchLabels"], "namespaceSelector.matchLabels")
				if asStr(t, labels["kubernetes.io/metadata.name"], "ns label") == "kube-system" {
					sawKubeSystem = true
				}
			}
			if !sawKubeSystem {
				t.Errorf("egress DNS rule %d must scope port 53 to kube-system via namespaceSelector", i)
			}
			// GKE NodeLocal DNSCache: pod DNS goes to the node link-local
			// resolver, which no pod selector can match.
			for _, to := range asSlice(t, r["to"], "egress to") {
				tm := asMap(t, to, "egress to")
				if blk, ok := tm["ipBlock"].(map[string]any); ok {
					if asStr(t, blk["cidr"], "ipBlock.cidr") == "169.254.20.10/32" {
						sawNodeLocalDNS = true
					}
				}
			}
			if !sawNodeLocalDNS {
				t.Errorf("egress DNS rule %d must allow the GKE NodeLocal DNSCache ipBlock 169.254.20.10/32", i)
			}
			sawDNS = true
		}

		// Kubernetes API for TokenReview (6443 or 443 to the API endpoint).
		if has(portNums, "6443") || has(portNums, "443") {
			for _, to := range asSlice(t, r["to"], "egress to") {
				tm := asMap(t, to, "egress to")
				blk, ok := tm["ipBlock"].(map[string]any)
				if !ok {
					continue
				}
				if asStr(t, blk["cidr"], "ipBlock.cidr") != "0.0.0.0/0" {
					sawAPI = true
				}
			}
		}
	}
	if !saw443Except {
		t.Error("missing egress rule: TCP 443 to 0.0.0.0/0 with private except CIDRs")
	}
	if !sawDNS {
		t.Error("missing egress rule: DNS scoped to kube-system")
	}
	if !sawAPI {
		t.Error("missing egress rule: Kubernetes API endpoint for TokenReview")
	}
}

func TestDockerfileHardening(t *testing.T) {
	data, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}
	src := string(data)

	// Final stage must be distroless static nonroot.
	var lastFrom string
	for _, line := range strings.Split(src, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "FROM ") {
			lastFrom = strings.TrimSpace(line)
		}
	}
	if !strings.Contains(lastFrom, "gcr.io/distroless/static-debian12:nonroot") {
		t.Errorf("final stage FROM = %q, want gcr.io/distroless/static-debian12:nonroot", lastFrom)
	}
	if !strings.Contains(src, "USER 65532:65532") {
		t.Error("Dockerfile must set USER 65532:65532")
	}
	if !strings.Contains(src, "CGO_ENABLED=0") {
		t.Error("Dockerfile must build with CGO_ENABLED=0")
	}
	exposeOK := false
	for _, line := range strings.Split(src, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "EXPOSE ") &&
			strings.Contains(line, "8443") && strings.Contains(line, "9090") {
			exposeOK = true
		}
	}
	if !exposeOK {
		t.Error("Dockerfile must EXPOSE 8443 and 9090")
	}
	for _, label := range []string{"org.opencontainers.image.licenses", "org.opencontainers.image.title", "org.opencontainers.image.description"} {
		if !strings.Contains(src, label) {
			t.Errorf("Dockerfile missing OCI label %s", label)
		}
	}
}
