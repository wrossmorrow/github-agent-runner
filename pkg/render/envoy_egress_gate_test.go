package render

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/wrossmorrow/github-agent-runner/api/v1alpha1"
	"sigs.k8s.io/yaml"
)

func TestRenderEgressGateOffIsByteIdentical(t *testing.T) {
	dep, tc := sampleInputs()

	base, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("Render(default): %v", err)
	}
	explicitOff, err := Render(dep, tc, Options{
		EgressGateAddress:     "",
		EgressGateNamespace:   "custom-ns",
		EgressGateCAConfigMap: "unused-ca",
		EgressGateAudience:    "custom-aud",
	})
	if err != nil {
		t.Fatalf("Render(gating off): %v", err)
	}

	b1, err := json.Marshal(base.Objects())
	if err != nil {
		t.Fatalf("marshal base: %v", err)
	}
	b2, err := json.Marshal(explicitOff.Objects())
	if err != nil {
		t.Fatalf("marshal explicitOff: %v", err)
	}
	if string(b1) != string(b2) {
		t.Fatalf("gating-off render differed from default render")
	}
	if strings.Contains(string(b1), "egress_gate") || strings.Contains(string(b1), "egress-gate-token") {
		t.Fatalf("gating-off render unexpectedly contains egress-gate artifacts")
	}
}

func TestRenderEgressGateValidationErrors(t *testing.T) {
	dep, tc := sampleInputs()

	cases := []struct {
		name string
		opts Options
		want string
	}{
		{
			name: "missing port",
			opts: Options{
				EgressGateAddress:     "egress-gate.egress-gate.svc",
				EgressGateCAConfigMap: "egress-gate-ca",
				EgressGateDNSServers:  []string{"169.254.20.10"},
			},
			want: "must be host:port",
		},
		{
			name: "invalid port",
			opts: Options{
				EgressGateAddress:     "egress-gate.egress-gate.svc:99999",
				EgressGateCAConfigMap: "egress-gate-ca",
				EgressGateDNSServers:  []string{"169.254.20.10"},
			},
			want: "invalid port",
		},
		{
			name: "missing CA configmap",
			opts: Options{
				EgressGateAddress: "egress-gate.egress-gate.svc:8443",
			},
			want: "egressGateCAConfigMap is required",
		},
	}
	for _, tcCase := range cases {
		t.Run(tcCase.name, func(t *testing.T) {
			_, err := Render(dep, tc, tcCase.opts)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tcCase.want)
			}
			if !strings.Contains(err.Error(), tcCase.want) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tcCase.want)
			}
		})
	}
}

func TestRenderEgressGateStaticMode(t *testing.T) {
	dep, tc := sampleInputs()
	opts := Options{
		EgressGateAddress:     "egress-gate.custom-gate.svc:8443",
		EgressGateNamespace:   "custom-gate",
		EgressGateCAConfigMap: "egress-gate-ca",
		EgressGateDNSServers:  []string{"169.254.20.10"},
		EgressGateAudience:    "custom-gate-aud",
	}

	bundle, err := Render(dep, tc, opts)
	if err != nil {
		t.Fatalf("Render(static + egress-gate): %v", err)
	}

	// Verify bootstrap ConfigMap contains both envoy.yaml and sds.yaml.
	cm := findEnvoyBootstrapCM(t, bundle)
	data := cm["data"].(map[string]string)
	envoyYAML := data["envoy.yaml"]
	sdsYAML := data["sds.yaml"]

	if envoyYAML == "" {
		t.Fatalf("envoy.yaml missing from bootstrap ConfigMap")
	}
	if !strings.Contains(sdsYAML, "/var/run/secrets/tokens/egress-gate-token") ||
		!strings.Contains(sdsYAML, "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret") {
		t.Fatalf("unexpected sds.yaml:\n%s", sdsYAML)
	}

	// EGR-00 invariant: no strip-port options on outer HCM.
	if strings.Contains(envoyYAML, "strip_any_host_port:") || strings.Contains(envoyYAML, "strip_matching_host_port:") {
		t.Fatalf("strip-port option unexpectedly enabled in static gating bootstrap")
	}

	// Parse bootstrap YAML and verify structure.
	var boot map[string]any
	if err := yaml.Unmarshal([]byte(envoyYAML), &boot); err != nil {
		t.Fatalf("unmarshal static gating bootstrap: %v", err)
	}
	node, ok := boot["node"].(map[string]any)
	if !ok || node["id"] == "" || node["cluster"] == "" {
		t.Fatalf("expected top-level node.id and node.cluster for filesystem SDS, got %#v", boot["node"])
	}

	statics := boot["static_resources"].(map[string]any)
	clusters := indexByName(statics["clusters"].([]any))
	if _, ok := clusters["egress_gate"]; !ok {
		t.Fatalf("missing egress_gate cluster")
	}
	if _, ok := clusters["egress_gate_hop_cluster"]; !ok {
		t.Fatalf("missing egress_gate_hop_cluster")
	}

	// Verify egress_gate cluster SNI, CA, and socket address.
	gateCluster := clusters["egress_gate"]
	ts := gateCluster["transport_socket"].(map[string]any)["typed_config"].(map[string]any)
	if got := ts["sni"]; got != "egress-gate.custom-gate.svc" {
		t.Fatalf("egress_gate SNI = %v, want egress-gate.custom-gate.svc", got)
	}

	listeners := indexByName(statics["listeners"].([]any))
	tlsInspect, ok := listeners["tls-inspect"]
	if !ok {
		t.Fatalf("missing tls-inspect internal listener")
	}
	tlsInspectYAML, _ := yaml.Marshal(tlsInspect)
	if strings.Contains(string(tlsInspectYAML), "sni_dynamic_forward_proxy") {
		t.Fatalf("tls-inspect should route to egress_gate_hop_cluster, not sni_dynamic_forward_proxy:\n%s", tlsInspectYAML)
	}
	if !strings.Contains(string(tlsInspectYAML), "egress_gate_hop_cluster") ||
		!strings.Contains(string(tlsInspectYAML), "%REQUESTED_SERVER_NAME%:443") {
		t.Fatalf("tls-inspect missing egress_gate_hop_cluster tunneling_config:\n%s", tlsInspectYAML)
	}

	hopListener, ok := listeners["egress_gate_hop"]
	if !ok {
		t.Fatalf("missing egress_gate_hop internal listener")
	}
	hopYAML, _ := yaml.Marshal(hopListener)
	for _, want := range []string{
		"envoy.filters.http.credential_injector",
		"Proxy-Authorization",
		"Bearer ",
		// header_value_prefix (Generic field 3, Envoy >= v1.37) must survive
		// renders: egress-gate auth requires the "Bearer " scheme.
		"header_value_prefix",
		"/var/run/secrets/tokens/sds.yaml",
		"watched_directory",
		"cluster: egress_gate",
	} {
		if !strings.Contains(string(hopYAML), want) {
			t.Fatalf("egress_gate_hop missing %q:\n%s", want, hopYAML)
		}
	}
	if strings.Contains(string(hopYAML), "connect_config") {
		t.Fatalf("egress_gate_hop must not set connect_config (must proxy CONNECT end-to-end):\n%s", hopYAML)
	}

	// Verify mounts & volumes isolation (envoy only; never agent/runner/github-auth).
	assertEgressGatePodMounts(t, bundle, "custom-gate-aud", "egress-gate-ca", false)

	// Static mode must still emit no decision-point RBAC.
	if bundle.DecisionPointServiceAccount != nil || bundle.DecisionPointRole != nil || bundle.DecisionPointRoleBinding != nil {
		t.Fatalf("static mode with egress-gate must not add decision-point RBAC")
	}
}

func TestRenderEgressGateDynamicMode(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: v1alpha1.EgressModeDynamic}
	opts := Options{
		EgressGateAddress:        "egress-gate.egress-gate.svc:8443",
		EgressGateCAConfigMap:    "egress-gate-ca",
		EgressGateDNSServers:     []string{"169.254.20.10"},
		KubernetesAPIEgressCIDRs: []string{"10.96.0.1/32"},
	}

	bundle, err := Render(dep, tc, opts)
	if err != nil {
		t.Fatalf("Render(dynamic + egress-gate): %v", err)
	}

	cm := findEnvoyBootstrapCM(t, bundle)
	data := cm["data"].(map[string]string)
	if data["sds.yaml"] == "" {
		t.Fatalf("dynamic gating bootstrap ConfigMap missing sds.yaml")
	}

	var boot map[string]any
	if err := yaml.Unmarshal([]byte(data["envoy.yaml"]), &boot); err != nil {
		t.Fatalf("unmarshal dynamic gating bootstrap: %v", err)
	}
	statics := boot["static_resources"].(map[string]any)
	clusters := indexByName(statics["clusters"].([]any))
	if _, ok := clusters["egress_gate"]; !ok {
		t.Fatalf("dynamic gating bootstrap missing egress_gate cluster")
	}
	if _, ok := clusters["egress_gate_hop_cluster"]; !ok {
		t.Fatalf("dynamic gating bootstrap missing egress_gate_hop_cluster")
	}

	listeners := indexByName(statics["listeners"].([]any))
	sniExtProc, ok := listeners["sni_ext_proc"]
	if !ok {
		t.Fatalf("dynamic gating bootstrap missing sni_ext_proc listener")
	}
	sniYAML, _ := yaml.Marshal(sniExtProc)
	if !strings.Contains(string(sniYAML), "envoy.filters.http.ext_proc") {
		t.Fatalf("sni_ext_proc lost ext_proc filter:\n%s", sniYAML)
	}
	if !strings.Contains(string(sniYAML), "cluster: egress_gate_hop_cluster") {
		t.Fatalf("sni_ext_proc not retargeted to egress_gate_hop_cluster:\n%s", sniYAML)
	}
	if strings.Contains(string(sniYAML), "connect_config") {
		t.Fatalf("sni_ext_proc should omit connect_config when forwarding to egress_gate_hop:\n%s", sniYAML)
	}
	hopListener, ok := listeners["egress_gate_hop"]
	if !ok {
		t.Fatalf("dynamic gating bootstrap missing egress_gate_hop listener")
	}
	// The dynamic-mode hop listener must carry the same credential_injector
	// Generic credential (with header_value_prefix) as the static mode.
	hopYAML, _ := yaml.Marshal(hopListener)
	if !strings.Contains(string(hopYAML), "header_value_prefix") || !strings.Contains(string(hopYAML), "Bearer ") {
		t.Fatalf("dynamic egress_gate_hop missing header_value_prefix/Bearer injection:\n%s", hopYAML)
	}

	assertEgressGatePodMounts(t, bundle, DefaultEgressGateAudience, "egress-gate-ca", true)
}

func findEnvoyBootstrapCM(t *testing.T, bundle *Bundle) K8sObject {
	t.Helper()
	if bundle.EnvoyBootstrapConfigMap == nil {
		t.Fatalf("EnvoyBootstrapConfigMap is nil")
	}
	return bundle.EnvoyBootstrapConfigMap
}

func indexByName(items []any) map[string]map[string]any {
	out := make(map[string]map[string]any, len(items))
	for _, raw := range items {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if name, _ := m["name"].(string); name != "" {
			out[name] = m
		}
	}
	return out
}

func assertEgressGatePodMounts(t *testing.T, bundle *Bundle, wantAudience, wantCACM string, expectDecisionPoint bool) {
	t.Helper()
	spec := bundle.AutoscalingRunnerSet["spec"].(K8sObject)
	podSpec := spec["template"].(K8sObject)["spec"].(K8sObject)

	if automount, ok := podSpec["automountServiceAccountToken"].(bool); !ok || automount {
		t.Fatalf("pod automountServiceAccountToken = %v, want false", podSpec["automountServiceAccountToken"])
	}

	// Check volumes include egress-gate-token (projected SA token + sds.yaml) and egress-gate-ca.
	vols := podSpec["volumes"].([]K8sObject)
	var foundTokenVol, foundCAVol bool
	for _, v := range vols {
		switch v["name"] {
		case "egress-gate-token":
			foundTokenVol = true
			proj := v["projected"].(K8sObject)
			sources := proj["sources"].([]K8sObject)
			var hasSA, hasSDS bool
			for _, src := range sources {
				if sat, ok := src["serviceAccountToken"].(K8sObject); ok {
					hasSA = true
					if sat["audience"] != wantAudience {
						t.Fatalf("serviceAccountToken.audience = %v, want %q", sat["audience"], wantAudience)
					}
					if sat["expirationSeconds"] != 3600 {
						t.Fatalf("serviceAccountToken.expirationSeconds = %v, want 3600", sat["expirationSeconds"])
					}
					if sat["path"] != "egress-gate-token" {
						t.Fatalf("serviceAccountToken.path = %v, want egress-gate-token", sat["path"])
					}
				}
				if cm, ok := src["configMap"].(K8sObject); ok {
					hasSDS = true
					items := cm["items"].([]K8sObject)
					if len(items) != 1 || items[0]["key"] != "sds.yaml" || items[0]["path"] != "sds.yaml" {
						t.Fatalf("unexpected SDS configMap items: %#v", items)
					}
				}
			}
			if !hasSA || !hasSDS {
				t.Fatalf("egress-gate-token projected volume missing serviceAccountToken (%v) or sds.yaml (%v)", hasSA, hasSDS)
			}
		case "egress-gate-ca":
			foundCAVol = true
			cm := v["configMap"].(K8sObject)
			if cm["name"] != wantCACM {
				t.Fatalf("egress-gate-ca configMap.name = %v, want %q", cm["name"], wantCACM)
			}
		}
	}
	if !foundTokenVol || !foundCAVol {
		t.Fatalf("missing egress-gate volumes: token=%v ca=%v", foundTokenVol, foundCAVol)
	}

	// Check container mounts: ONLY envoy mounts egress-gate-token and egress-gate-ca.
	allContainers := append([]K8sObject{}, podSpec["initContainers"].([]K8sObject)...)
	allContainers = append(allContainers, podSpec["containers"].([]K8sObject)...)
	seenEnvoy := false
	seenDecisionPoint := false
	for _, c := range allContainers {
		name, _ := c["name"].(string)
		mounts, _ := c["volumeMounts"].([]K8sObject)
		hasToken, hasCA := false, false
		for _, m := range mounts {
			switch m["name"] {
			case "egress-gate-token":
				hasToken = true
				if m["mountPath"] != "/var/run/secrets/tokens" || m["readOnly"] != true {
					t.Fatalf("envoy egress-gate-token mount = %#v", m)
				}
			case "egress-gate-ca":
				hasCA = true
				if m["mountPath"] != "/etc/egress-gate" || m["readOnly"] != true {
					t.Fatalf("envoy egress-gate-ca mount = %#v", m)
				}
			}
		}
		if name == "envoy" {
			seenEnvoy = true
			if !hasToken || !hasCA {
				t.Fatalf("envoy container missing egress-gate mounts: token=%v ca=%v", hasToken, hasCA)
			}
		} else {
			if name == "decision-point" {
				seenDecisionPoint = true
			}
			if hasToken || hasCA {
				t.Fatalf("container %q must NOT mount egress-gate-token (%v) or egress-gate-ca (%v)", name, hasToken, hasCA)
			}
		}
	}
	if !seenEnvoy {
		t.Fatalf("envoy container not found in pod spec")
	}
	if expectDecisionPoint && !seenDecisionPoint {
		t.Fatalf("decision-point container not found in dynamic mode pod spec")
	}
}

// TestRenderEgressGateNetworkPolicyRule guards the EGR-01 review finding that
// the gate was unreachable in the default render: the gate Service is a
// ClusterIP in RFC1918 space (excluded by the strict private block, default
// on) and its port (e.g. 8443) is outside the 443/endpoint-port allowlist, so
// without a dedicated rule Envoy's TLS dial to the gate fails closed and all
// egress dies. The gate port rule must exist when gating is enabled (both
// modes) and be absent when it is off.
func TestRenderEgressGateNetworkPolicyRule(t *testing.T) {
	gateOpts := func(address string) Options {
		return Options{
			EgressGateAddress:     address,
			EgressGateCAConfigMap: "egress-gate-ca",
			EgressGateDNSServers:  []string{"169.254.20.10"},
		}
	}
	findGateRule := func(t *testing.T, bundle *Bundle) (K8sObject, bool) {
		t.Helper()
		for _, rule := range envoyNetPolicyRules(t, bundle) {
			for _, entry := range rule["to"].([]K8sObject) {
				sel, ok := entry["namespaceSelector"].(K8sObject)
				if !ok {
					continue
				}
				pod, ok := entry["podSelector"].(K8sObject)
				if !ok {
					continue
				}
				nsLabels, _ := sel["matchLabels"].(map[string]string)
				if nsLabels["kubernetes.io/metadata.name"] != "egress-gate" {
					continue
				}
				podLabels, _ := pod["matchLabels"].(map[string]string)
				if podLabels["app.kubernetes.io/name"] == "egress-gate" {
					return rule, true
				}
			}
		}
		return nil, false
	}

	for _, mode := range []string{v1alpha1.EgressModeStatic, v1alpha1.EgressModeDynamic} {
		dep, tc := sampleInputs()
		dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: mode}
		bundle, err := Render(dep, tc, gateOpts("egress-gate.egress-gate.svc:8443"))
		if err != nil {
			t.Fatalf("Render(%s + egress-gate): %v", mode, err)
		}
		rule, found := findGateRule(t, bundle)
		if !found {
			t.Fatalf("%s-mode NetworkPolicy missing the egress-gate egress rule", mode)
		}
		ports := rule["ports"].([]K8sObject)
		if len(ports) != 1 || ports[0]["port"] != 8443 || ports[0]["protocol"] != "TCP" {
			t.Fatalf("%s-mode gate rule ports = %#v, want single TCP 8443", mode, ports)
		}
	}

	// The namespace selector follows a cluster-scoped gate address even when
	// it deploys outside egressGateNamespace.
	dep, tc := sampleInputs()
	bundle, err := Render(dep, tc, gateOpts("egress-gate.custom-gate.svc:9443"))
	if err != nil {
		t.Fatalf("Render(custom-ns gate): %v", err)
	}
	found := false
	for _, rule := range envoyNetPolicyRules(t, bundle) {
		for _, entry := range rule["to"].([]K8sObject) {
			sel, _ := entry["namespaceSelector"].(K8sObject)
			nsLabels, _ := sel["matchLabels"].(map[string]string)
			ports, _ := rule["ports"].([]K8sObject)
			if nsLabels["kubernetes.io/metadata.name"] == "custom-gate" &&
				len(ports) == 1 && ports[0]["port"] == 9443 {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("gate rule missing namespace-scoped selector for cluster-scoped gate address")
	}

	// Gating off (default): no rule for the gate port anywhere.
	depOff, tcOff := sampleInputs()
	offBundle, err := Render(depOff, tcOff, Options{})
	if err != nil {
		t.Fatalf("Render(gating off): %v", err)
	}
	for _, rule := range envoyNetPolicyRules(t, offBundle) {
		for _, entry := range rule["to"].([]K8sObject) {
			sel, ok := entry["namespaceSelector"].(K8sObject)
			if !ok {
				continue
			}
			nsLabels, _ := sel["matchLabels"].(map[string]string)
			if nsLabels["kubernetes.io/metadata.name"] == "egress-gate" {
				t.Fatalf("gating-off render unexpectedly carries an egress-gate namespace rule: %#v", rule)
			}
		}
	}
}

// TestRenderEgressGateSNIMatchesNetpolNamespace pins the review fix that the
// UpstreamTlsContext SNI and the NetworkPolicy egress rule derive the gate
// namespace from the same function (egressGateSelectorNamespace): a
// cluster-scoped address wins for BOTH, and a non-cluster-scoped address
// falls back to EgressGateNamespace for both. Previously egressGateSNI
// ignored the address, so a cross-namespace gate address opened the netpol to
// the address namespace while Envoy still sent the flag namespace's SNI,
// failing the gate cert's SAN check (fail-closed but dead on arrival).
func TestRenderEgressGateSNIMatchesNetpolNamespace(t *testing.T) {
	cases := []struct {
		name        string
		address     string
		flagNS      string
		wantSNI     string
		wantNetpolN string
	}{
		{
			name:        "cluster-scoped address beats default flag namespace",
			address:     "egress-gate.custom-gate.svc:8443",
			flagNS:      "", // defaulted to egress-gate by Options validation
			wantSNI:     "egress-gate.custom-gate.svc",
			wantNetpolN: "custom-gate",
		},
		{
			name:        "cluster-scoped address beats explicit flag namespace",
			address:     "egress-gate.custom-gate.svc:8443",
			flagNS:      "egress-gate",
			wantSNI:     "egress-gate.custom-gate.svc",
			wantNetpolN: "custom-gate",
		},
		{
			name:        "non-cluster-scoped address uses flag namespace for both",
			address:     "10.96.7.42:8443",
			flagNS:      "gate-alt",
			wantSNI:     "egress-gate.gate-alt.svc",
			wantNetpolN: "gate-alt",
		},
	}

	for _, tc := range cases {
		for _, mode := range []string{v1alpha1.EgressModeStatic, v1alpha1.EgressModeDynamic} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				dep, tcIn := sampleInputs()
				dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: mode}
				bundle, err := Render(dep, tcIn, Options{
					EgressGateAddress:     tc.address,
					EgressGateNamespace:   tc.flagNS,
					EgressGateCAConfigMap: "egress-gate-ca",
					EgressGateDNSServers:  []string{"169.254.20.10"},
				})
				if err != nil {
					t.Fatalf("Render(%s): %v", mode, err)
				}

				// SNI on the egress_gate cluster must match wantSNI.
				cm := findEnvoyBootstrapCM(t, bundle)
				var boot map[string]any
				if err := yaml.Unmarshal([]byte(cm["data"].(map[string]string)["envoy.yaml"]), &boot); err != nil {
					t.Fatalf("unmarshal bootstrap: %v", err)
				}
				clusters := indexByName(boot["static_resources"].(map[string]any)["clusters"].([]any))
				gateCluster, ok := clusters["egress_gate"]
				if !ok {
					t.Fatalf("missing egress_gate cluster")
				}
				ts := gateCluster["transport_socket"].(map[string]any)["typed_config"].(map[string]any)
				if got := ts["sni"]; got != tc.wantSNI {
					t.Fatalf("egress_gate SNI = %v, want %s", got, tc.wantSNI)
				}

				// NetworkPolicy must open the gate namespace the SNI implies.
				var gateNS string
				for _, rule := range envoyNetPolicyRules(t, bundle) {
					for _, entry := range rule["to"].([]K8sObject) {
						sel, ok := entry["namespaceSelector"].(K8sObject)
						if !ok {
							continue
						}
						pod, ok := entry["podSelector"].(K8sObject)
						if !ok {
							continue
						}
						nsLabels, _ := sel["matchLabels"].(map[string]string)
						podLabels, _ := pod["matchLabels"].(map[string]string)
						if nsLabels["kubernetes.io/metadata.name"] != "" &&
							podLabels["app.kubernetes.io/name"] == "egress-gate" {
							gateNS = nsLabels["kubernetes.io/metadata.name"]
						}
					}
				}
				if gateNS != tc.wantNetpolN {
					t.Fatalf("NetworkPolicy gate namespace = %q, want %q", gateNS, tc.wantNetpolN)
				}
			})
		}
	}
}

// TestRenderEgressGateNetpolReplacesInternetRule verifies the EGR-01
// NetworkPolicy replacement: with the gate flags set, the rendered runner
// NetworkPolicy carries NO 0.0.0.0/0 rule anywhere (the internet-facing
// portsRule is dropped, not merely joined), while the kube-dns DNS rule and
// the scoped egress-gate rule survive. Gating off keeps the 0.0.0.0/0 rule
// (byte-identical pre-EGR-01 posture).
func TestRenderEgressGateNetpolReplacesInternetRule(t *testing.T) {
	gateOpts := Options{
		EgressGateAddress:     "egress-gate.egress-gate.svc:8443",
		EgressGateCAConfigMap: "egress-gate-ca",
		EgressGateDNSServers:  []string{"169.254.20.10"},
	}
	netpolYAML := func(t *testing.T, bundle *Bundle) string {
		t.Helper()
		out, err := yaml.Marshal(bundle.NetworkPolicy)
		if err != nil {
			t.Fatalf("marshal NetworkPolicy: %v", err)
		}
		return string(out)
	}

	for _, mode := range []string{v1alpha1.EgressModeStatic, v1alpha1.EgressModeDynamic} {
		t.Run(mode, func(t *testing.T) {
			dep, tc := sampleInputs()
			dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: mode}
			bundle, err := Render(dep, tc, gateOpts)
			if err != nil {
				t.Fatalf("Render(%s + egress-gate): %v", mode, err)
			}
			if got := netpolYAML(t, bundle); strings.Contains(got, "0.0.0.0/0") {
				t.Fatalf("%s-mode gated NetworkPolicy still contains 0.0.0.0/0:\n%s", mode, got)
			}
			// The kube-dns DNS rule is unchanged...
			var hasDNSRule, hasGateRule bool
			for _, rule := range envoyNetPolicyRules(t, bundle) {
				for _, entry := range rule["to"].([]K8sObject) {
					sel, _ := entry["namespaceSelector"].(K8sObject)
					nsName := ""
					if sel != nil {
						nsName = matchLabel(t, sel["matchLabels"], "DNS namespaceSelector", "kubernetes.io/metadata.name")
					}
					if nsName == "kube-system" {
						hasDNSRule = true
					}
					pod, _ := entry["podSelector"].(K8sObject)
					var podLabels map[string]string
					if pod != nil {
						podLabels, _ = pod["matchLabels"].(map[string]string)
					}
					if nsName == "egress-gate" && podLabels != nil &&
						podLabels["app.kubernetes.io/name"] == "egress-gate" {
						hasGateRule = true
					}
				}
			}
			if !hasDNSRule {
				t.Fatalf("%s-mode gated NetworkPolicy lost the kube-dns DNS rule", mode)
			}
			if !hasGateRule {
				t.Fatalf("%s-mode gated NetworkPolicy lost the scoped egress-gate rule", mode)
			}
		})
	}

	// Gating off: the 0.0.0.0/0 internet rule is still rendered (unchanged).
	depOff, tcOff := sampleInputs()
	offBundle, err := Render(depOff, tcOff, Options{})
	if err != nil {
		t.Fatalf("Render(gating off): %v", err)
	}
	if got := netpolYAML(t, offBundle); !strings.Contains(got, "0.0.0.0/0") {
		t.Fatalf("gating-off NetworkPolicy unexpectedly dropped 0.0.0.0/0:\n%s", got)
	}
}

// envMap indexes a container's env entries by name.
func envMap(t *testing.T, container K8sObject) map[string]string {
	t.Helper()
	out := map[string]string{}
	env, _ := container["env"].([]K8sObject)
	for _, e := range env {
		name, _ := e["name"].(string)
		value, _ := e["value"].(string)
		out[name] = value
	}
	return out
}

// TestRenderEgressGateProxyEnvOnRunnerAndGitHubAuth verifies the EGR-01
// proxy-env rollout: with gating on, the stock `runner` container and the
// `github-auth` sidecar both get HTTP_PROXY/HTTPS_PROXY/NO_PROXY (+ lowercase
// variants) pointing at the in-pod Envoy loopback listener with the loopback
// NO_PROXY set; with gating off, neither container gets proxy env at all.
func TestRenderEgressGateProxyEnvOnRunnerAndGitHubAuth(t *testing.T) {
	const (
		proxyAddr       = "http://127.0.0.1:10000"
		loopbackNoProxy = "localhost,127.0.0.1,::1"
	)
	assertProxyEnv := func(t *testing.T, c K8sObject, who string) {
		t.Helper()
		env := envMap(t, c)
		for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
			if env[name] != proxyAddr {
				t.Fatalf("%s %s = %q, want %q", who, name, env[name], proxyAddr)
			}
		}
		for _, name := range []string{"NO_PROXY", "no_proxy"} {
			if env[name] != loopbackNoProxy {
				t.Fatalf("%s %s = %q, want %q", who, name, env[name], loopbackNoProxy)
			}
		}
	}

	for _, gated := range []bool{true, false} {
		dep, tc := sampleInputs()
		// Exercise both runner-env branches: run-token file present.
		dep.Spec.Agent.RunAuthSecretRef = &v1alpha1.SecretRef{Name: "run-token"}
		opts := Options{}
		if gated {
			opts = Options{
				EgressGateAddress:     "egress-gate.egress-gate.svc:8443",
				EgressGateCAConfigMap: "egress-gate-ca",
				EgressGateDNSServers:  []string{"169.254.20.10"},
			}
		}
		bundle, err := Render(dep, tc, opts)
		if err != nil {
			t.Fatalf("Render(gated=%v): %v", gated, err)
		}
		podSpec := bundle.AutoscalingRunnerSet["spec"].(K8sObject)["template"].(K8sObject)["spec"].(K8sObject)

		var runner K8sObject
		for _, c := range podSpec["containers"].([]K8sObject) {
			if c["name"] == "runner" {
				runner = c
			}
		}
		if runner == nil {
			t.Fatal("runner container not found")
		}
		ghAuth := sidecarByName(t, podSpec, "github-auth")

		if gated {
			assertProxyEnv(t, runner, "runner")
			assertProxyEnv(t, ghAuth, "github-auth")
			// The run-token env entry coexists with the proxy entries.
			if got := envMap(t, runner)["AGENTRUNNER_RUN_TOKEN_FILE"]; got == "" {
				t.Fatal("runner lost AGENTRUNNER_RUN_TOKEN_FILE with gating on")
			}
			// github-auth keeps its GITHUB_APP_* env alongside the proxy env.
			if got := envMap(t, ghAuth)["GITHUB_APP_ID"]; got == "" {
				t.Fatalf("github-auth lost GITHUB_APP_ID with gating on: %#v", envMap(t, ghAuth))
			}
		} else {
			if _, ok := envMap(t, runner)["HTTP_PROXY"]; ok {
				t.Fatal("gating-off runner unexpectedly carries HTTP_PROXY")
			}
			if _, ok := envMap(t, ghAuth)["HTTP_PROXY"]; ok {
				t.Fatal("gating-off github-auth unexpectedly carries HTTP_PROXY")
			}
		}
	}
}

// TestRenderEgressGateGitHubActionsAllowlist verifies that once 0.0.0.0/0 is
// replaced by the gate rule, the GitHub Actions service domains ARC needs
// survive the in-pod allowlist in BOTH modes: the static bootstrap carries
// them (route config + tls-inspect server_names) and the decision-point
// receives them as --allow args in dynamic mode. Gating off adds none of
// them.
func TestRenderEgressGateGitHubActionsAllowlist(t *testing.T) {
	want := []string{
		"github.com",
		"api.github.com",
		"codeload.github.com",
		"*.actions.githubusercontent.com",
		"results-receiver.actions.githubusercontent.com",
		"pipelines.actions.githubusercontent.com",
		"*.blob.core.windows.net",
	}
	for _, mode := range []string{v1alpha1.EgressModeStatic, v1alpha1.EgressModeDynamic} {
		dep, tc := sampleInputs()
		dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: mode}
		bundle, err := Render(dep, tc, Options{
			EgressGateAddress:     "egress-gate.egress-gate.svc:8443",
			EgressGateCAConfigMap: "egress-gate-ca",
			EgressGateDNSServers:  []string{"169.254.20.10"},
		})
		if err != nil {
			t.Fatalf("Render(%s + egress-gate): %v", mode, err)
		}
		podSpec := bundle.AutoscalingRunnerSet["spec"].(K8sObject)["template"].(K8sObject)["spec"].(K8sObject)
		if mode == v1alpha1.EgressModeStatic {
			cm := findEnvoyBootstrapCM(t, bundle)
			boot := cm["data"].(map[string]string)["envoy.yaml"]
			for _, d := range want {
				if !strings.Contains(boot, d) {
					t.Fatalf("static gated bootstrap missing allowlisted domain %q", d)
				}
			}
		} else {
			dp := sidecarByName(t, podSpec, "decision-point")
			args, _ := dp["args"].([]string)
			joined := strings.Join(args, " ")
			for _, d := range want {
				if !strings.Contains(joined, "--allow="+d) {
					t.Fatalf("decision-point missing --allow=%s: %v", d, args)
				}
			}
		}
	}

	// Gating off: none of the gated domains are appended.
	for _, mode := range []string{v1alpha1.EgressModeStatic, v1alpha1.EgressModeDynamic} {
		dep, tc := sampleInputs()
		dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: mode}
		bundle, err := Render(dep, tc, Options{})
		if err != nil {
			t.Fatalf("Render(%s, gating off): %v", mode, err)
		}
		var text string
		if mode == v1alpha1.EgressModeStatic {
			text = findEnvoyBootstrapCM(t, bundle)["data"].(map[string]string)["envoy.yaml"]
		} else {
			podSpec := bundle.AutoscalingRunnerSet["spec"].(K8sObject)["template"].(K8sObject)["spec"].(K8sObject)
			text = strings.Join(sidecarByName(t, podSpec, "decision-point")["args"].([]string), " ")
		}
		for _, d := range []string{"*.actions.githubusercontent.com", "*.blob.core.windows.net"} {
			if strings.Contains(text, d) {
				t.Fatalf("gating-off %s render unexpectedly carries %q", mode, d)
			}
		}
	}
}

// TestRenderEgressGateDNSLockdown pins the EGR-03 pod DNS lockdown: with
// gating on, every runner pod renders dnsPolicy None + a dnsConfig that
// pins the operator-supplied cluster DNS IPs as nameservers, confines search
// domains to cluster-internal suffixes (namespace-scoped), and pins ndots to
// 5. (dnsPolicy None has no node-resolver fallback, so the explicit
// nameservers — kube-dns / NodeLocal — are what keep cluster DNS working;
// they are the same targets the EGR-02 NetworkPolicy rule polices.)
// Gating off must leave dnsPolicy/dnsConfig absent (byte-identical posture).
func TestRenderEgressGateDNSLockdown(t *testing.T) {
	for _, mode := range []string{v1alpha1.EgressModeStatic, v1alpha1.EgressModeDynamic} {
		for _, gated := range []bool{true, false} {
			dep, tc := sampleInputs()
			dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: mode}
			opts := Options{}
			if gated {
				opts = Options{
					EgressGateAddress:     "egress-gate.egress-gate.svc:8443",
					EgressGateCAConfigMap: "egress-gate-ca",
					EgressGateDNSServers:  []string{"169.254.20.10"},
				}
			}
			bundle, err := Render(dep, tc, opts)
			if err != nil {
				t.Fatalf("Render(%s gated=%v): %v", mode, gated, err)
			}
			podSpec := bundle.AutoscalingRunnerSet["spec"].(K8sObject)["template"].(K8sObject)["spec"].(K8sObject)

			if !gated {
				if _, ok := podSpec["dnsPolicy"]; ok {
					t.Fatalf("%s gated=false: dnsPolicy unexpectedly set to %v", mode, podSpec["dnsPolicy"])
				}
				if _, ok := podSpec["dnsConfig"]; ok {
					t.Fatalf("%s gated=false: dnsConfig unexpectedly present", mode)
				}
				continue
			}

			wantPolicy, wantConfig := EgressGateDNSLockdown("actions-runners", []string{"169.254.20.10"})
			if podSpec["dnsPolicy"] != wantPolicy {
				t.Fatalf("%s gated: dnsPolicy = %v, want %q", mode, podSpec["dnsPolicy"], wantPolicy)
			}
			gotConfig, ok := podSpec["dnsConfig"].(K8sObject)
			if !ok {
				t.Fatalf("%s gated: dnsConfig missing or not a mapping: %#v", mode, podSpec["dnsConfig"])
			}
			// The rendered dnsConfig must be exactly what the exported helper
			// (shared with doctor) prescribes: pinned cluster DNS nameservers,
			// cluster-scoped searches, and pinned ndots.
			gotJSON, err := json.Marshal(gotConfig)
			if err != nil {
				t.Fatalf("marshal dnsConfig: %v", err)
			}
			wantJSON, err := json.Marshal(wantConfig)
			if err != nil {
				t.Fatalf("marshal want dnsConfig: %v", err)
			}
			if string(gotJSON) != string(wantJSON) {
				t.Fatalf("%s gated: dnsConfig = %s, want %s", mode, gotJSON, wantJSON)
			}
			searches := gotConfig["searches"].([]any)
			if len(searches) != 3 ||
				searches[0] != "actions-runners.svc.cluster.local" ||
				searches[1] != "svc.cluster.local" ||
				searches[2] != "cluster.local" {
				t.Fatalf("%s gated: unexpected searches %#v", mode, searches)
			}
			servers := gotConfig["nameservers"].([]any)
			if len(servers) != 1 || servers[0] != "169.254.20.10" {
				t.Fatalf("%s gated: unexpected nameservers %#v", mode, servers)
			}
		}
	}
}

// TestRenderEgressGateDNSLockdownRequiresNameservers pins the fail-closed
// EGR-03 render validation: dnsPolicy None gives the pod an empty base DNS
// config (kubelet never falls back to the node resolver), so gated renders
// must reject an empty EgressGateDNSServers (dead DNS) and non-IP entries
// (dnsConfig.nameservers requires resolver IPs).
func TestRenderEgressGateDNSLockdownRequiresNameservers(t *testing.T) {
	for _, mode := range []string{v1alpha1.EgressModeStatic, v1alpha1.EgressModeDynamic} {
		dep, tc := sampleInputs()
		dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: mode}
		base := Options{
			EgressGateAddress:     "egress-gate.egress-gate.svc:8443",
			EgressGateCAConfigMap: "egress-gate-ca",
		}
		if _, err := Render(dep, tc, base); err == nil {
			t.Fatalf("%s gated without EgressGateDNSServers: Render unexpectedly succeeded", mode)
		} else if !strings.Contains(err.Error(), "egress-gate-dns-servers") {
			t.Fatalf("%s gated without nameservers: want the fail-closed nameservers error, got %v", mode, err)
		}
		bad := base
		bad.EgressGateDNSServers = []string{"kube-dns.kube-system.svc"}
		if _, err := Render(dep, tc, bad); err == nil {
			t.Fatalf("%s gated with non-IP nameserver: Render unexpectedly succeeded", mode)
		} else if !strings.Contains(err.Error(), "not an IP address") {
			t.Fatalf("%s gated with hostname nameserver: want the IP-validation error, got %v", mode, err)
		}
	}
}

// TestEgressGateDNSLockdownNamespaceDefault pins the namespace fallback of the
// shared EGR-03 helper (an empty namespace resolves to "default", mirroring
// the render's pod namespace defaulting).
func TestEgressGateDNSLockdownNamespaceDefault(t *testing.T) {
	_, emptyNS := EgressGateDNSLockdown("", []string{"169.254.20.10"})
	_, defaultNS := EgressGateDNSLockdown("default", []string{"169.254.20.10"})
	emptyJSON, _ := json.Marshal(emptyNS)
	defaultJSON, _ := json.Marshal(defaultNS)
	if string(emptyJSON) != string(defaultJSON) {
		t.Fatalf("EgressGateDNSLockdown(\"\") = %s, want the \"default\" namespace lockdown %s", emptyJSON, defaultJSON)
	}
}
