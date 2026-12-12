package render

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/wrossmorrow/github-agent-runner/api/v1alpha1"
	"sigs.k8s.io/yaml"
)

// sinkGateOpts returns the gate options used across the sink tests.
func sinkGateOpts() Options {
	return Options{
		EgressGateAddress:     "egress-gate.egress-gate.svc:8443",
		EgressGateCAConfigMap: "egress-gate-ca",
		EgressGateDNSServers:  []string{"169.254.20.10"},
	}
}

// listenerAccessLogs indexes the rendered bootstrap's listeners by name and
// returns each listener's HttpConnectionManager access_log entries (there is
// exactly one HCM per filter chain in every rendered shape).
func listenerAccessLogs(t *testing.T, bootYAML string) map[string][]K8sObject {
	t.Helper()
	var boot map[string]any
	if err := yaml.Unmarshal([]byte(bootYAML), &boot); err != nil {
		t.Fatalf("unmarshal bootstrap: %v", err)
	}
	statics, ok := boot["static_resources"].(map[string]any)
	if !ok {
		t.Fatal("bootstrap missing static_resources")
	}
	listeners, ok := statics["listeners"].([]any)
	if !ok {
		t.Fatal("bootstrap missing listeners")
	}
	out := map[string][]K8sObject{}
	for _, raw := range listeners {
		l, _ := raw.(map[string]any)
		name, _ := l["name"].(string)
		chains, _ := l["filter_chains"].([]any)
		for _, rawChain := range chains {
			chain, _ := rawChain.(map[string]any)
			filters, _ := chain["filters"].([]any)
			for _, rawFilter := range filters {
				f, _ := rawFilter.(map[string]any)
				if fn, _ := f["name"].(string); fn != "envoy.filters.network.http_connection_manager" {
					continue
				}
				tc, _ := f["typed_config"].(map[string]any)
				entries, _ := tc["access_log"].([]any)
				logs := make([]K8sObject, 0, len(entries))
				for _, e := range entries {
					em, _ := e.(map[string]any)
					logs = append(logs, em)
				}
				out[name] = logs
			}
		}
	}
	return out
}

// assertSinkAccessLogEntry verifies the gRPC ALS entry appended alongside the
// stdout entry: envoy.access_loggers.http_grpc carrying an
// HttpGrpcAccessLogConfig whose common_config targets the egress_sink
// cluster — and crucially NO json_format/log_format (the receiver parses the
// protobuf HTTPAccessLogEntry natively).
func assertSinkAccessLogEntry(t *testing.T, entry K8sObject) {
	t.Helper()
	if entry["name"] != "envoy.access_loggers.http_grpc" {
		t.Fatalf("sink access log entry name = %v, want envoy.access_loggers.http_grpc", entry["name"])
	}
	tc, ok := entry["typed_config"].(map[string]any)
	if !ok {
		t.Fatalf("sink access log typed_config missing: %#v", entry)
	}
	if got := tc["@type"]; got != "type.googleapis.com/envoy.extensions.access_loggers.grpc.v3.HttpGrpcAccessLogConfig" {
		t.Fatalf("sink access log @type = %v", got)
	}
	if _, hasJSON := tc["json_format"]; hasJSON {
		t.Fatalf("HttpGrpcAccessLogConfig must not carry json_format: %#v", tc)
	}
	if _, hasLogFormat := tc["log_format"]; hasLogFormat {
		t.Fatalf("HttpGrpcAccessLogConfig must not carry log_format: %#v", tc)
	}
	cc, ok := tc["common_config"].(map[string]any)
	if !ok {
		t.Fatalf("sink access log common_config missing: %#v", tc)
	}
	if cc["log_name"] != egressSinkLogName {
		t.Fatalf("sink common_config.log_name = %v, want %q", cc["log_name"], egressSinkLogName)
	}
	svc, ok := cc["grpc_service"].(map[string]any)
	if !ok {
		t.Fatalf("sink common_config.grpc_service missing: %#v", cc)
	}
	envoyGrpc, ok := svc["envoy_grpc"].(map[string]any)
	if !ok || envoyGrpc["cluster_name"] != egressSinkClusterName {
		t.Fatalf("sink grpc_service.envoy_grpc = %#v, want cluster_name %q", svc["envoy_grpc"], egressSinkClusterName)
	}
}

// TestRenderEgressSinkOffIsByteIdentical guards the default-off contract:
// with EgressSinkAddress unset, static, dynamic, gated, and sink-namespace
// fallback options never change the render — no egress_sink cluster, no ALS
// access log entry, no sink NetworkPolicy rule.
func TestRenderEgressSinkOffIsByteIdentical(t *testing.T) {
	for _, mode := range []string{v1alpha1.EgressModeStatic, v1alpha1.EgressModeDynamic} {
		for _, gated := range []bool{false, true} {
			name := mode
			if gated {
				name += "-gated"
			}
			t.Run(name, func(t *testing.T) {
				dep, tc := sampleInputs()
				dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: mode}
				baseOpts := Options{}
				if gated {
					baseOpts = sinkGateOpts()
				}
				base, err := Render(dep, tc, baseOpts)
				if err != nil {
					t.Fatalf("Render(base): %v", err)
				}
				off := baseOpts
				off.EgressSinkAddress = ""
				off.EgressSinkNamespace = "sink-alt"
				sinkOff, err := Render(dep, tc, off)
				if err != nil {
					t.Fatalf("Render(sink off): %v", err)
				}
				b1, err := json.Marshal(base.Objects())
				if err != nil {
					t.Fatalf("marshal base: %v", err)
				}
				b2, err := json.Marshal(sinkOff.Objects())
				if err != nil {
					t.Fatalf("marshal sinkOff: %v", err)
				}
				if string(b1) != string(b2) {
					t.Fatalf("%s: sink-off render differed from default render", name)
				}
				if strings.Contains(string(b1), "egress_sink") || strings.Contains(string(b1), "http_grpc") {
					t.Fatalf("%s: sink-off render unexpectedly contains egress-sink artifacts", name)
				}
			})
		}
	}
}

// TestRenderEgressSinkEnabledShape covers sink enabled × {static, dynamic} ×
// {ungated, gated}: the rendered bootstrap must carry the h2c egress_sink
// cluster, the ALS entry appended (not replacing) the stdout entry on every
// HCM (including the egress_gate_hop hop in gated renders), and the stdout
// entry must survive intact.
func TestRenderEgressSinkEnabledShape(t *testing.T) {
	const sinkAddr = "egress-sink.audit.svc:50051"
	for _, mode := range []string{v1alpha1.EgressModeStatic, v1alpha1.EgressModeDynamic} {
		for _, gated := range []bool{false, true} {
			name := mode
			if gated {
				name += "-gated"
			}
			t.Run(name, func(t *testing.T) {
				dep, tc := sampleInputs()
				dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: mode}
				opts := Options{EgressSinkAddress: sinkAddr}
				if gated {
					opts.EgressGateAddress = "egress-gate.egress-gate.svc:8443"
					opts.EgressGateCAConfigMap = "egress-gate-ca"
					opts.EgressGateDNSServers = []string{"169.254.20.10"}
				}
				bundle, err := Render(dep, tc, opts)
				if err != nil {
					t.Fatalf("Render(%s sink): %v", name, err)
				}
				bootYAML := findEnvoyBootstrapCM(t, bundle)["data"].(map[string]string)["envoy.yaml"]

				// egress_sink cluster: STRICT_DNS h2c, no transport socket,
				// load-balanced to the sink address.
				var boot map[string]any
				if err := yaml.Unmarshal([]byte(bootYAML), &boot); err != nil {
					t.Fatalf("unmarshal bootstrap: %v", err)
				}
				statics, _ := boot["static_resources"].(map[string]any)
				clusters := indexByName(statics["clusters"].([]any))
				sink, ok := clusters[egressSinkClusterName]
				if !ok {
					t.Fatalf("missing %s cluster", egressSinkClusterName)
				}
				if sink["type"] != "STRICT_DNS" || sink["dns_lookup_family"] != "V4_ONLY" || sink["connect_timeout"] != "5s" {
					t.Fatalf("sink cluster shape = %#v", sink)
				}
				if _, hasTS := sink["transport_socket"]; hasTS {
					t.Fatalf("sink cluster must be h2c (no transport_socket): %#v", sink["transport_socket"])
				}
				protoOpts, _ := sink["typed_extension_protocol_options"].(map[string]any)
				hpo, _ := protoOpts["envoy.extensions.upstreams.http.v3.HttpProtocolOptions"].(map[string]any)
				if hpo == nil {
					t.Fatalf("sink cluster missing HttpProtocolOptions protocol options: %#v", sink["typed_extension_protocol_options"])
				}
				if _, ok := hpo["explicit_http_config"].(map[string]any); !ok {
					t.Fatalf("sink cluster missing explicit_http_config: %#v", hpo)
				}
				la, _ := sink["load_assignment"].(map[string]any)
				addr := la["endpoints"].([]any)[0].(map[string]any)["lb_endpoints"].([]any)[0].(map[string]any)["endpoint"].(map[string]any)["address"].(map[string]any)["socket_address"].(map[string]any)
				if addr["address"] != "egress-sink.audit.svc" || fmt.Sprintf("%v", addr["port_value"]) != "50051" {
					t.Fatalf("sink cluster socket_address = %#v", addr)
				}

				// Every HCM carries the stdout entry followed by the ALS
				// entry (appended, never replaced).
				hcmLogs := listenerAccessLogs(t, bootYAML)
				wantListeners := []string{"egress"}
				if mode == v1alpha1.EgressModeDynamic {
					wantListeners = append(wantListeners, "sni_ext_proc")
				}
				if gated {
					wantListeners = append(wantListeners, egressGateHopListenerName)
				}
				for _, lname := range wantListeners {
					entries, ok := hcmLogs[lname]
					if !ok {
						t.Fatalf("%s: no HCM access_log entries for listener %q", name, lname)
					}
					if len(entries) != 2 {
						t.Fatalf("%s: listener %q has %d access_log entries, want 2 (stdout + ALS): %#v", name, lname, len(entries), entries)
					}
					if entries[0]["name"] != "envoy.access_loggers.stdout" {
						t.Fatalf("%s: listener %q: stdout entry not preserved first: %#v", name, lname, entries[0])
					}
					assertSinkAccessLogEntry(t, entries[1])
				}
			})
		}
	}
}

// TestRenderEgressSinkNodeAttribution pins the per-deployment ALS node
// metadata in every gating combination: node.id ends up
// "<ns>.<deployment-name>", node.cluster stays "agentrunner-egress", and
// node.metadata carries {namespace, deployment}. With gating on, the
// GenericSecretSdsApi node block synthesized by injectEgressGateDynamic is
// enriched, never clobbered or rejected (sds.yaml stays in the bootstrap
// ConfigMap and the hop listener's SDS path stays intact).
func TestRenderEgressSinkNodeAttribution(t *testing.T) {
	for _, mode := range []string{v1alpha1.EgressModeStatic, v1alpha1.EgressModeDynamic} {
		for _, gated := range []bool{false, true} {
			name := mode
			if gated {
				name += "-gated"
			}
			t.Run(name, func(t *testing.T) {
				dep, tc := sampleInputs()
				dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: mode}
				opts := Options{EgressSinkAddress: "egress-sink.audit.svc:50051"}
				if gated {
					opts.EgressGateAddress = "egress-gate.egress-gate.svc:8443"
					opts.EgressGateCAConfigMap = "egress-gate-ca"
					opts.EgressGateDNSServers = []string{"169.254.20.10"}
				}
				bundle, err := Render(dep, tc, opts)
				if err != nil {
					t.Fatalf("Render(%s sink): %v", name, err)
				}
				cm := findEnvoyBootstrapCM(t, bundle)
				var boot map[string]any
				if err := yaml.Unmarshal([]byte(cm["data"].(map[string]string)["envoy.yaml"]), &boot); err != nil {
					t.Fatalf("unmarshal bootstrap: %v", err)
				}
				node, ok := boot["node"].(map[string]any)
				if !ok {
					t.Fatalf("bootstrap missing enriched node block: %#v", boot["node"])
				}
				if node["id"] != "actions-runners.go-reviewer" {
					t.Fatalf("node.id = %v, want %q", node["id"], "actions-runners.go-reviewer")
				}
				if node["cluster"] != "agentrunner-egress" {
					t.Fatalf("node.cluster = %v, want agentrunner-egress", node["cluster"])
				}
				meta, ok := node["metadata"].(map[string]any)
				if !ok {
					t.Fatalf("node.metadata missing or not a mapping: %#v", node["metadata"])
				}
				if meta["namespace"] != "actions-runners" || meta["deployment"] != "go-reviewer" {
					t.Fatalf("node.metadata = %#v", meta)
				}

				if gated {
					// The SDS-required node wiring must survive: sds.yaml in
					// the ConfigMap and the hop listener's sds.yaml path.
					if cm["data"].(map[string]string)["sds.yaml"] == "" {
						t.Fatalf("%s: gated sink render lost sds.yaml", name)
					}
					hop, ok := indexByName(boot["static_resources"].(map[string]any)["listeners"].([]any))[egressGateHopListenerName]
					if !ok {
						t.Fatalf("%s: gated sink render missing %s listener", name, egressGateHopListenerName)
					}
					hopYAML, _ := yaml.Marshal(hop)
					if !strings.Contains(string(hopYAML), "/var/run/secrets/tokens/sds.yaml") {
						t.Fatalf("%s: hop listener lost the SDS path:\n%s", name, hopYAML)
					}
				}
			})
		}
	}
}

// TestRenderEgressSinkNetworkPolicyRule verifies the sink netpol rule:
// rendered in every mode and regardless of gating/strict-private-block (the
// sink ClusterIP is RFC1918 and the gated render has no 0.0.0.0/0 rule),
// scoped to the sink namespace + egress-sink pods on the sink port; absent
// when the sink is off. The namespace derivation mirrors the gate rule: a
// cluster-scoped address host wins, otherwise EgressSinkNamespace, otherwise
// DefaultEgressSinkNamespace.
func TestRenderEgressSinkNetworkPolicyRule(t *testing.T) {
	findSinkRule := func(t *testing.T, bundle *Bundle) []K8sObject {
		t.Helper()
		var found []K8sObject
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
				if podLabels["app.kubernetes.io/name"] == "egress-sink" {
					_ = nsLabels
					found = append(found, rule)
				}
			}
		}
		return found
	}

	for _, mode := range []string{v1alpha1.EgressModeStatic, v1alpha1.EgressModeDynamic} {
		for _, gated := range []bool{false, true} {
			name := mode
			if gated {
				name += "-gated"
			}
			t.Run(name, func(t *testing.T) {
				dep, tc := sampleInputs()
				dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: mode}
				opts := Options{EgressSinkAddress: "egress-sink.audit.svc:50051"}
				if gated {
					opts.EgressGateAddress = "egress-gate.egress-gate.svc:8443"
					opts.EgressGateCAConfigMap = "egress-gate-ca"
					opts.EgressGateDNSServers = []string{"169.254.20.10"}
				}
				bundle, err := Render(dep, tc, opts)
				if err != nil {
					t.Fatalf("Render(%s sink): %v", name, err)
				}
				rules := findSinkRule(t, bundle)
				if len(rules) != 1 {
					t.Fatalf("%s: %d sink rules, want 1", name, len(rules))
				}
				rule := rules[0]
				ports, _ := rule["ports"].([]K8sObject)
				if len(ports) != 1 || ports[0]["port"] != 50051 || ports[0]["protocol"] != "TCP" {
					t.Fatalf("%s: sink rule ports = %#v, want single TCP 50051", name, ports)
				}
				entry := rule["to"].([]K8sObject)[0]
				sel, _ := entry["namespaceSelector"].(K8sObject)
				nsLabels, _ := sel["matchLabels"].(map[string]string)
				if nsLabels["kubernetes.io/metadata.name"] != "audit" {
					t.Fatalf("%s: sink rule namespace = %q, want audit", name, nsLabels["kubernetes.io/metadata.name"])
				}
			})
		}
	}

	// Non-cluster-scoped address: EgressSinkNamespace wins.
	dep, tc := sampleInputs()
	bundle, err := Render(dep, tc, Options{
		EgressSinkAddress:   "10.96.7.42:50051",
		EgressSinkNamespace: "sink-alt",
	})
	if err != nil {
		t.Fatalf("Render(non-cluster sink): %v", err)
	}
	rules := findSinkRule(t, bundle)
	if len(rules) != 1 {
		t.Fatalf("%d sink rules, want 1", len(rules))
	}
	sel, _ := rules[0]["to"].([]K8sObject)[0]["namespaceSelector"].(K8sObject)
	nsLabels, _ := sel["matchLabels"].(map[string]string)
	if nsLabels["kubernetes.io/metadata.name"] != "sink-alt" {
		t.Fatalf("sink rule namespace = %q, want sink-alt", nsLabels["kubernetes.io/metadata.name"])
	}

	// No namespace at all: the DefaultEgressSinkNamespace fallback applies.
	dep, tc = sampleInputs()
	bundle, err = Render(dep, tc, Options{EgressSinkAddress: "10.96.7.42:50051"})
	if err != nil {
		t.Fatalf("Render(default-ns sink): %v", err)
	}
	rules = findSinkRule(t, bundle)
	if len(rules) != 1 {
		t.Fatalf("%d sink rules, want 1", len(rules))
	}
	sel, _ = rules[0]["to"].([]K8sObject)[0]["namespaceSelector"].(K8sObject)
	nsLabels, _ = sel["matchLabels"].(map[string]string)
	if nsLabels["kubernetes.io/metadata.name"] != DefaultEgressSinkNamespace {
		t.Fatalf("sink rule namespace = %q, want %q", nsLabels["kubernetes.io/metadata.name"], DefaultEgressSinkNamespace)
	}

	// Sink off: no egress-sink rule anywhere.
	dep, tc = sampleInputs()
	offBundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("Render(sink off): %v", err)
	}
	if rules := findSinkRule(t, offBundle); len(rules) != 0 {
		t.Fatalf("sink-off render unexpectedly carries %d egress-sink rules", len(rules))
	}
}

// TestRenderEgressSinkValidationErrors pins the fail-closed host:port
// validation of EgressSinkAddress at Render time (same shape as the gate
// address): a malformed sink address must fail the render, not silently
// disable the audit trail.
func TestRenderEgressSinkValidationErrors(t *testing.T) {
	cases := []struct {
		name    string
		address string
		want    string
	}{
		{name: "missing port", address: "egress-sink.audit.svc", want: "must be host:port"},
		{name: "port zero", address: "egress-sink.audit.svc:0", want: "invalid port"},
		{name: "port out of range", address: "egress-sink.audit.svc:70000", want: "invalid port"},
		{name: "empty host", address: ":50051", want: "must be host:port"},
	}
	for _, mode := range []string{v1alpha1.EgressModeStatic, v1alpha1.EgressModeDynamic} {
		for _, c := range cases {
			t.Run(c.name+"/"+mode, func(t *testing.T) {
				dep, tc := sampleInputs()
				dep.Spec.Agent.Egress = &v1alpha1.EgressSpec{Mode: mode}
				_, err := Render(dep, tc, Options{EgressSinkAddress: c.address})
				if err == nil {
					t.Fatalf("Render with EgressSinkAddress %q unexpectedly succeeded", c.address)
				}
				if !strings.Contains(err.Error(), c.want) {
					t.Fatalf("error = %q, want substring %q", err.Error(), c.want)
				}
			})
		}
	}
}
