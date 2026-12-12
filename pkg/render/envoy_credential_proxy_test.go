package render

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wrossmorrow/github-agent-runner/api/v1alpha1"
	"sigs.k8s.io/yaml"
)

// EGR-14a (issue #328): Gateway, SessionSink, and MCP bearer tokens move out
// of the agent container into the envoy credential_injector behind the
// 127.0.0.1:10001 reverse-proxy listener. The tests below pin:
//
//   - (a) no token env vars on `agent` for gateway/sessionSink/MCP,
//   - (b) the credential volume mounts read-only on `envoy` ONLY, with the
//     same-directory token/sds.yaml rotation invariant,
//   - (c) config.json rewrites ONLY credentialed endpoints (base-path table),
//   - (d) the injected bootstrap properties (timeout 0s, idle timeout, host
//     rewrite, overwrite true, watched_directory, node block) in static,
//     dynamic, and gated modes,
//   - (e) zero-regression byte-identical output when no endpoint carries an
//     authSecretRef (golden rendered pre-change),
//   - the fail-loud gating guard for credentialed endpoints with no
//     NetworkPolicy path under egress gating, and
//   - the fail-loud query-string/fragment rejection on credentialed
//     endpoints (the proxy rewrite would silently drop them).

// credContainer looks up a container (init or regular) in the rendered pod.
func credContainer(t *testing.T, rs K8sObject, name string) K8sObject {
	t.Helper()
	c, ok := findContainer(t, rs, name)
	if !ok {
		t.Fatalf("pod spec has no %s container", name)
	}
	return c
}

func findContainer(t *testing.T, rs K8sObject, name string) (K8sObject, bool) {
	t.Helper()
	podSpec := rs["spec"].(K8sObject)["template"].(K8sObject)["spec"].(K8sObject)
	for _, listKey := range []string{"initContainers", "containers"} {
		for _, c := range podSpec[listKey].([]K8sObject) {
			if c["name"] == name {
				return c, true
			}
		}
	}
	return nil, false
}

func credEnvNames(c K8sObject) []string {
	env, _ := c["env"].([]K8sObject)
	var names []string
	for _, e := range env {
		names = append(names, e["name"].(string))
	}
	return names
}

func credVolume(rs K8sObject, name string) K8sObject {
	podSpec := rs["spec"].(K8sObject)["template"].(K8sObject)["spec"].(K8sObject)
	for _, v := range podSpec["volumes"].([]K8sObject) {
		if v["name"] == name {
			return v
		}
	}
	return nil
}

// TestCredentialProxyNoTokenEnvsOnAgent covers (a): the three token env vars
// are gone from `agent` in every credentialed case, while non-credential env
// (flush interval, proxy env) survive.
func TestCredentialProxyNoTokenEnvsOnAgent(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.Gateway.AuthSecretRef = &v1alpha1.SecretRef{Name: "gateway-secret", Key: "api-key"}
	dep.Spec.Agent.SessionSink = &v1alpha1.SessionSinkSpec{
		Endpoint:             "http://session-hub.session-system.svc.cluster.local:8090/v1/sessions",
		AuthSecretRef:        &v1alpha1.SecretRef{Name: "session-sink-secret"},
		FlushIntervalSeconds: 10,
	}
	dep.Spec.Agent.MCPServers = []v1alpha1.InlineMCPServerSpec{
		{
			Name: "internal-docs",
			AgenticRunnerMCPServerSpec: v1alpha1.AgenticRunnerMCPServerSpec{
				URL:           "http://docs-mcp.platform.svc.cluster.local:8080/mcp",
				AuthSecretRef: &v1alpha1.SecretRef{Name: "docs-mcp-secret"},
			},
		},
	}
	// The gateway host must be in-cluster so the gating guard (below) is not
	// tripped; the default render here is ungated anyway.
	dep.Spec.Agent.Gateway.Endpoint = "https://agent-gateway.actions-runners.svc.cluster.local:8443/v1"

	bundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	agent := credContainer(t, bundle.AutoscalingRunnerSet, "agent")
	names := map[string]bool{}
	for _, n := range credEnvNames(agent) {
		names[n] = true
	}
	for _, banned := range []string{"AGENT_GATEWAY_TOKEN", "SESSION_SINK_TOKEN", "AGENTRUNNER_MCP_TOKEN_INTERNAL_DOCS"} {
		if names[banned] {
			t.Fatalf("credentialed endpoint must not render %s env on agent (env: %v)", banned, credEnvNames(agent))
		}
	}
	if !names["AGENTRUNNER_SESSION_SINK_FLUSH_INTERVAL_SECONDS"] {
		t.Fatal("non-credential env must survive: AGENTRUNNER_SESSION_SINK_FLUSH_INTERVAL_SECONDS missing")
	}
}

// TestCredentialProxyEnvoyOnlyMounts covers (b): the projected egress-creds
// volume is mounted read-only into envoy ONLY (never agent, runner,
// github-auth, or decision-point), carries one SecretProjection per endpoint
// plus the sds.yaml ConfigMapProjection, and the token files live in the same
// directory as sds.yaml (same-directory rotation invariant).
func TestCredentialProxyEnvoyOnlyMounts(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.Gateway.AuthSecretRef = &v1alpha1.SecretRef{Name: "gateway-secret", Key: "api-key"}
	dep.Spec.Agent.MCPServers = []v1alpha1.InlineMCPServerSpec{
		{
			Name: "internal-docs",
			AgenticRunnerMCPServerSpec: v1alpha1.AgenticRunnerMCPServerSpec{
				URL:           "http://docs-mcp.platform.svc.cluster.local:8080/mcp",
				AuthSecretRef: &v1alpha1.SecretRef{Name: "docs-mcp-secret", Key: "bearer"},
			},
		},
	}
	dep.Spec.Agent.Gateway.Endpoint = "https://agent-gateway.actions-runners.svc.cluster.local:8443/v1"

	bundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	rs := bundle.AutoscalingRunnerSet

	// Mounts: envoy carries the read-only egress-creds mount; nobody else does.
	envoy := credContainer(t, rs, "envoy")
	found := false
	for _, m := range envoy["volumeMounts"].([]K8sObject) {
		if m["name"] != credentialVolumeName {
			continue
		}
		found = true
		if m["mountPath"] != credentialSDSDir || m["readOnly"] != true {
			t.Fatalf("envoy credential mount must be read-only at %s, got %#v", credentialSDSDir, m)
		}
	}
	if !found {
		t.Fatal("envoy container missing the egress-creds volumeMount")
	}
	for _, other := range []string{"agent", "github-auth", "runner", "decision-point"} {
		c, ok := findContainer(t, rs, other)
		if !ok {
			continue // static renders have no decision-point container
		}
		for _, m := range c["volumeMounts"].([]K8sObject) {
			if m["name"] == credentialVolumeName {
				t.Fatalf("%s container must never mount the credential volume (EGR-14a)", other)
			}
		}
	}

	// Volume: one SecretProjection per endpoint (original key -> <slug>-token)
	// plus the sds.yaml ConfigMapProjection from the bootstrap ConfigMap, all
	// under one projected volume.
	vol := credVolume(rs, credentialVolumeName)
	if vol == nil {
		t.Fatal("pod missing the egress-creds projected volume")
	}
	sources := vol["projected"].(K8sObject)["sources"].([]K8sObject)
	if len(sources) != 3 {
		t.Fatalf("expected 2 secret sources + 1 configMap source, got %d: %#v", len(sources), sources)
	}
	gotGateway := sources[0]["secret"].(K8sObject)
	if gotGateway["name"] != "gateway-secret" {
		t.Fatalf("unexpected first secret source: %#v", gotGateway)
	}
	items := gotGateway["items"].([]K8sObject)
	if items[0]["key"] != "api-key" || items[0]["path"] != "gateway-token" || gotGateway["defaultMode"] != 0o444 {
		t.Fatalf("unexpected gateway secret projection: %#v", gotGateway)
	}
	docs := sources[1]["secret"].(K8sObject)
	if docs["name"] != "docs-mcp-secret" || docs["items"].([]K8sObject)[0]["key"] != "bearer" ||
		docs["items"].([]K8sObject)[0]["path"] != "mcp-internal-docs-token" {
		t.Fatalf("unexpected mcp secret projection: %#v", docs)
	}
	cmSrc := sources[2]["configMap"].(K8sObject)
	if cmSrc["name"] != dep.Metadata.Name+"-envoy-bootstrap" {
		t.Fatalf("unexpected sds configMap source: %#v", cmSrc)
	}
	cmItems := cmSrc["items"].([]K8sObject)
	if cmItems[0]["key"] != credentialSDSConfigMapKey || cmItems[0]["path"] != credentialSDSFile {
		t.Fatalf("unexpected sds configMap item: %#v", cmItems)
	}

	// Same-directory rotation invariant: the sds.yaml DiscoveryResponse
	// references each token file inside the same watched directory.
	bootstrapData := bundle.EnvoyBootstrapConfigMap["data"].(map[string]string)
	sds := bootstrapData[credentialSDSConfigMapKey]
	for _, want := range []string{
		"filename: " + credentialSDSDir + "/gateway-token",
		"filename: " + credentialSDSDir + "/mcp-internal-docs-token",
	} {
		if !strings.Contains(sds, want) {
			t.Fatalf("credential SDS document missing %q:\n%s", want, sds)
		}
	}
	if n := strings.Count(sds, "resources:"); n != 1 {
		t.Fatalf("credential SDS document must be one resource list, got %d", n)
	}
}

// TestCredentialProxyConfigRewriteTable covers (c): credentialed endpoint
// URLs rewrite to loopback credential-proxy URLs with the base path preserved
// exactly; tokenless endpoints keep their original URLs.
func TestCredentialProxyConfigRewriteTable(t *testing.T) {
	cases := []struct {
		name        string
		endpoint    string
		authSecret  bool
		sessionSink string
		sinkAuth    bool
		wantGateway string
		wantSink    string
	}{
		{
			name:        "gateway base path preserved",
			endpoint:    "http://agent-router.ai-gateway.svc:8080/v1",
			authSecret:  true,
			wantGateway: "http://127.0.0.1:10001/gateway/v1",
		},
		{
			name:        "gateway https 443 no explicit path",
			endpoint:    "https://gw.gateway.svc",
			authSecret:  true,
			wantGateway: "http://127.0.0.1:10001/gateway",
		},
		{
			name:        "trailing slash base path preserved",
			endpoint:    "https://gw.gateway.svc/v1/",
			authSecret:  true,
			wantGateway: "http://127.0.0.1:10001/gateway/v1/",
		},
		{
			name:        "tokenless gateway untouched",
			endpoint:    "https://gw.gateway.svc:8443/v1",
			wantGateway: "https://gw.gateway.svc:8443/v1",
		},
		{
			name:        "credentialed sink + tokenless gateway mix",
			endpoint:    "https://gw.gateway.svc/v1",
			sessionSink: "http://hub.session-system.svc:8090/internal/archive",
			sinkAuth:    true,
			wantGateway: "https://gw.gateway.svc/v1",
			wantSink:    "http://127.0.0.1:10001/session-sink/internal/archive",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dep, toolchain := sampleInputs()
			dep.Spec.Agent.Gateway = v1alpha1.GatewaySpec{Endpoint: tc.endpoint}
			if tc.authSecret {
				dep.Spec.Agent.Gateway.AuthSecretRef = &v1alpha1.SecretRef{Name: "gateway-secret"}
			}
			if tc.sessionSink != "" {
				dep.Spec.Agent.SessionSink = &v1alpha1.SessionSinkSpec{Endpoint: tc.sessionSink}
				if tc.sinkAuth {
					dep.Spec.Agent.SessionSink.AuthSecretRef = &v1alpha1.SecretRef{Name: "sink-secret"}
				}
			}
			bundle, err := Render(dep, toolchain, Options{})
			if err != nil {
				t.Fatalf("Render failed: %v", err)
			}
			var rtCfg AgentRuntimeConfig
			if err := json.Unmarshal([]byte(bundle.AgentConfigMap["data"].(map[string]string)["config.json"]), &rtCfg); err != nil {
				t.Fatalf("unmarshal config.json: %v", err)
			}
			if rtCfg.GatewayEndpoint != tc.wantGateway {
				t.Fatalf("gatewayEndpoint = %q, want %q", rtCfg.GatewayEndpoint, tc.wantGateway)
			}
			if rtCfg.SessionSinkEndpoint != tc.wantSink {
				t.Fatalf("sessionSinkEndpoint = %q, want %q", rtCfg.SessionSinkEndpoint, tc.wantSink)
			}
			// Byte-identical guarantee: no credentials anywhere => no
			// credential_proxy listener, no egress-creds volume, no sds key.
			if !tc.authSecret && !tc.sinkAuth {
				bootstrap := staticEgressBootstrap(t, bundle)
				if strings.Contains(bootstrap, credentialProxyListenerName) {
					t.Fatal("tokenless render must not inject the credential proxy listener")
				}
				if credVolume(bundle.AutoscalingRunnerSet, credentialVolumeName) != nil {
					t.Fatal("tokenless render must not add the egress-creds volume")
				}
				if _, ok := bundle.EnvoyBootstrapConfigMap["data"].(map[string]string)[credentialSDSConfigMapKey]; ok {
					t.Fatal("tokenless render must not add the credential SDS document")
				}
			}
		})
	}
}

// TestCredentialProxyBootstrapInjection covers (d): in static, dynamic, and
// gated renders, the injected bootstrap carries the credential_proxy listener
// (127.0.0.1:10001) routing to per-endpoint credential_injector hops with
// timeout 0s / idle_timeout 300s / host_rewrite_literal / overwrite true /
// watched_directory, and the idempotent node block.
func TestCredentialProxyBootstrapInjection(t *testing.T) {
	modes := []struct {
		name   string
		egress *v1alpha1.EgressSpec
		gated  bool
	}{
		{name: "static"},
		{name: "dynamic", egress: &v1alpha1.EgressSpec{Mode: v1alpha1.EgressModeDynamic}},
		{name: "static gated", gated: true},
		{name: "dynamic gated", egress: &v1alpha1.EgressSpec{Mode: v1alpha1.EgressModeDynamic}, gated: true},
	}
	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			dep, tc := sampleInputs()
			dep.Spec.Agent.Egress = mode.egress
			dep.Spec.Agent.Gateway.AuthSecretRef = &v1alpha1.SecretRef{Name: "gateway-secret", Key: "api-key"}
			dep.Spec.Agent.Gateway.Endpoint = "https://agent-gateway.actions-runners.svc.cluster.local:8443/v1"
			opts := Options{}
			if mode.gated {
				opts.EgressGateAddress = "egress-gate.egress-gate.svc:8443"
				opts.EgressGateCAConfigMap = "egress-gate-ca"
				opts.EgressGateDNSServers = []string{"10.96.0.10"}
			}
			bundle, err := Render(dep, tc, opts)
			if err != nil {
				t.Fatalf("Render failed: %v", err)
			}
			bootstrap := staticEgressBootstrap(t, bundle)
			var parsed map[string]any
			if err := yaml.Unmarshal([]byte(bootstrap), &parsed); err != nil {
				t.Fatalf("unmarshal bootstrap: %v", err)
			}
			// node block exists (idempotent; gate renders already had it).
			node, ok := parsed["node"].(map[string]any)
			if !ok || node["id"] != "agentrunner-envoy" || node["cluster"] != "agentrunner-egress" {
				t.Fatalf("bootstrap node block missing or wrong: %#v", parsed["node"])
			}
			// credential_proxy listener on 127.0.0.1:10001.
			statics := parsed["static_resources"].(map[string]any)
			listeners := statics["listeners"].([]any)
			var proxyListener map[string]any
			var hopListener map[string]any
			for _, raw := range listeners {
				l := raw.(map[string]any)
				switch l["name"] {
				case credentialProxyListenerName:
					proxyListener = l
				case credentialHopListenerName(mustCred(t, dep, "gateway")):
					hopListener = l
				}
			}
			if proxyListener == nil || hopListener == nil {
				t.Fatalf("missing credential_proxy/cred_hop listeners: %v", listenerNames(listeners))
			}
			addr := proxyListener["address"].(map[string]any)["socket_address"].(map[string]any)
			if addr["address"] != "127.0.0.1" || fmt.Sprint(addr["port_value"]) != fmt.Sprint(credentialProxyPort) {
				t.Fatalf("credential_proxy must bind 127.0.0.1:%d, got %#v", credentialProxyPort, addr)
			}
			// Route properties: outer routes (all of them, on both listeners).
			for _, l := range []map[string]any{proxyListener, hopListener} {
				chains := l["filter_chains"].([]any)
				hcm := chains[0].(map[string]any)["filters"].([]any)[0].(map[string]any)["typed_config"].(map[string]any)
				vhosts := hcm["route_config"].(map[string]any)["virtual_hosts"].([]any)
				routes := vhosts[0].(map[string]any)["routes"].([]any)
				if len(routes) == 0 {
					t.Fatal("listener has no routes")
				}
				for _, r := range routes {
					route := r.(map[string]any)["route"].(map[string]any)
					if route["timeout"] != credentialRouteTimeout {
						t.Fatalf("route must carry timeout 0s (Gotcha 2), got %#v", route["timeout"])
					}
					if route["idle_timeout"] != credentialRouteIdleTimeout {
						t.Fatalf("route must carry idle_timeout %s, got %#v", credentialRouteIdleTimeout, route["idle_timeout"])
					}
				}
			}
			// Hop listener runs credential_injector before the router with
			// the pinned overwrite/prefix/SDS shape.
			hcm := hopListener["filter_chains"].([]any)[0].(map[string]any)["filters"].([]any)[0].(map[string]any)["typed_config"].(map[string]any)
			filters := hcm["http_filters"].([]any)
			injector := filters[0].(map[string]any)
			if injector["name"] != "envoy.filters.http.credential_injector" {
				t.Fatalf("hop filter[0] must be credential_injector, got %v", injector["name"])
			}
			tc0 := injector["typed_config"].(map[string]any)
			if tc0["overwrite"] != true {
				t.Fatal("credential_injector must overwrite any caller Authorization header")
			}
			generic := tc0["credential"].(map[string]any)["typed_config"].(map[string]any)
			if generic["header"] != "Authorization" || generic["header_value_prefix"] != "Bearer " {
				t.Fatalf("unexpected injection header: %#v", generic)
			}
			sdsConfig := generic["credential"].(map[string]any)["sds_config"].(map[string]any)["path_config_source"].(map[string]any)
			if sdsConfig["path"] != credentialSDSDir+"/"+credentialSDSFile {
				t.Fatalf("unexpected sds path: %v", sdsConfig["path"])
			}
			if wd := sdsConfig["watched_directory"].(map[string]any)["path"]; wd != credentialSDSDir {
				t.Fatalf("watched_directory must be %s, got %v", credentialSDSDir, wd)
			}
			// Inner routes rewrite :authority and preserve the base path.
			var routes []any
			routes = hcm["route_config"].(map[string]any)["virtual_hosts"].([]any)[0].(map[string]any)["routes"].([]any)
			if len(routes) != 2 {
				t.Fatalf("hop must carry exact+prefix routes, got %d", len(routes))
			}
			var sawExact, sawPrefix bool
			for _, raw := range routes {
				r := raw.(map[string]any)
				route := r["route"].(map[string]any)
				if route["host_rewrite_literal"] != "agent-gateway.actions-runners.svc.cluster.local:8443" {
					t.Fatalf("hop route must rewrite :authority to the endpoint host (Gotcha 3), got %#v", route["host_rewrite_literal"])
				}
				if m, ok := r["match"].(map[string]any)["path"]; ok && m == "/gateway" {
					sawExact = true
					if route["prefix_rewrite"] != "/v1" {
						t.Fatalf("exact-prefix route must rewrite to the endpoint base path, got %#v", route["prefix_rewrite"])
					}
				}
				if m, ok := r["match"].(map[string]any)["prefix"]; ok && m == "/gateway/" {
					sawPrefix = true
					if route["prefix_rewrite"] != "/" {
						t.Fatalf("prefix route must strip only the proxy prefix, got %#v", route["prefix_rewrite"])
					}
				}
			}
			if !sawExact || !sawPrefix {
				t.Fatal("hop routes must cover the exact prefix and prefix+slash")
			}
			// Upstream cluster dials the original endpoint host/port, TLS for
			// https.
			clusters := statics["clusters"].([]any)
			var up map[string]any
			for _, raw := range clusters {
				if c := raw.(map[string]any); c["name"] == credentialUpstreamClusterName(mustCred(t, dep, "gateway")) {
					up = c
				}
			}
			if up == nil {
				t.Fatalf("missing upstream cluster: %v", listenerNames(listeners))
			}
			sock := up["load_assignment"].(map[string]any)["endpoints"].([]any)[0].(map[string]any)["lb_endpoints"].([]any)[0].(map[string]any)["endpoint"].(map[string]any)["address"].(map[string]any)["socket_address"].(map[string]any)
			if sock["address"] != "agent-gateway.actions-runners.svc.cluster.local" || fmt.Sprint(sock["port_value"]) != "8443" {
				t.Fatalf("upstream cluster must dial the original endpoint, got %#v", sock)
			}
			if up["transport_socket"] == nil {
				t.Fatal("https upstream must originate TLS from envoy")
			}
			tlsCtx := up["transport_socket"].(map[string]any)["typed_config"].(map[string]any)
			if got := tlsCtx["sni"]; got != "agent-gateway.actions-runners.svc.cluster.local" {
				t.Fatalf("upstream TLS must send sni = the endpoint's bare hostname, got %#v", got)
			}
			trustedCA := tlsCtx["common_tls_context"].(map[string]any)["validation_context"].(map[string]any)["trusted_ca"].(map[string]any)
			if trustedCA["filename"] != credentialUpstreamCAFile {
				t.Fatalf("upstream TLS must pin trusted_ca to the system CA bundle %s, got %#v", credentialUpstreamCAFile, trustedCA)
			}
			// :10000 forward-proxy listener must remain intact and untouched
			// (EGR-00 / no-strip-port invariants).
			var forward bool
			for _, raw := range listeners {
				if l := raw.(map[string]any); l["name"] != credentialProxyListenerName && l["address"] != nil {
					sa, _ := l["address"].(map[string]any)["socket_address"].(map[string]any)
					if sa != nil && fmt.Sprint(sa["port_value"]) == fmt.Sprint(envoyBootstrapListenerPort) {
						forward = true
					}
				}
			}
			if !forward {
				t.Fatal("the :10000 forward-proxy listener must survive the credential-proxy injection")
			}
		})
	}
}

// TestCredentialUpstreamClusterTLSShape pins the https upstream
// transport_socket directly: sni + trusted_ca for hostname endpoints (Envoy
// sets neither by default, so both must be explicit or the injected bearer
// token rides an unverified, SNI-less channel), and no sni for IP-literal
// endpoints (RFC 6066 forbids IP SNIs and Envoy rejects them); http
// endpoints get no transport_socket at all.
func TestCredentialUpstreamClusterTLSShape(t *testing.T) {
	cases := []struct {
		name       string
		address    string
		useTLS     bool
		wantSNI    string
		wantCAFile string
	}{
		{name: "https hostname sets sni and trusted_ca", address: "agent-gateway.internal", useTLS: true, wantSNI: "agent-gateway.internal", wantCAFile: credentialUpstreamCAFile},
		{name: "https IP literal omits sni but keeps trusted_ca", address: "10.0.0.5", useTLS: true, wantSNI: "", wantCAFile: credentialUpstreamCAFile},
		{name: "http endpoint has no transport_socket", address: "hub.session-system.svc", useTLS: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cluster := credentialUpstreamCluster(credentialedEndpoint{
				slug:    "gateway",
				address: tc.address,
				port:    443,
				useTLS:  tc.useTLS,
			})
			ts, has := cluster["transport_socket"].(map[string]any)
			if !tc.useTLS {
				if has {
					t.Fatal("http endpoint must not carry a transport_socket")
				}
				return
			}
			if !has {
				t.Fatal("https endpoint must carry a transport_socket")
			}
			tlsCtx := ts["typed_config"].(map[string]any)
			if got, has := tlsCtx["sni"]; tc.wantSNI == "" {
				if has {
					t.Fatalf("IP-literal sni is invalid (RFC 6066); got %#v", got)
				}
			} else if tlsCtx["sni"] != tc.wantSNI {
				t.Fatalf("sni = %q, got %#v", tc.wantSNI, tlsCtx["sni"])
			}
			trustedCA := tlsCtx["common_tls_context"].(map[string]any)["validation_context"].(map[string]any)["trusted_ca"].(map[string]any)
			if trustedCA["filename"] != tc.wantCAFile {
				t.Fatalf("trusted_ca.filename = %q, got %#v", tc.wantCAFile, trustedCA)
			}
		})
	}
}

// TestCredentialProxyListenerDualRoutes pins the outer 127.0.0.1:10001
// listener's route shape: every credentialed endpoint gets BOTH an exact
// path route and a prefix+"/" route, so prefix-colliding endpoint names
// (e.g. mcp/docs vs mcp/docs-internal) cannot shadow each other and route
// order is irrelevant.
func TestCredentialProxyListenerDualRoutes(t *testing.T) {
	creds := []credentialedEndpoint{
		{slug: "mcp-docs", prefix: "/mcp/docs"},
		{slug: "mcp-docs-internal", prefix: "/mcp/docs-internal"},
	}
	listener := credentialProxyListener(creds)
	hcm := listener["filter_chains"].([]any)[0].(map[string]any)["filters"].([]any)[0].(map[string]any)["typed_config"].(map[string]any)
	routes := hcm["route_config"].(map[string]any)["virtual_hosts"].([]any)[0].(map[string]any)["routes"].([]any)
	if len(routes) != 2*len(creds) {
		t.Fatalf("expected 2 routes per endpoint, got %d: %#v", len(routes), routes)
	}
	byMatch := map[string]string{}
	for _, raw := range routes {
		r := raw.(map[string]any)
		match := r["match"].(map[string]any)
		route := r["route"].(map[string]any)
		if p, ok := match["path"].(string); ok {
			byMatch["path:"+p] = route["cluster"].(string)
		}
		if p, ok := match["prefix"].(string); ok {
			byMatch["prefix:"+p] = route["cluster"].(string)
		}
		if route["timeout"] != credentialRouteTimeout || route["idle_timeout"] != credentialRouteIdleTimeout {
			t.Fatalf("outer route must carry timeout 0s / idle_timeout 300s, got %#v", route)
		}
	}
	want := map[string]string{
		"path:/mcp/docs":             credentialHopClusterName(creds[0]),
		"prefix:/mcp/docs/":          credentialHopClusterName(creds[0]),
		"path:/mcp/docs-internal":    credentialHopClusterName(creds[1]),
		"prefix:/mcp/docs-internal/": credentialHopClusterName(creds[1]),
	}
	for k, v := range want {
		if got := byMatch[k]; got != v {
			t.Fatalf("route %q must dispatch to %q, got %q (all: %#v)", k, v, got, byMatch)
		}
	}
}

func listenerNames(listeners []any) []string {
	var out []string
	for _, raw := range listeners {
		out = append(out, raw.(map[string]any)["name"].(string))
	}
	return out
}

func mustCred(t *testing.T, dep *v1alpha1.AgenticRunnerDeployment, slug string) credentialedEndpoint {
	t.Helper()
	mcps, err := resolveMCPServers(dep, nil)
	if err != nil {
		t.Fatalf("resolveMCPServers: %v", err)
	}
	creds, err := resolveCredentialedEndpoints(dep, mcps)
	if err != nil {
		t.Fatalf("resolveCredentialedEndpoints: %v", err)
	}
	ep, ok := credentialedEndpointBySlug(creds, slug)
	if !ok {
		t.Fatalf("credentialed endpoint %q not resolved", slug)
	}
	return ep
}

// TestCredentialProxyGatingGuard covers the fail-loud guard: gating plus an
// EXTERNAL credentialed endpoint has no NetworkPolicy path for envoy's
// direct upstream dial, so the render must fail with an actionable error;
// in-cluster credentialed endpoints work under gating (EGR-06 scoped rules).
func TestCredentialProxyGatingGuard(t *testing.T) {
	gatedOpts := func() Options {
		return Options{
			EgressGateAddress:     "egress-gate.egress-gate.svc:8443",
			EgressGateCAConfigMap: "egress-gate-ca",
			EgressGateDNSServers:  []string{"10.96.0.10"},
		}
	}
	dep, tc := sampleInputs()
	dep.Spec.Agent.Gateway.AuthSecretRef = &v1alpha1.SecretRef{Name: "gateway-secret"}
	dep.Spec.Agent.Gateway.Endpoint = "https://agent-gateway.external.example/v1"
	_, err := Render(dep, tc, gatedOpts())
	if err == nil || !strings.Contains(err.Error(), "credential proxy") || !strings.Contains(err.Error(), "egress gating") {
		t.Fatalf("gated + external credentialed gateway must fail loudly, got: %v", err)
	}
	// Issue #329: the failure message must explain why the egress-gate cannot
	// be the path (CONNECT tunnels carry raw bytes, no header-carrying shape)
	// and point at the doctor mirror check.
	for _, want := range []string{"CONNECT", "k8s.egress_gate.credentialed_external_endpoint", "issue #329"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("gating guard message must mention %q, got: %v", want, err)
		}
	}

	// The same external endpoint is fine with gating off.
	if _, err := Render(dep, tc, Options{}); err != nil {
		t.Fatalf("ungated external credentialed gateway must render: %v", err)
	}

	// In-cluster credentialed endpoints render under gating.
	dep.Spec.Agent.Gateway.Endpoint = "https://agent-gateway.actions-runners.svc.cluster.local:8443/v1"
	dep.Spec.Agent.SessionSink = &v1alpha1.SessionSinkSpec{
		Endpoint:      "http://hub.session-system.svc.cluster.local:8090/internal/archive",
		AuthSecretRef: &v1alpha1.SecretRef{Name: "sink-secret"},
	}
	if _, err := Render(dep, tc, gatedOpts()); err != nil {
		t.Fatalf("gated in-cluster credentialed endpoints must render: %v", err)
	}

	// The guard admits exactly what the gated NetworkPolicy opens: loopback
	// IP literals render (loopback is unrestricted by NetworkPolicy), while
	// private IP literals (e.g. a 10.0.0.5 private-VIP gateway), single-label
	// names, and host.docker.internal have NO rule under gating (the
	// 0.0.0.0/0 internet rule is replaced by the gate-only rule and the
	// namespaceSelector rules never match) and must fail loud — the broader
	// isInternalHost predicate would pass them and blackhole the dial.
	dep.Spec.Agent.SessionSink = nil
	for _, endpoint := range []string{
		"https://10.0.0.5:8443/v1", // private/RFC1918 IP literal
		"http://gwhost/v1",         // single-label name
		"http://host.docker.internal:80/v1",
		"https://gw.ns.svc.local/v1", // non-cluster service-domain spelling (no namespaceSelector rule)
	} {
		dep.Spec.Agent.Gateway.Endpoint = endpoint
		if _, err := Render(dep, tc, gatedOpts()); err == nil || !strings.Contains(err.Error(), "credential proxy") {
			t.Fatalf("gated + %q credentialed gateway must fail loudly (no NetworkPolicy path), got: %v", endpoint, err)
		}
	}
	dep.Spec.Agent.Gateway.Endpoint = "http://127.0.0.1:9000/v1"
	if _, err := Render(dep, tc, gatedOpts()); err != nil {
		t.Fatalf("gated loopback credentialed gateway must render (loopback is unrestricted): %v", err)
	}
}

// TestCredentialProxyGatedReachableTable pins the predicate the gating guard
// uses: exactly loopback IP literals and <svc>.<ns>.svc[.cluster.local] cluster
// service DNS names — nothing the broader isInternalHost would accept (see
// TestCredentialProxyGatingGuard for the Render-level behavior).
func TestCredentialProxyGatedReachableTable(t *testing.T) {
	cases := []struct {
		address string
		want    bool
	}{
		{"agent-gateway.actions-runners.svc.cluster.local", true},
		{"hub.session-system.svc", true},
		{"gw.ns.svc.cluster.local.", true},
		{"127.0.0.1", true},
		{"::1", true},
		{"10.0.0.5", false},
		{"192.168.1.10", false},
		{"gwhost", false},
		{"gw.ns.svc", true},
		{"gw.ns.svc.local", false},
		{"host.docker.internal", false},
		{"external.example", false},
	}
	for _, tc := range cases {
		if got := credentialProxyGatedReachable(tc.address); got != tc.want {
			t.Errorf("credentialProxyGatedReachable(%q) = %v, want %v", tc.address, got, tc.want)
		}
	}
}

// TestCredentialProxyRejectsQueryStrings pins the fail-loud guard for
// query strings and fragments on credentialed endpoints: the credential-proxy
// rewrite preserves only scheme, host, port, and path, so a configured query
// (Azure-style ?api-version=...) or fragment would be silently dropped and
// the upstream would 400 with no render-time signal. Tokenless endpoints
// keep their original URLs verbatim and are unaffected.
func TestCredentialProxyRejectsQueryStrings(t *testing.T) {
	for _, endpoint := range []string{
		"https://gw.example/openai?api-version=2024-12-01-preview",
		"https://gw.example/openai#fragment",
	} {
		dep, tc := sampleInputs()
		dep.Spec.Agent.Gateway.AuthSecretRef = &v1alpha1.SecretRef{Name: "gateway-secret"}
		dep.Spec.Agent.Gateway.Endpoint = endpoint
		_, err := Render(dep, tc, Options{})
		if err == nil || !strings.Contains(err.Error(), "query strings and fragments are unsupported") {
			t.Fatalf("credentialed endpoint %q must fail loudly on query/fragment, got: %v", endpoint, err)
		}

		// Same endpoint WITHOUT authSecretRef is a strict no-op: the URL is
		// untouched, so the query/fragment guard must not fire.
		dep2, tc2 := sampleInputs()
		dep2.Spec.Agent.Gateway.Endpoint = endpoint
		if _, err := Render(dep2, tc2, Options{}); err != nil {
			t.Fatalf("tokenless endpoint %q must render (query strings are only unsupported on credentialed endpoints): %v", endpoint, err)
		}
	}
}

// TestCredentialProxyRejectsEmptyHostname pins the fail-loud guard for
// endpoints whose hostname is empty even though u.Host is non-empty (e.g.
// "https://:8080/v1" parses with Host=":8080"). Rendering such an endpoint
// would produce an upstream cluster with an empty socket_address that Envoy
// rejects at bootstrap load (pod crash-loop), so the render must fail instead.
func TestCredentialProxyRejectsEmptyHostname(t *testing.T) {
	for _, endpoint := range []string{
		"https://:8080/v1",
		"http://:8080/v1",
		"http://:443",
	} {
		dep, tc := sampleInputs()
		dep.Spec.Agent.Gateway.AuthSecretRef = &v1alpha1.SecretRef{Name: "gateway-secret"}
		dep.Spec.Agent.Gateway.Endpoint = endpoint
		_, err := Render(dep, tc, Options{})
		if err == nil || !strings.Contains(err.Error(), "empty or unparseable") {
			t.Fatalf("credentialed endpoint %q must fail loudly on empty hostname, got: %v", endpoint, err)
		}
	}
}

// TestCredentialProxyRejectsUserinfo pins the fail-loud guard for userinfo on
// credentialed endpoints: u.Host/u.Hostname() exclude user:pass, so the
// configured credentials would be silently dropped (only the authSecretRef
// bearer is sent) with no render-time signal. Tokenless endpoints keep their
// original URLs verbatim and are unaffected.
func TestCredentialProxyRejectsUserinfo(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.Gateway.AuthSecretRef = &v1alpha1.SecretRef{Name: "gateway-secret"}
	dep.Spec.Agent.Gateway.Endpoint = "https://user:s3cr3t@gw.example/v1"
	_, err := Render(dep, tc, Options{})
	if err == nil || !strings.Contains(err.Error(), "userinfo in endpoint URLs is unsupported") {
		t.Fatalf("credentialed endpoint with userinfo must fail loudly, got: %v", err)
	}
	// The error must not echo the configured password: it surfaces in CR
	// status conditions (updateStatus "RenderFailed") and controller logs.
	if strings.Contains(err.Error(), "s3cr3t") {
		t.Fatalf("userinfo rejection error must not interpolate the raw password, got: %v", err)
	}

	// Same endpoint WITHOUT authSecretRef is a strict no-op: the URL is
	// untouched, so the userinfo guard must not fire.
	dep2, tc2 := sampleInputs()
	dep2.Spec.Agent.Gateway.Endpoint = "https://user:s3cr3t@gw.example/v1"
	if _, err := Render(dep2, tc2, Options{}); err != nil {
		t.Fatalf("tokenless endpoint with userinfo must render (userinfo is only unsupported on credentialed endpoints): %v", err)
	}
}

// TestCredentialProxyRenderErrorsRedactEndpoint pins that no branch of
// resolveCredentialedEndpoints echoes the raw configured endpoint (userinfo
// included) in its error message: render errors propagate to the
// AgenticRunnerDeployment's RenderFailed status condition and controller
// logs, so configured credentials must never appear verbatim. Every case
// below carries a user:s3cr3t component and a secret sentinel ("s3cr3t") that
// must be absent from the error text. Each endpoint passes API-level
// validateURL (valid http(s) scheme, non-empty host) so it reaches
// resolveCredentialedEndpoints.
func TestCredentialProxyRenderErrorsRedactEndpoint(t *testing.T) {
	for _, endpoint := range []string{
		"https://user:s3cr3t@gw.example/v1?subscription-key=s3cr3t", // query string + userinfo
		"https://gw.example/v1?subscription-key=s3cr3t",             // query string secret only
		"https://user:s3cr3t@gw.example/v1#s3cr3t",                  // fragment + userinfo
		"https://gw.example/v1#s3cr3t",                              // fragment secret only
		"https://user:s3cr3t@gw.example:99999/v1?key=s3cr3t",        // invalid port + query
		"https://user:s3cr3t@gw.example/v1",                         // userinfo rejection
	} {
		dep, tc := sampleInputs()
		dep.Spec.Agent.Gateway.AuthSecretRef = &v1alpha1.SecretRef{Name: "gateway-secret"}
		dep.Spec.Agent.Gateway.Endpoint = endpoint
		_, err := Render(dep, tc, Options{})
		if err == nil {
			t.Fatalf("credentialed endpoint %q must fail loudly", endpoint)
		}
		if strings.Contains(err.Error(), "s3cr3t") {
			t.Fatalf("render error for %q must not echo the configured password, got: %v", endpoint, err)
		}
	}
}

// TestRedactEndpoint pins the redaction helper directly: parseable URLs come
// back with the password masked (u.Redacted()); unparseable input (where
// userinfo cannot be reliably identified) is dropped entirely rather than
// echoed verbatim.
func TestRedactEndpoint(t *testing.T) {
	if got := redactEndpoint("https://user:s3cr3t@gw.example/v1"); got != "https://user:xxxxx@gw.example/v1" {
		t.Fatalf("redacted URL = %q", got)
	}
	if got := redactEndpoint("  https://user:s3cr3t@gw.example/v1  "); got != "https://user:xxxxx@gw.example/v1" {
		t.Fatalf("trimmed URL = %q", got)
	}
	if got := redactEndpoint("https://gw.example/v1?subscription-key=s3cr3t#frag-secret"); got != "https://gw.example/v1" {
		t.Fatalf("query/fragment not stripped = %q", got)
	}
	if got := redactEndpoint("https://user:pass@gw.exa mple/v1"); got != "<unparseable endpoint URL>" {
		t.Fatalf("unparseable URL = %q, must not echo credentials", got)
	}
}

// TestCredentialProxyTokenlessGolden covers (e): with no authSecretRef
// anywhere, the rendered bundle is byte-identical to the pre-change render
// (golden captured from the pre-EGR-14a code).
func TestCredentialProxyTokenlessGolden(t *testing.T) {
	golden, err := os.ReadFile(filepath.Join("testdata", "credential-proxy-zero-regression.golden.json"))
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	// Rebuild the golden's fixture inline (matches cmd/goldencapture).
	tc := &v1alpha1.AgenticRunnerToolchain{
		Metadata: v1alpha1.ObjectMeta{Name: "go-1.23"},
		Spec: v1alpha1.AgenticRunnerToolchainSpec{
			Image:           "ghcr.io/org/agentrunner-go:1.23",
			EgressAllowlist: []string{"proxy.golang.org"},
		},
	}
	dep := &v1alpha1.AgenticRunnerDeployment{
		Metadata: v1alpha1.ObjectMeta{Name: "go-reviewer", Namespace: "actions-runners"},
		Spec: v1alpha1.AgenticRunnerDeploymentSpec{
			Runner: v1alpha1.RunnerSpec{
				GitHubConfigURL:    "https://github.com/my-org/my-repo",
				GitHubConfigSecret: "arc-github-auth",
				RunnerScaleSetName: "agentic-go-review",
				MinRunners:         0,
				MaxRunners:         5,
			},
			ToolchainRef: v1alpha1.LocalRef{Name: "go-1.23"},
			Agent: v1alpha1.AgentSpec{
				Harness: "pi",
				Model:   "claude-sonnet-4-5",
				Gateway: v1alpha1.GatewaySpec{
					Endpoint: "https://agent-gateway.internal/v1",
				},
				SessionSink: &v1alpha1.SessionSinkSpec{
					Endpoint: "http://session-sink.actions-runners.svc:8080/ingest",
				},
				MCPServers: []v1alpha1.InlineMCPServerSpec{
					{
						Name: "tokenless",
						AgenticRunnerMCPServerSpec: v1alpha1.AgenticRunnerMCPServerSpec{
							URL: "http://mcp.actions-runners.svc:9000/mcp",
						},
					},
				},
			},
		},
	}
	bundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	out, err := json.MarshalIndent(bundle.Objects(), "", "  ")
	if err != nil {
		t.Fatalf("marshal bundle: %v", err)
	}
	if string(out) != string(golden) {
		t.Fatal("tokenless render diverged from the pre-EGR-14a golden (regression in byte-identical guarantee)")
	}
}
