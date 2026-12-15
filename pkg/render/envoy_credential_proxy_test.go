package render

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/wrossmorrow/github-agent-runner/api/v1alpha1"
	"github.com/wrossmorrow/github-agent-runner/pkg/egresswire"
	sigsyaml "sigs.k8s.io/yaml"
)

// EGR-14a (issue #328): Gateway, SessionSink, and MCP bearer tokens move out
// of the agent container into the envoy credential_injector behind the
// 127.0.0.1:10001 reverse-proxy listener. The tests below pin:
//
//   - (a) no token env vars on `agent` for gateway/sessionSink/MCP,
//   - (b) the credential volume mounts read-only on `envoy` ONLY, with the
//     same-directory token/sds-<slug>.yaml rotation invariant,
//   - (c) config.json rewrites ONLY credentialed endpoints (base-path table),
//   - (d) zero-regression byte-identical output when no endpoint carries an
//     authSecretRef (golden rendered pre-change),
//   - the fail-loud gating guard for credentialed endpoints with no
//     NetworkPolicy path under egress gating, and
//   - the fail-loud query-string/fragment rejection on credentialed
//     endpoints (the proxy rewrite would silently drop them).
//
// TestCredentialSDSOneResourcePerCredential is the issue #347 invariant
// test: across the rendered bootstrap ConfigMap every sds-<slug>.yaml
// document holds exactly one tls.v3.Secret resource and every hop's
// credential_injector watches only its own file.
//
// The bootstrap-construction assertions (d in the pre-#335 layout: hop
// listeners, credential_injector filter config, SDS documents, pinned
// upstream TLS) live in pkg/egresswire since issue #335 moved that code
// into the egresswire module (credentialproxy_test.go).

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
// plus the multi-item ConfigMapProjection of the per-credential SDS
// documents (issue #347), and the token files live in the same directory as
// the sds-<slug>.yaml documents (same-directory rotation invariant).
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
	// plus one ConfigMapProjection item per per-credential SDS document
	// (sds-<slug>.yaml, issue #347), all under one projected volume.
	vol := credVolume(rs, credentialVolumeName)
	if vol == nil {
		t.Fatal("pod missing the egress-creds projected volume")
	}
	proj := vol["projected"].(K8sObject)
	if proj["defaultMode"] != 0o444 {
		t.Fatalf("projected.defaultMode = %v, want 0444 (envoy runs as uid 101)", proj["defaultMode"])
	}
	sources := proj["sources"].([]K8sObject)
	if len(sources) != 3 {
		t.Fatalf("expected 2 secret sources + 1 configMap source, got %d: %#v", len(sources), sources)
	}
	gotGateway := sources[0]["secret"].(K8sObject)
	if gotGateway["name"] != "gateway-secret" {
		t.Fatalf("unexpected first secret source: %#v", gotGateway)
	}
	items := gotGateway["items"].([]K8sObject)
	if items[0]["key"] != "api-key" || items[0]["path"] != "gateway-token" {
		t.Fatalf("unexpected gateway secret projection: %#v", gotGateway)
	}
	if _, has := gotGateway["defaultMode"]; has {
		t.Fatalf("SecretProjection must not carry defaultMode (invalid core/v1 field; set on projected): %#v", gotGateway)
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
	if len(cmItems) != 2 {
		t.Fatalf("expected one configMap item per SDS document (issue #347), got %d: %#v", len(cmItems), cmItems)
	}
	wantItems := map[string]bool{
		"sds-gateway.yaml":           true,
		"sds-mcp-internal-docs.yaml": true,
	}
	for _, item := range cmItems {
		if item["key"] != item["path"] || !wantItems[item["key"].(string)] {
			t.Fatalf("unexpected sds configMap item (key must equal path sds-<slug>.yaml): %#v", item)
		}
		delete(wantItems, item["key"].(string))
	}
	if len(wantItems) != 0 {
		t.Fatalf("configMap projection missing items %v", wantItems)
	}

	// Same-directory rotation invariant: each per-credential SDS document
	// references its own token file inside the same watched directory.
	bootstrapData := bundle.EnvoyBootstrapConfigMap["data"].(map[string]string)
	for filename, want := range map[string]string{
		"sds-gateway.yaml":           "filename: " + credentialSDSDir + "/gateway-token",
		"sds-mcp-internal-docs.yaml": "filename: " + credentialSDSDir + "/mcp-internal-docs-token",
	} {
		doc, ok := bootstrapData[filename]
		if !ok {
			t.Fatalf("bootstrap ConfigMap missing per-credential key %q (data keys: %v)", filename, bootstrapKeys(t, bootstrapData))
		}
		if !strings.Contains(doc, want) {
			t.Fatalf("%s missing %q:\n%s", filename, want, doc)
		}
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
				if _, ok := bundle.EnvoyBootstrapConfigMap["data"].(map[string]string)["sds.yaml"]; ok {
					t.Fatal("tokenless render must not add a shared sds.yaml key")
				}
				for key := range bundle.EnvoyBootstrapConfigMap["data"].(map[string]string) {
					if strings.HasPrefix(key, "sds-") || key == "credential-sds.yaml" {
						t.Fatalf("tokenless render must not add credential SDS key %q", key)
					}
				}
			}
		})
	}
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

// bootstrapKeys returns the sorted ConfigMap data keys (stable failure output).
func bootstrapKeys(t *testing.T, data map[string]string) []string {
	t.Helper()
	keys := make([]string, 0, len(data))
	for k := range data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// TestCredentialSDSOneResourcePerCredential is the issue #347 invariant test
// (no envoy required): render a deployment with multiple credentialed
// endpoints (gateway + sessionSink + an MCP) and assert over the rendered
// bootstrap ConfigMap that
//
//   - (a) exactly one sds-<slug>.yaml key exists per credential, and no
//     shared sds.yaml / credential-sds.yaml key is emitted;
//   - (b) every SDS document parses to exactly one tls.v3.Secret resource
//     whose name is the endpoint's SDS secret name;
//   - (c) every hop's credential_injector
//     path_config_source.path points at its OWN sds-<slug>.yaml file.
//
// The single-shared-multi-resource-file layout made per-hop secret lookup
// unreliable in the live pod (v0.5.0 session-sink 401s); these invariants
// pin the one-resource-per-file replacement.
func TestCredentialSDSOneResourcePerCredential(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.Gateway.AuthSecretRef = &v1alpha1.SecretRef{Name: "gateway-secret"}
	dep.Spec.Agent.Gateway.Endpoint = "https://agent-gateway.actions-runners.svc.cluster.local:8443/v1"
	dep.Spec.Agent.SessionSink = &v1alpha1.SessionSinkSpec{
		Endpoint:      "http://hub.session-system.svc.cluster.local:8090/internal/archive",
		AuthSecretRef: &v1alpha1.SecretRef{Name: "sink-secret"},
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
	bundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	data := bundle.EnvoyBootstrapConfigMap["data"].(map[string]string)

	// (a) exactly one sds-<slug>.yaml key per credential; no shared key.
	for _, banned := range []string{"sds.yaml", "credential-sds.yaml"} {
		if _, ok := data[banned]; ok {
			t.Fatalf("bootstrap ConfigMap must not carry the shared %q key (issue #347; keys: %v)", banned, bootstrapKeys(t, data))
		}
	}
	sdsKeys := []string{}
	for _, k := range bootstrapKeys(t, data) {
		if strings.HasPrefix(k, "sds-") {
			sdsKeys = append(sdsKeys, k)
		}
	}
	if len(sdsKeys) != 3 {
		t.Fatalf("expected exactly 3 sds-<slug>.yaml keys (gateway, session-sink, one MCP), got %v", sdsKeys)
	}

	// (b) every SDS document is one tls.v3.Secret resource for its own
	// endpoint, and (a) exact per-slug key coverage.
	for _, slug := range []string{"gateway", "session-sink", "mcp-internal-docs"} {
		filename := "sds-" + slug + ".yaml"
		raw, ok := data[filename]
		if !ok {
			t.Fatalf("bootstrap ConfigMap missing %s (keys: %v)", filename, bootstrapKeys(t, data))
		}
		var doc struct {
			Resources []struct {
				Type          string `json:"@type"`
				Name          string `json:"name"`
				GenericSecret struct {
					Secret struct {
						Filename string `json:"filename"`
					} `json:"secret"`
				} `json:"generic_secret"`
			} `json:"resources"`
		}
		if err := sigsyaml.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatalf("%s does not parse as an SDS DiscoveryResponse: %v", filename, err)
		}
		if len(doc.Resources) != 1 {
			t.Fatalf("%s must hold exactly one resource (issue #347), got %d:\n%s", filename, len(doc.Resources), raw)
		}
		res := doc.Resources[0]
		if res.Type != "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret" {
			t.Fatalf("%s resource must be a tls.v3.Secret, got %q", filename, res.Type)
		}
		if want := egresswire.DefaultCredentialSDSSecretPrefix + slug; res.Name != want {
			t.Fatalf("%s resource name = %q, want %q", filename, res.Name, want)
		}
		if want := credentialSDSDir + "/" + slug + "-token"; res.GenericSecret.Secret.Filename != want {
			t.Fatalf("%s token filename = %q, want %q", filename, res.GenericSecret.Secret.Filename, want)
		}
	}

	// (c) every hop's credential_injector watches its OWN file.
	var boot map[string]any
	if err := sigsyaml.Unmarshal([]byte(data["envoy.yaml"]), &boot); err != nil {
		t.Fatalf("unmarshal rendered bootstrap: %v", err)
	}
	statics := boot["static_resources"].(map[string]any)
	for _, slug := range []string{"gateway", "session-sink", "mcp-internal-docs"} {
		var hop map[string]any
		for _, raw := range statics["listeners"].([]any) {
			if l := raw.(map[string]any); l["name"] == "cred_hop_"+slug {
				hop = l
			}
		}
		if hop == nil {
			t.Fatalf("missing cred_hop_%s listener", slug)
		}
		hcm := hop["filter_chains"].([]any)[0].(map[string]any)["filters"].([]any)[0].(map[string]any)["typed_config"].(map[string]any)
		filters := hcm["http_filters"].([]any)
		if filters[0].(map[string]any)["name"] != "envoy.filters.http.credential_injector" {
			t.Fatalf("cred_hop_%s filter[0] must be credential_injector, got %#v", slug, filters[0])
		}
		generic := filters[0].(map[string]any)["typed_config"].(map[string]any)["credential"].(map[string]any)["typed_config"].(map[string]any)
		sdsPath := generic["credential"].(map[string]any)["sds_config"].(map[string]any)["path_config_source"].(map[string]any)["path"]
		want := fmt.Sprintf("%s/sds-%s.yaml", credentialSDSDir, slug)
		if sdsPath != want {
			t.Fatalf("cred_hop_%s SDS path = %v, want its own file %q (issue #347)", slug, sdsPath, want)
		}
		if wd := generic["credential"].(map[string]any)["sds_config"].(map[string]any)["path_config_source"].(map[string]any)["watched_directory"].(map[string]any)["path"]; wd != credentialSDSDir {
			t.Fatalf("cred_hop_%s watched_directory = %v, want the shared %s", slug, wd, credentialSDSDir)
		}
	}
}

// TestCredentialProxyProjectedToken is the issue #381 invariant test:
// projectedToken endpoints (gateway, sessionSink, inline MCP) ride the same
// :10001 credential proxy as authSecretRef endpoints, but the egress-creds
// projected volume carries kubelet serviceAccountToken sources instead of
// SecretProjections — still envoy-only, still in the shared SDS directory
// (same-directory rotation invariant), still 0444, with expirationSeconds
// defaulting 0 -> 3600.
func TestCredentialProxyProjectedToken(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.Gateway.Endpoint = "https://agent-gateway.actions-runners.svc.cluster.local:8443/v1"
	dep.Spec.Agent.Gateway.ProjectedToken = &v1alpha1.ProjectedTokenSpec{Audience: "agent-gateway"}
	dep.Spec.Agent.SessionSink = &v1alpha1.SessionSinkSpec{
		Endpoint:       "http://hub.session-system.svc.cluster.local:8090/internal/archive",
		ProjectedToken: &v1alpha1.ProjectedTokenSpec{Audience: "session-sink", ExpirationSeconds: 7200},
	}
	dep.Spec.Agent.MCPServers = []v1alpha1.InlineMCPServerSpec{
		{
			Name: "internal-docs",
			AgenticRunnerMCPServerSpec: v1alpha1.AgenticRunnerMCPServerSpec{
				URL:            "http://docs-mcp.platform.svc.cluster.local:8080/mcp",
				ProjectedToken: &v1alpha1.ProjectedTokenSpec{Audience: "docs-mcp"},
			},
		},
	}

	bundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	rs := bundle.AutoscalingRunnerSet

	// (a) Envoy-only mount: envoy carries the read-only egress-creds mount;
	// agent, runner, and github-auth never do.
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
				t.Fatalf("%s container must never mount the credential volume (projected tokens included)", other)
			}
		}
	}

	// (b) Volume sources: one serviceAccountToken source per projected
	// endpoint (audience, expirationSeconds with 0 -> 3600 defaulting, path
	// <slug>-token, mode 0444) plus the ConfigMapProjection of the SDS
	// documents; NO SecretProjection anywhere.
	vol := credVolume(rs, credentialVolumeName)
	if vol == nil {
		t.Fatal("pod missing the egress-creds projected volume")
	}
	sources := vol["projected"].(K8sObject)["sources"].([]K8sObject)
	if len(sources) != 4 {
		t.Fatalf("expected 3 serviceAccountToken sources + 1 configMap source, got %d: %#v", len(sources), sources)
	}
	wantSAToken := map[string]struct {
		audience string
		expiry   int64
		path     string
	}{
		"gateway-token":           {"agent-gateway", 3600, "gateway-token"},
		"session-sink-token":      {"session-sink", 7200, "session-sink-token"},
		"mcp-internal-docs-token": {"docs-mcp", 3600, "mcp-internal-docs-token"},
	}
	if vol["projected"].(K8sObject)["defaultMode"] != 0o444 {
		t.Fatalf("projected.defaultMode = %v, want 0444 (envoy runs as uid 101)", vol["projected"].(K8sObject)["defaultMode"])
	}
	for _, src := range sources[:3] {
		sat, ok := src["serviceAccountToken"].(K8sObject)
		if !ok {
			t.Fatalf("projectedToken endpoints must render serviceAccountToken sources, got %#v (secret sources must be absent)", src)
		}
		path, _ := sat["path"].(string)
		want, ok := wantSAToken[path]
		if !ok {
			t.Fatalf("unexpected serviceAccountToken path %q in %#v", path, sat)
		}
		if sat["audience"] != want.audience {
			t.Fatalf("serviceAccountToken %s audience = %v, want %q", path, sat["audience"], want.audience)
		}
		var expiryGot int64
		switch v := sat["expirationSeconds"].(type) {
		case int32:
			expiryGot = int64(v)
		case int64:
			expiryGot = v
		}
		if expiryGot != want.expiry {
			t.Fatalf("serviceAccountToken %s expirationSeconds = %v, want %d (0 defaults to 3600)", path, sat["expirationSeconds"], want.expiry)
		}
		if _, has := sat["defaultMode"]; has {
			t.Fatalf("serviceAccountToken %s must not carry defaultMode (invalid core/v1 field; set on projected): %#v", path, sat)
		}
		delete(wantSAToken, path)
	}
	if len(wantSAToken) != 0 {
		t.Fatalf("missing serviceAccountToken sources %v", wantSAToken)
	}
	cmSrc := sources[3]["configMap"].(K8sObject)
	cmItems := cmSrc["items"].([]K8sObject)
	if len(cmItems) != 3 {
		t.Fatalf("expected one configMap item per SDS document, got %d: %#v", len(cmItems), cmItems)
	}

	// (c) Same-directory rotation invariant: every sds-<slug>.yaml
	// DiscoveryResponse references its projected token file in the shared
	// directory.
	data := bundle.EnvoyBootstrapConfigMap["data"].(map[string]string)
	for _, slug := range []string{"gateway", "session-sink", "mcp-internal-docs"} {
		doc, ok := data["sds-"+slug+".yaml"]
		if !ok {
			t.Fatalf("bootstrap ConfigMap missing sds-%s.yaml (keys: %v)", slug, bootstrapKeys(t, data))
		}
		if want := "filename: " + credentialSDSDir + "/" + slug + "-token"; !strings.Contains(doc, want) {
			t.Fatalf("sds-%s.yaml missing %q:\n%s", slug, want, doc)
		}
	}

	// (d) config.json rewrites like authSecretRef endpoints: base paths
	// preserved, no token env vars on agent.
	var rtCfg AgentRuntimeConfig
	if err := json.Unmarshal([]byte(bundle.AgentConfigMap["data"].(map[string]string)["config.json"]), &rtCfg); err != nil {
		t.Fatalf("unmarshal config.json: %v", err)
	}
	if rtCfg.GatewayEndpoint != "http://127.0.0.1:10001/gateway/v1" {
		t.Fatalf("gatewayEndpoint = %q, want the loopback credential-proxy URL", rtCfg.GatewayEndpoint)
	}
	if rtCfg.SessionSinkEndpoint != "http://127.0.0.1:10001/session-sink/internal/archive" {
		t.Fatalf("sessionSinkEndpoint = %q, want the loopback credential-proxy URL", rtCfg.SessionSinkEndpoint)
	}
	for _, mcp := range rtCfg.MCPServers {
		if mcp.Name == "internal-docs" && mcp.URL != "http://127.0.0.1:10001/mcp/internal-docs/mcp" {
			t.Fatalf("mcp internal-docs URL = %q, want the loopback credential-proxy URL", mcp.URL)
		}
	}
	agent := credContainer(t, rs, "agent")
	for _, n := range credEnvNames(agent) {
		if strings.HasPrefix(n, "AGENTRUNNER_MCP_TOKEN_") || n == "AGENT_GATEWAY_TOKEN" || n == "SESSION_SINK_TOKEN" {
			t.Fatalf("projectedToken render must not place token env on agent: %s", n)
		}
	}

	// (e) The gating reachability guard applies identically to projected
	// endpoints: an external projectedToken gateway hard-fails under gating.
	gatedOpts := Options{
		EgressGateAddress:     "egress-gate.egress-gate.svc:8443",
		EgressGateCAConfigMap: "egress-gate-ca",
		EgressGateDNSServers:  []string{"10.96.0.10"},
	}
	dep.Spec.Agent.Gateway.Endpoint = "https://agent-gateway.external.example/v1"
	if _, err := Render(dep, tc, gatedOpts); err == nil || !strings.Contains(err.Error(), "credential proxy") {
		t.Fatalf("gated + external projectedToken gateway must fail loudly, got: %v", err)
	}
}

// TestCredentialProxyProjectedTokenStrictNoOp pins the strict no-op property:
// with projectedToken absent everywhere, an authSecretRef render is
// byte-identical to the Secret-only shape and a tokenless render adds no
// serviceAccountToken source (covered by the tokenless golden above; this
// test pins that an authSecretRef render produces no serviceAccountToken
// source at all).
func TestCredentialProxyProjectedTokenStrictNoOp(t *testing.T) {
	dep, tc := sampleInputs()
	dep.Spec.Agent.Gateway.AuthSecretRef = &v1alpha1.SecretRef{Name: "gateway-secret"}
	dep.Spec.Agent.Gateway.Endpoint = "https://agent-gateway.actions-runners.svc.cluster.local:8443/v1"
	bundle, err := Render(dep, tc, Options{})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	vol := credVolume(bundle.AutoscalingRunnerSet, credentialVolumeName)
	if vol == nil {
		t.Fatal("pod missing the egress-creds projected volume")
	}
	for _, src := range vol["projected"].(K8sObject)["sources"].([]K8sObject) {
		if _, ok := src["serviceAccountToken"]; ok {
			t.Fatalf("authSecretRef-only render must not emit serviceAccountToken sources: %#v", src)
		}
	}
}
