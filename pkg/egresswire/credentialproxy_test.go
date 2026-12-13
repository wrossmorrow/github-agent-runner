package egresswire

import (
	"fmt"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// EGR-14a (issue #328, relocated into egresswire by issue #335): the
// credential-injection reverse proxy on 127.0.0.1:10001 routes each
// credentialed endpoint prefix to a per-endpoint credential_injector hop.
// The tests below pin the bootstrap-construction contract:
//
//   - the injected hop listeners, credential_injector filter config (host
//     rewrite, overwrite true, per-endpoint sds-<slug>.yaml path,
//     watched_directory), the per-credential one-resource SDS documents,
//     node block, and pinned upstream TLS in static, dynamic, and gated
//     bases;
//   - the strict no-op guarantee (byte-identical payload with no endpoints);
//   - the golden fixture of the fully injected static bootstrap and the
//     per-credential SDS DiscoveryResponses (testdata/golden).

// testCredentialProxyOptions is the deterministic credentialed-endpoint set
// used by the golden and structural tests: one https gateway (SNI
// derivation, base path /v1) and one plain-HTTP MCP endpoint (no
// transport_socket, empty-basePath prefix rewrite).
func testCredentialProxyOptions() CredentialProxyOptions {
	return CredentialProxyOptions{
		Endpoints: []CredentialProxyEndpoint{
			{
				Slug:        "gateway",
				Prefix:      "/gateway",
				BasePath:    "/v1",
				HostRewrite: "agent-gateway.actions-runners.svc.cluster.local:8443",
				TokenFile:   "gateway-token",
				Address:     "agent-gateway.actions-runners.svc.cluster.local",
				Port:        8443,
				UseTLS:      true,
			},
			{
				Slug:        "mcp-docs",
				Prefix:      "/mcp/docs",
				BasePath:    "",
				HostRewrite: "docs-mcp.platform.svc.cluster.local:8080",
				TokenFile:   "mcp-docs-token",
				Address:     "docs-mcp.platform.svc.cluster.local",
				Port:        8080,
			},
		},
	}
}

func mustInjectCredentialProxy(t *testing.T, payload string, o CredentialProxyOptions) string {
	t.Helper()
	out, err := InjectCredentialProxy(payload, o)
	if err != nil {
		t.Fatalf("InjectCredentialProxy: %v", err)
	}
	return out
}

func mustCredentialSDSDocuments(t *testing.T, o CredentialProxyOptions) map[string]string {
	t.Helper()
	docs, err := CredentialSDSDocuments(o)
	if err != nil {
		t.Fatalf("CredentialSDSDocuments: %v", err)
	}
	return docs
}

// mustCredentialSDSGoldenFile returns one per-credential SDS document by
// filename (the golden-variant seam in dynamic_test.go).
func mustCredentialSDSGoldenFile(t *testing.T, o CredentialProxyOptions, filename string) string {
	t.Helper()
	doc, ok := mustCredentialSDSDocuments(t, o)[filename]
	if !ok {
		t.Fatalf("CredentialSDSDocuments missing %s", filename)
	}
	return doc
}

func credentialBootstrapVariants(t *testing.T) []struct {
	name string
	yaml string
} {
	base := []struct {
		name    string
		payload string
	}{
		{"static", mustRenderStatic(t, StaticOptions{Domains: []string{"github.com", "api.github.com"}})},
		{"static-gate", mustRenderStatic(t, StaticOptions{Domains: []string{"github.com", "api.github.com"}, Gate: testGateOptions()})},
		{"dynamic", mustRender(t, DynamicOptions{})},
		{"dynamic-gate", mustRender(t, DynamicOptions{Gate: testGateOptions()})},
	}
	out := make([]struct {
		name string
		yaml string
	}, 0, len(base))
	for _, b := range base {
		out = append(out, struct {
			name string
			yaml string
		}{
			"credential-injection-" + b.name,
			mustInjectCredentialProxy(t, b.payload, testCredentialProxyOptions()),
		})
	}
	return out
}

// TestCredentialProxyBootstrapInjection covers the injected bootstrap
// contract: the credential_proxy listener (127.0.0.1:10001) routes to
// per-endpoint credential_injector hops with timeout 0s / idle_timeout 300s
// / host_rewrite_literal / overwrite true / watched_directory, and the
// idempotent node block.
func TestCredentialProxyBootstrapInjection(t *testing.T) {
	for _, v := range credentialBootstrapVariants(t) {
		v := v
		t.Run(v.name, func(t *testing.T) {
			var parsed map[string]any
			if err := yaml.Unmarshal([]byte(v.yaml), &parsed); err != nil {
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
				case CredentialProxyListenerName:
					proxyListener = l
				case "cred_hop_gateway":
					hopListener = l
				}
			}
			if proxyListener == nil || hopListener == nil {
				t.Fatalf("missing credential_proxy/cred_hop listeners: %v", listenerNames(listeners))
			}
			addr := proxyListener["address"].(map[string]any)["socket_address"].(map[string]any)
			if addr["address"] != "127.0.0.1" || fmt.Sprint(addr["port_value"]) != fmt.Sprint(CredentialProxyPort) {
				t.Fatalf("credential_proxy must bind 127.0.0.1:%d, got %#v", CredentialProxyPort, addr)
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
			// Issue #347: each hop watches its OWN one-resource SDS file
			// (sds-<slug>.yaml), not a shared multi-resource document.
			if sdsConfig["path"] != DefaultCredentialSDSDir+"/sds-gateway.yaml" {
				t.Fatalf("unexpected sds path: %v (want %s/sds-gateway.yaml)", sdsConfig["path"], DefaultCredentialSDSDir)
			}
			if wd := sdsConfig["watched_directory"].(map[string]any)["path"]; wd != DefaultCredentialSDSDir {
				t.Fatalf("watched_directory must be %s, got %v", DefaultCredentialSDSDir, wd)
			}
			if name := generic["credential"].(map[string]any)["name"]; name != DefaultCredentialSDSSecretPrefix+"gateway" {
				t.Fatalf("SDS credential name must be %s, got %v", DefaultCredentialSDSSecretPrefix+"gateway", name)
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
				if c := raw.(map[string]any); c["name"] == "cred_up_gateway" {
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
			if trustedCA["filename"] != DefaultCredentialUpstreamCAFile {
				t.Fatalf("upstream TLS must pin trusted_ca to the system CA bundle %s, got %#v", DefaultCredentialUpstreamCAFile, trustedCA)
			}
			// :10000 forward-proxy listener must remain intact and untouched
			// (EGR-00 / no-strip-port invariants).
			var forward bool
			for _, raw := range listeners {
				if l := raw.(map[string]any); l["name"] != CredentialProxyListenerName && l["address"] != nil {
					sa, _ := l["address"].(map[string]any)["socket_address"].(map[string]any)
					if sa != nil && fmt.Sprint(sa["port_value"]) == fmt.Sprint(DefaultEgressProxyPort) {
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

// TestInjectCredentialProxyNoOp pins the strict no-op guarantee: with no
// endpoints the payload is returned byte-identical, and the SDS documents
// map is empty (consumers must not project anything).
func TestInjectCredentialProxyNoOp(t *testing.T) {
	payload := mustRenderStatic(t, StaticOptions{Domains: []string{"github.com"}})
	out := mustInjectCredentialProxy(t, payload, CredentialProxyOptions{})
	if out != payload {
		t.Fatal("no-endpoint injection must return the payload byte-identical")
	}
	if got := mustCredentialSDSDocuments(t, CredentialProxyOptions{}); len(got) != 0 {
		t.Fatalf("no-endpoint SDS documents = %#v, want an empty map", got)
	}
}

// TestCredentialUpstreamClusterTLSShape pins the https upstream
// transport_socket directly: sni + trusted_ca for hostname endpoints (Envoy
// sets neither by default, so both must be explicit or the injected bearer
// token rides an unverified, SNI-less channel), no sni for IP-literal
// endpoints (RFC 6066 forbids IP SNIs and Envoy rejects them), SNI override
// precedence, CA-file override, and http endpoints getting no
// transport_socket at all.
func TestCredentialUpstreamClusterTLSShape(t *testing.T) {
	cases := []struct {
		name       string
		endpoint   CredentialProxyEndpoint
		wantSNI    string
		wantCAFile string
	}{
		{
			name:       "https hostname derives sni and pins trusted_ca",
			endpoint:   CredentialProxyEndpoint{Slug: "gateway", Address: "agent-gateway.internal", Port: 443, UseTLS: true},
			wantSNI:    "agent-gateway.internal",
			wantCAFile: DefaultCredentialUpstreamCAFile,
		},
		{
			name:       "https IP literal omits sni but keeps trusted_ca",
			endpoint:   CredentialProxyEndpoint{Slug: "gateway", Address: "10.0.0.5", Port: 443, UseTLS: true},
			wantSNI:    "",
			wantCAFile: DefaultCredentialUpstreamCAFile,
		},
		{
			name:       "explicit SNI override wins",
			endpoint:   CredentialProxyEndpoint{Slug: "gateway", Address: "10.0.0.5", Port: 443, UseTLS: true, SNI: "gw.example"},
			wantSNI:    "gw.example",
			wantCAFile: DefaultCredentialUpstreamCAFile,
		},
		{
			name: "http endpoint has no transport_socket",
			endpoint: CredentialProxyEndpoint{
				Slug: "gateway", Address: "hub.session-system.svc", Port: 80,
			},
		},
	}
	o := testCredentialProxyOptions()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cluster := o.credentialUpstreamCluster(tc.endpoint)
			ts, has := cluster["transport_socket"].(map[string]any)
			if !tc.endpoint.UseTLS {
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
	// CA-file override reaches the rendered cluster.
	custom := CredentialProxyOptions{UpstreamCAFile: "/custom/ca.crt"}
	cluster := custom.credentialUpstreamCluster(CredentialProxyEndpoint{Slug: "gw", Address: "gw.example", Port: 443, UseTLS: true})
	trustedCA := cluster["transport_socket"].(map[string]any)["typed_config"].(map[string]any)["common_tls_context"].(map[string]any)["validation_context"].(map[string]any)["trusted_ca"].(map[string]any)
	if trustedCA["filename"] != "/custom/ca.crt" {
		t.Fatalf("UpstreamCAFile override not honored: %#v", trustedCA)
	}
}

// TestCredentialProxyListenerDualRoutes pins the outer 127.0.0.1:10001
// listener's route shape: every credentialed endpoint gets BOTH an exact
// path route and a prefix+"/" route, so prefix-colliding endpoint names
// (e.g. mcp/docs vs mcp/docs-internal) cannot shadow each other and route
// order is irrelevant.
func TestCredentialProxyListenerDualRoutes(t *testing.T) {
	o := CredentialProxyOptions{
		Endpoints: []CredentialProxyEndpoint{
			{Slug: "mcp-docs", Prefix: "/mcp/docs"},
			{Slug: "mcp-docs-internal", Prefix: "/mcp/docs-internal"},
		},
	}
	listener := o.credentialProxyListener()
	hcm := listener["filter_chains"].([]any)[0].(map[string]any)["filters"].([]any)[0].(map[string]any)["typed_config"].(map[string]any)
	routes := hcm["route_config"].(map[string]any)["virtual_hosts"].([]any)[0].(map[string]any)["routes"].([]any)
	if len(routes) != 2*len(o.Endpoints) {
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
		"path:/mcp/docs":             "cred_hop_mcp-docs",
		"prefix:/mcp/docs/":          "cred_hop_mcp-docs",
		"path:/mcp/docs-internal":    "cred_hop_mcp-docs-internal",
		"prefix:/mcp/docs-internal/": "cred_hop_mcp-docs-internal",
	}
	for k, v := range want {
		if got := byMatch[k]; got != v {
			t.Fatalf("route %q must dispatch to %q, got %q (all: %#v)", k, v, got, byMatch)
		}
	}
}

// TestCredentialSDSSecretNameDefaults pins the SDS Secret name derivation:
// DefaultCredentialSDSSecretPrefix + slug by default, explicit SecretName
// override when set (whitespace-trimmed).
func TestCredentialSDSSecretNameDefaults(t *testing.T) {
	if got := (CredentialProxyEndpoint{Slug: "gateway"}).sdsSecretName(); got != "agentrunner-cred-gateway" {
		t.Fatalf("default SDS secret name = %q", got)
	}
	if got := (CredentialProxyEndpoint{Slug: "gateway", SecretName: "  custom  "}).sdsSecretName(); got != "custom" {
		t.Fatalf("override SDS secret name = %q", got)
	}
}

// TestCredentialSDSDocuments covers the per-credential SDS DiscoveryResponse
// builder (issue #347): one file per endpoint keyed sds-<slug>.yaml, every
// document carrying exactly one Secret resource for its own endpoint and
// referencing the projected token file inside the (overridable) SDS
// directory.
func TestCredentialSDSDocuments(t *testing.T) {
	docs := mustCredentialSDSDocuments(t, testCredentialProxyOptions())
	if len(docs) != 2 {
		t.Fatalf("expected one document per endpoint, got %d: %v", len(docs), docs)
	}
	if _, shared := docs["sds.yaml"]; shared {
		t.Fatal("the shared multi-resource sds.yaml layout must be gone (issue #347)")
	}
	gateway, ok := docs["sds-gateway.yaml"]
	if !ok {
		t.Fatalf("missing sds-gateway.yaml: %v", docs)
	}
	for _, want := range []string{
		"name: agentrunner-cred-gateway",
		"filename: " + DefaultCredentialSDSDir + "/gateway-token",
	} {
		if !strings.Contains(gateway, want) {
			t.Fatalf("sds-gateway.yaml missing %q:\n%s", want, gateway)
		}
	}
	if n := strings.Count(gateway, `tls.v3.Secret`); n != 1 {
		t.Fatalf("sds-gateway.yaml must hold exactly one Secret resource, got %d:\n%s", n, gateway)
	}
	if strings.Contains(gateway, "mcp-docs") {
		t.Fatalf("sds-gateway.yaml must not reference another endpoint:\n%s", gateway)
	}
	mcpDocs, ok := docs["sds-mcp-docs.yaml"]
	if !ok {
		t.Fatalf("missing sds-mcp-docs.yaml: %v", docs)
	}
	if !strings.Contains(mcpDocs, "name: agentrunner-cred-mcp-docs") ||
		!strings.Contains(mcpDocs, "filename: "+DefaultCredentialSDSDir+"/mcp-docs-token") {
		t.Fatalf("unexpected sds-mcp-docs.yaml:\n%s", mcpDocs)
	}
	if n := strings.Count(mcpDocs, `tls.v3.Secret`); n != 1 {
		t.Fatalf("sds-mcp-docs.yaml must hold exactly one Secret resource, got %d:\n%s", n, mcpDocs)
	}
	// Directory override reaches the projected filename.
	custom := CredentialProxyOptions{
		SDSDir: "/tmp/creds",
		Endpoints: []CredentialProxyEndpoint{
			{Slug: "gw", TokenFile: "gw-token"},
		},
	}
	got := mustCredentialSDSDocuments(t, custom)["sds-gw.yaml"]
	if !strings.Contains(got, "filename: /tmp/creds/gw-token") {
		t.Fatalf("SDSDir override not honored:\n%s", got)
	}
}

// TestCredentialSDSDocumentsRejectsDuplicateSlugs pins the duplicate-slug
// guard: two endpoints sharing a slug would collide on one ConfigMap key /
// filename, so the builder must fail loudly instead of dropping a document.
func TestCredentialSDSDocumentsRejectsDuplicateSlugs(t *testing.T) {
	o := CredentialProxyOptions{
		Endpoints: []CredentialProxyEndpoint{
			{Slug: "gw", TokenFile: "gw-token"},
			{Slug: "gw", TokenFile: "gw2-token"},
		},
	}
	if _, err := CredentialSDSDocuments(o); err == nil {
		t.Fatal("CredentialSDSDocuments must reject duplicate endpoint slugs")
	}
}

// TestCredentialSDSDocumentsRejectsUnsafeFields pins the fail-closed guard on
// the hand-composed YAML: interpolated values (SDS dir, slug-derived
// filename, Secret name, token filename) must be plain YAML scalars — a
// newline, ': ', '#', quote, or other metacharacter would corrupt the
// DiscoveryResponse instead of rendering, so the builder must error rather
// than emit it.
func TestCredentialSDSDocumentsRejectsUnsafeFields(t *testing.T) {
	valid := CredentialProxyEndpoint{Slug: "gw", TokenFile: "gw-token", Address: "gw.example.com", Port: 443}
	for _, tc := range []struct {
		name string
		opts CredentialProxyOptions
	}{
		{
			name: "token file with newline",
			opts: CredentialProxyOptions{Endpoints: []CredentialProxyEndpoint{{Slug: "gw", TokenFile: "gw\n- name: evil", Address: "gw.example.com", Port: 443}}},
		},
		{
			name: "secret name with colon-space",
			opts: CredentialProxyOptions{Endpoints: []CredentialProxyEndpoint{func() CredentialProxyEndpoint {
				ep := valid
				ep.SecretName = "agentrunner-cred: override"
				return ep
			}()}},
		},
		{
			name: "token file with hash comment",
			opts: CredentialProxyOptions{Endpoints: []CredentialProxyEndpoint{func() CredentialProxyEndpoint {
				ep := valid
				ep.TokenFile = "gw-token # injected"
				return ep
			}()}},
		},
		{
			name: "empty token file",
			opts: CredentialProxyOptions{Endpoints: []CredentialProxyEndpoint{func() CredentialProxyEndpoint {
				ep := valid
				ep.TokenFile = ""
				return ep
			}()}},
		},
		{
			name: "sds dir with quote",
			opts: CredentialProxyOptions{SDSDir: "/tmp/\"quoted\"", Endpoints: []CredentialProxyEndpoint{valid}},
		},
		{
			name: "slug with newline",
			opts: CredentialProxyOptions{Endpoints: []CredentialProxyEndpoint{{Slug: "gw\n- name: evil", TokenFile: "gw-token", Address: "gw.example.com", Port: 443}}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := CredentialSDSDocuments(tc.opts); err == nil {
				t.Fatal("CredentialSDSDocuments must reject unsafe interpolated values")
			}
		})
	}
}

func TestInjectCredentialProxyAuthSchemes(t *testing.T) {
	base, err := RenderStaticBootstrap(StaticOptions{
		Domains: []string{"api.github.com"},
	})
	if err != nil {
		t.Fatalf("RenderStaticBootstrap: %v", err)
	}

	out, err := InjectCredentialProxy(base, CredentialProxyOptions{
		Endpoints: []CredentialProxyEndpoint{
			{
				Slug:        "build-cache-basic",
				Prefix:      "/build-cache-basic",
				HostRewrite: "bazel-remote.infra.svc:8080",
				TokenFile:   "build-cache-basic-token",
				Address:     "bazel-remote.infra.svc",
				Port:        8080,
				AuthScheme:  "basic",
			},
			{
				Slug:        "build-cache-raw",
				Prefix:      "/build-cache-raw",
				HostRewrite: "bazel-remote.infra.svc:8080",
				TokenFile:   "build-cache-raw-token",
				Address:     "bazel-remote.infra.svc",
				Port:        8080,
				AuthScheme:  "raw",
			},
		},
	})
	if err != nil {
		t.Fatalf("InjectCredentialProxy: %v", err)
	}
	if !strings.Contains(out, "header_value_prefix: 'Basic '") && !strings.Contains(out, `header_value_prefix: "Basic "`) {
		t.Fatalf("expected Basic header_value_prefix in rendered bootstrap:\n%s", out)
	}

	if _, err := InjectCredentialProxy(base, CredentialProxyOptions{
		Endpoints: []CredentialProxyEndpoint{{
			Slug:        "bad",
			Prefix:      "/bad",
			HostRewrite: "example.com",
			TokenFile:   "bad-token",
			Address:     "example.com",
			Port:        443,
			AuthScheme:  "digest",
		}},
	}); err == nil {
		t.Fatal("expected unsupported authScheme to fail")
	}
}

func listenerNames(listeners []any) []string {
	var out []string
	for _, raw := range listeners {
		out = append(out, raw.(map[string]any)["name"].(string))
	}
	return out
}
