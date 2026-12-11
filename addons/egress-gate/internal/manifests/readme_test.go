package manifests

// Contract tests pinning the egress-gate README (addons/egress-gate/README.md)
// against the ratified in-pod Envoy integration design and the actual flag
// surface of cmd/egress-gate. Issue #281: the README previously documented a
// `strip_any_host_port: true` requirement that contradicts the EGR-00
// invariant in docs/SECURITY.md, plus an invalid `file_descriptor:` credential
// injection shape. These tests keep the docs from drifting back.

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

const readmePath = "../../README.md"

func readReadme(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(readmePath)
	if err != nil {
		t.Fatalf("read README: %v", err)
	}
	return string(data)
}

// TestReadmeDownstreamIntegrationShape pins the ratified three-hop
// composition and the stock credential_injector config, and rejects the
// stale constructs from the pre-#281 README.
func TestReadmeDownstreamIntegrationShape(t *testing.T) {
	readme := readReadme(t)

	// Ratified three-hop chain: outer listener -> tls_inspect -> egress_gate_hop
	// -> egress_gate cluster, with the projected token mounted only in envoy.
	for _, want := range []string{
		"three-hop chain",
		"tls_inspect_cluster",
		"server_listener_name: tls_inspect",
		"server_listener_name: egress_gate_hop",
		"envoy.filters.listener.tls_inspector",
		`transport_protocol: "tls"`,
		// Hop 2 must originate an HTTP CONNECT toward hop 3 (TcpProxy
		// tunneling_config), or raw TLS bytes hit the HCM as-is.
		"tunneling_config:\n                  hostname: \"%REQUESTED_SERVER_NAME%:443\"",
		"envoy.filters.http.credential_injector",
		"header: Proxy-Authorization",
		`header_value_prefix: "Bearer "`,
		// The real v1.40 API: CredentialInjector.credential (not
		// credential_provider) carrying the generic.v3.Generic packet whose
		// credential is an SdsSecretConfig resolved via filesystem SDS.
		"credential:\n      name: envoy.http.injected_credentials.generic",
		"type.googleapis.com/envoy.extensions.http.injected_credentials.generic.v3.Generic\n",
		"sds_config:\n",
		// The credential is delivered by a composed filesystem-SDS document:
		// filesystem SDS parses the loaded file as a DiscoveryResponse, so
		// the raw projected JWT can never be the resource itself.
		"generic_secret:",
		"type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret",
		"filename: /var/run/secrets/tokens/egress-gate-token",
		// The SdsSecretConfig resolves the secret by name through the
		// filesystem-SDS subscription (path_config_source loads sds.yaml;
		// watched_directory re-triggers delivery on kubelet's symlink swap).
		"name: egress-gate-token\n",
		"watched_directory:",
		"path: /var/run/secrets/tokens",
		// Hop 3 must proxy the CONNECT end-to-end to egress-gate (no
		// connect_config, which would strip it) with CONNECT upgrades on.
		"upgrade_configs:\n                              - upgrade_type: CONNECT\n",
		"audience: agentrunner-egress-gate",
		"http2_protocol_options",
		"UpstreamTlsContext",
		"docs/SECURITY.md",
		// Config must be validated against the rendered Envoy image.
		"envoyproxy/envoy:v1.40-latest",
		"envoy --mode validate",
	} {
		if !strings.Contains(readme, want) {
			t.Errorf("README missing ratified integration detail %q", want)
		}
	}

	// Fabricated / non-existent Envoy API from the pre-fix README must stay
	// out (none of these types or fields exist in any Envoy release, so
	// `envoy --mode validate` would reject the documented config).
	for _, stale := range []string{
		"credential_provider:",
		"GenericInjectedCredentials",
		"GenericSecretConfig",
		"secret_provider:",
		// connect_config on the egress_gate_hop route would terminate the
		// CONNECT at hop 3 instead of proxying it to egress-gate. It is only
		// valid on hops whose upstream cannot speak CONNECT (e.g. the hop-1
		// route to tls_inspect_cluster), so allow at most one occurrence.
	} {
		if strings.Contains(readme, stale) {
			t.Errorf("README documents non-existent Envoy API %q", stale)
		}
	}
	if n := strings.Count(readme, "connect_config: {}"); n > 1 {
		t.Errorf("README has %d connect_config hops; only the hop-1 (tls_inspect) route may use connect_config", n)
	}

	// Every sds_config block must use the only valid filesystem-SDS
	// subscription shape (v1.40 config_source.proto):
	//   path_config_source:
	//     path: <absolute path to the composed sds.yaml>
	//     watched_directory: { path: <projection directory> }
	// PathConfigSource.path is required (min_len: 1) and is the file
	// actually loaded; watched_directory is only the reload trigger. Pointing
	// path at the raw projected JWT is invalid — the bare JWT is not a
	// DiscoveryResponse and the credential_injector (default
	// allow_request_without_credential: false) would 401 every CONNECT.
	// Putting watched_directory directly on sds_config is likewise invalid:
	// ConfigSource has no such field.
	blocks := sdsConfigBlockRE.FindAllStringSubmatch(readme, -1)
	if len(blocks) == 0 {
		t.Error("README has no sds_config blocks to check")
	}
	for _, m := range blocks {
		block := m[1]
		if !strings.Contains(block, "path_config_source:") {
			t.Error("README sds_config does not use path_config_source (watched_directory is not a ConfigSource field)")
		}
		if !strings.Contains(block, "path: /var/run/secrets/tokens/sds.yaml") {
			t.Error("README sds_config does not load the composed sds.yaml (PathConfigSource.path is required)")
		}
		if strings.Contains(block, "path: /var/run/secrets/tokens/egress-gate-token") {
			t.Error("README points filesystem SDS at the raw projected JWT (not a DiscoveryResponse)")
		}
	}

	// Stale/invalid constructs from the pre-#281 README must stay out:
	// - the made-up file_descriptor: credentials-file field
	// - the "keep strip_any_host_port: true" contradiction of EGR-00
	// - the single-hop tunneling_config route straight to egress-gate
	if strings.Contains(readme, "file_descriptor:") {
		t.Error("README must not document the invalid file_descriptor: credential config")
	}
	if strings.Contains(readme, "strip_any_host_port: true") ||
		strings.Contains(readme, "strip_matching_host_port: true") {
		t.Error("README must not require strip_any_host_port/strip_matching_host_port (EGR-00 invariant)")
	}
	if strings.Contains(readme, "strip matching") {
		t.Error("README must not require a strip_* option on the outer listener")
	}
	// Every mention of strip_any_host_port must be in the negative (EGR-00
	// invariant) statement, never an affirmative requirement. Iterate over
	// ALL occurrences: strings.Index would only check the first one.
	rest := readme
	for {
		idx := strings.Index(rest, "strip_any_host_port")
		if idx < 0 {
			break
		}
		ctx := rest[max(0, idx-200):idx]
		if !strings.Contains(ctx, "not") && !strings.Contains(ctx, "no ") {
			t.Errorf("README mentions strip_any_host_port outside the negative EGR-00 statement: %q", ctx)
		}
		rest = rest[idx+len("strip_any_host_port"):]
	}
}

var (
	// Captures an `sds_config:` line plus its indented block body, up to the
	// first line that dedents back to (or below) the sds_config indentation.
	sdsConfigBlockRE = regexp.MustCompile(`sds_config:\n((?:[ \t]+.*\n)+)`)

	rootFlagRE    = regexp.MustCompile(`flag\.(?:String|Int|Bool|Duration)\("([a-z-]+)"`)
	genCertFlagRE = regexp.MustCompile(`fs\.(?:String|Int|Bool|Duration)\("([a-z-]+)"`)
)

// TestReadmeFlagTableMatchesMain pins the README configuration tables against
// the flags actually defined in cmd/egress-gate/main.go, so the docs cannot
// drift from the binary's flag surface.
func TestReadmeFlagTableMatchesMain(t *testing.T) {
	data, err := os.ReadFile("../../cmd/egress-gate/main.go")
	if err != nil {
		t.Fatalf("read cmd/egress-gate/main.go: %v", err)
	}
	src := string(data)
	readme := readReadme(t)

	check := func(kind string, re *regexp.Regexp) {
		matches := re.FindAllStringSubmatch(src, -1)
		if len(matches) == 0 {
			t.Fatalf("no %s flags found in main.go (pattern broken?)", kind)
		}
		for _, m := range matches {
			name := m[1]
			if !strings.Contains(readme, "`--"+name+"`") {
				t.Errorf("README flag table is missing --%s defined in main.go", name)
			}
		}
	}
	check("server", rootFlagRE)
	check("gen-cert", genCertFlagRE)
}
