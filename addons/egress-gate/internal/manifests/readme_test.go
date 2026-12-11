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
		"envoy.filters.http.credential_injector",
		"header: Proxy-Authorization",
		`header_value_prefix: "Bearer "`,
		"secret:\n",
		"filename: /var/run/secrets/tokens/egress-gate-token",
		"watched_directory:",
		"path: /var/run/secrets/tokens",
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
	if idx := strings.Index(readme, "strip_any_host_port"); idx >= 0 {
		// Every remaining mention must be in the negative (EGR-00 invariant)
		// statement, never an affirmative requirement.
		ctx := readme[max(0, idx-200):idx]
		if !strings.Contains(ctx, "not") && !strings.Contains(ctx, "no ") {
			t.Errorf("README mentions strip_any_host_port outside the negative EGR-00 statement: %q", ctx)
		}
	}
}

var (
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
