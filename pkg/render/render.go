// Package render compiles AgenticRunnerDeployment and AgenticRunnerToolchain
// resources into ARC v2 AutoscalingRunnerSet, ConfigMap, and NetworkPolicy
// Kubernetes manifests.
package render

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"

	"github.com/wrossmorrow/github-agent-runner/api/v1alpha1"
	"github.com/wrossmorrow/github-agent-runner/pkg/egresswire"
	"sigs.k8s.io/yaml"
)

const (
	DefaultRunnerImage            = "ghcr.io/actions/actions-runner:latest"
	DefaultGitHubAuthImage        = "ghcr.io/agentrunner/github-auth:latest"
	DefaultImagePullPolicy        = "IfNotPresent"
	DefaultARCVersion             = "0.15.1"
	DefaultARCControllerNamespace = "arc-systems"
	DefaultARCControllerSA        = "arc-gha-rs-controller"
	DefaultAgentRunnerPort        = 8788
	// DefaultGHBrokerPort is the loopback port the in-pod gh-broker
	// (cmd/gh-broker) listens on in the github-auth sidecar
	// (GH_BROKER_ADDR default). Broker-on renders point the agent at
	// http://127.0.0.1:<DefaultGHBrokerPort> via AGENTRUNNER_GH_BROKER_URL;
	// plain HTTP on loopback is deliberate (issue #352 decision record in
	// docs/SECURITY.md): the pod netns is the trust boundary, so no TLS and
	// no privileged port are involved.
	DefaultGHBrokerPort         = 8585
	DefaultEgressProxyPort      = 10000
	DefaultEgressProctorAddress = "agentrunner-envoyegress.agentrunner-egress.svc.cluster.local:8443"
	// DefaultEgressProctorCAConfigMap is the ConfigMap name (in each runner
	// namespace) holding the proctor TLS CA bundle (ca.crt): the name
	// agentrunner-envoyegress v0.2.0 distributes per caller namespace
	// (deploy/install-proctor.sh TLS_DISTRIBUTION_NAMESPACES or a
	// trust-manager Bundle).
	DefaultEgressProctorCAConfigMap = "proctor-ca"
	// DefaultEgressProctorTokenAudience is the projected ServiceAccount token
	// audience the decision-point presents for proctor TokenReview auth
	// (agentrunner-envoyegress v0.2.0; matches the proctor's --auth-audience
	// default).
	DefaultEgressProctorTokenAudience = "agentrunner-egress-proctor"
	DefaultEnvoyImage                 = "envoyproxy/envoy:v1.40-latest"
	DefaultDecisionPointImage         = "ghcr.io/wrossmorrow/agentrunner-egress-decision-point:latest"
	SharedWorkPath                    = "/home/runner/_work"
	SharedCachePath                   = SharedWorkPath + "/_cache"
	SharedFSGroup                     = 1001

	// egressGrantAPIGroup is the API group of the EgressGrant CRD the
	// decision-point watches in its own namespace.
	egressGrantAPIGroup = "agentrunner.wrossmorrow.org"

	// gkeNodeLocalDNSCacheCIDR is GKE's NodeLocal DNSCache link-local address,
	// allowed alongside cluster DNS in the port-53 egress rule (EGR-02).
	gkeNodeLocalDNSCacheCIDR = "169.254.20.10/32"

	// failClosedKubernetesAPIPlaceholderCIDR is the unroutable TEST-NET-1
	// placeholder rendered for the Kubernetes-API egress rule when no
	// --kubernetes-api-egress-cidrs are configured (same convention as
	// upstream deploy/networkpolicy.yaml): in strict mode an unconfigured
	// cluster denies grants instead of silently widening access.
	failClosedKubernetesAPIPlaceholderCIDR = "192.0.2.1/32"

	// envoyExtProcPort is the settled ext_proc port used by the explicit
	// loopback TCP opt-out (spec.agent.egress.extProcUnixSocket: false):
	// the decision-point gRPC listener, the port envoy's ext_proc cluster
	// targets, and the port decision-point's native-sidecar startupProbe
	// gates envoy on. The default UDS transport has no ext_proc listener.
	// (Unrelated: DefaultEgressProctorAddress targets the proctor Service's
	// own :8443 — do not conflate the two.)
	envoyExtProcPort = 8443
	// decisionPointExtProcUDSPath is the pod-private Unix domain socket the
	// decision-point binds (and envoy dials via a pipe endpoint) for the
	// default dynamic-mode transport (upstream agentrunner-envoyegress
	// --extproc-unix-socket, always passed since v0.1.0+). Equal to
	// egresswire.DecisionPointExtProcUDSPath; kept local because the
	// dynamic-mode bootstrap endpoint swap (switchExtProcEndpointToSocket)
	// verifies the pipe path is gone after the swap.
	decisionPointExtProcUDSPath = "/var/run/decision-point/extproc.sock"
	// agentSidecarUID is the numeric uid/gid shared by the agent and
	// github-auth sidecars: the toolchain images' own user (`USER node`,
	// images/toolchains/Dockerfile) and the github-auth image's `minter`
	// user (images/github-auth/Dockerfile) are both UID 1000. Pinned
	// numerically because kubelet rejects runAsNonRoot: true when the image
	// declares a symbolic USER (EGR-09); GID 1001 membership comes from the
	// pod-level fsGroup, keeping the shared work volume writable.
	agentSidecarUID = 1000
	// runnerContainerUID is the stock ARC runner image's own non-root user
	// (`runner`, UID 1001, matching SharedFSGroup and the runner (UID 1001)
	// note in actions/workflow-helper/save_dirty_workdir.py), pinned
	// numerically so runAsNonRoot: true is accepted (EGR-09).
	runnerContainerUID = 1001
	// envoyBootstrapListenerPort is the loopback listener port hard-coded in
	// the vendored static Envoy bootstrap (pkg/render/testdata/envoy-bootstrap.yaml,
	// 127.0.0.1:10000). Envoy-backend renders cannot honor a custom
	// EgressProxyPort: env/probes would target the custom port while envoy
	// still binds this one, so Render rejects any override.
	envoyBootstrapListenerPort = 10000
)

// strictPrivateBlockCIDRs and metadataBlockCIDRs are the posture oracle for
// the internet egress rule: the rule itself is rendered by
// egresswire.InternetEgressRule (single source of truth since issue #307),
// and the tests pin the rendered except list against these local copies so
// an upstream list edit is a visible render diff, not a silent posture
// change. See egresswire.StrictPrivateBlockCIDRs / egresswire.MetadataBlockCIDRs.

// strictPrivateBlockCIDRs are the ranges --egress-strict-private-block
// (default-on, EGR-05b) denies by absence (deny-by-absence: the egress rules
// simply exclude them, and Egress-only NetworkPolicy semantics deny anything
// not allowed). RFC1918, the full link-local range 169.254.0.0/16 (cloud
// metadata plus vCenter/ESXi hosts, router UIs, other metadata variants),
// and CGNAT 100.64.0.0/10 (RFC 6598, common EKS/GKE/Cilium pod and service
// CIDRs); the outer DNS-rebinding guardrail.
var strictPrivateBlockCIDRs = []string{
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"169.254.169.254/32", // cloud metadata IMDS (subsumed by 169.254.0.0/16, kept for intent)
	"169.254.0.0/16",     // remaining link-local ranges (vCenter/ESXi, router UIs, metadata variants)
	"100.64.0.0/10",      // CGNAT (RFC 6598): common EKS/GKE/Cilium pod and service CIDRs
}

// metadataBlockCIDRs are excluded from the internet-facing egress rule in
// every render (regardless of --egress-strict-private-block): the cloud
// metadata service (IMDS) and the common EKS Pod Identity / AWS NodeLocal
// link-local endpoints a compromised agent could reach directly, bypassing
// the Envoy proxy (EGR-04). Unlike strictPrivateBlockCIDRs this never
// conflicts with RFC1918 private endpoints.
var metadataBlockCIDRs = []string{
	"169.254.169.254/32", // EC2/GCP/Azure IMDS
	"169.254.170.2/32",   // EKS Pod Identity / AWS NodeLocal pattern
	"169.254.170.23/32",  // AWS NodeLocal DNS/pod pattern
}

// The egresswire Go module is vendored in-repo as pkg/egresswire (issue
// #333, vendored from wrossmorrow/agentrunner-envoyegress; pkg/render
// switched its import from the external module in issue #334), which keeps
// the upstream provenance of every render surface it owns.
// envoyBootstrapYAML is kept verbatim in pkg/render/testdata with a parity
// test (it remains the canonical dynamic-mode payload; its render-time
// access-log/endpoint-swap mutations stay local; the standalone copy is
// guarded against drift from the module's
// pkg/egresswire/templates/envoy-bootstrap.yaml by
// TestEnvoyBootstrapParityWithInRepoTemplate — the only difference is the
// copy's missing trailing newline). The static-mode bootstrap render and
// the gate/static bootstrap surfaces live in the pkg/egresswire Go module
// (imported since issue #306), and since issue #307 the decision-point/envoy
// sidecar, volume, server-options payload, and the internet/DNS NetworkPolicy
// rule builders come from egresswire too (DecisionPointContainer,
// EnvoyContainer, SidecarVolumes, DecisionPointServerOptionsForTCP,
// InternetEgressRule, ScopedDNSRuleWithOptions); only consumer-specific
// composition (pod selectors, ingress posture, policy metadata, gate/cluster
// -endpoint/proctor/Kubernetes-API rules) remains local, per egresswire's
// package contract.
//
//   - envoyBootstrapYAML is the Envoy bootstrap payload of upstream
//     deploy/envoy/proctor-bootstrap.yaml: a static, policy-free forward-proxy
//     bootstrap whose ext_proc cluster targets the local decision-point over
//     the pod-private Unix socket pipe endpoint (the default topology since
//     upstream v0.1.0+; the loopback TCP shape is a render-time swap for the
//     explicit extProcUnixSocket: false opt-out).

//go:embed testdata/envoy-bootstrap.yaml
var envoyBootstrapYAML string

// envoyStdoutAccessLogEntry returns the stdout JSON access_log entry the
// Envoy HttpConnectionManager emits in both egress modes (EGR-00 item 3:
// structured access logs on container stdout — no extra clusters, no
// container ports, no NetworkPolicy rules, no writable filesystem; GKE
// Autopilot ships container stdout to Cloud Logging automatically).
//
// json_format always emits a parseable JSON line: numeric substitutions
// (%RESPONSE_CODE%, %BYTES_*, %DURATION%) render as JSON numbers, string
// substitutions as quoted strings, and any missing/empty substitution (e.g.
// %DYNAMIC_METADATA(egress)% when the decision-point attached no caller
// identity) renders as an empty value rather than breaking the line.
//
// includeEgressMetadata adds the "egress" field carrying the decision-point's
// caller-identity dynamic metadata (%DYNAMIC_METADATA(egress)%) in dynamic
// mode. It is dynamic-only: the decision-point never runs in static mode, so
// the static bootstrap omits the field entirely.
func envoyStdoutAccessLogEntry(includeEgressMetadata bool) map[string]any {
	jsonFormat := map[string]any{
		"method":         "%REQ(:METHOD)%",
		"authority":      "%REQ(:AUTHORITY)%",
		"response_code":  "%RESPONSE_CODE%",
		"response_flags": "%RESPONSE_FLAGS%",
		"bytes_received": "%BYTES_RECEIVED%",
		"bytes_sent":     "%BYTES_SENT%",
		"duration":       "%DURATION%",
		"upstream_host":  "%UPSTREAM_HOST%",
	}
	if includeEgressMetadata {
		// The vendored bootstrap's ext_proc filter already accepts the `egress`
		// dynamic-metadata namespace (metadata_options.receiving_namespaces),
		// so the decision-point's caller-identity metadata survives to the log.
		jsonFormat["egress"] = "%DYNAMIC_METADATA(egress)%"
	}
	return map[string]any{
		"name": "envoy.access_loggers.stdout",
		"typed_config": map[string]any{
			"@type": "type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog",
			"log_format": map[string]any{
				"json_format": jsonFormat,
			},
		},
	}
}

// injectEnvoyAccessLog adds the stdout JSON access_log entry to every
// HttpConnectionManager of the vendored dynamic-mode Envoy bootstrap and
// re-marshals the result. The vendored testdata file stays verbatim (parity
// with upstream, guarded by TestEnvoyBootstrapParity / docs/SECURITY.md
// Pitfall #6 — changes there must land upstream first); the access_log block
// is injected at render time instead (docs/ARCHITECTURE.md, "Vendored
// configuration").
//
// Two HCMs are instrumented:
//
//   - the outer "egress" listener (the socket-bound proxy entry point), and
//   - the "sni_ext_proc" internal listener of the SNI re-check hop (upstream
//     issue #76 topology): it is the hop that evaluates the *real* TLS SNI
//     against policy, so without an access_log there its denials would never
//     appear in Envoy's stdout audit trail — only decision-point logs and the
//     outer tunnel-close event would record them.
func injectEnvoyAccessLog(payload string) (string, error) {
	var bootstrap map[string]any
	if err := yaml.Unmarshal([]byte(payload), &bootstrap); err != nil {
		return "", fmt.Errorf("unmarshal vendored envoy bootstrap for access_log injection: %w", err)
	}
	statics, ok := bootstrap["static_resources"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("vendored envoy bootstrap: static_resources missing or not a mapping")
	}
	listeners, ok := statics["listeners"].([]any)
	if !ok {
		return "", fmt.Errorf("vendored envoy bootstrap: listeners missing or not a list")
	}
	// Select the listeners to instrument by name. The vendored bootstrap
	// carries the tls_inspect/sni_ext_proc internal listeners of the SNI
	// re-check hop next to the outer egress listener; both the outer HCM and
	// the sni_ext_proc HCM need the audit entry (the tls_inspect hop is a
	// tcp_proxy with no HCM and gets no entry).
	byName := map[string]map[string]any{}
	for _, raw := range listeners {
		l, ok := raw.(map[string]any)
		if !ok {
			return "", fmt.Errorf("vendored envoy bootstrap: listener entry is not a mapping")
		}
		name, _ := l["name"].(string)
		byName[name] = l
	}
	for _, name := range []string{"egress", "sni_ext_proc"} {
		listener, ok := byName[name]
		if !ok || listener == nil {
			return "", fmt.Errorf("vendored envoy bootstrap: missing %s listener", name)
		}
		if err := injectAccessLogIntoHCM(listener, name); err != nil {
			return "", err
		}
	}
	out, err := yaml.Marshal(bootstrap)
	if err != nil {
		return "", fmt.Errorf("re-marshal vendored envoy bootstrap after access_log injection: %w", err)
	}
	return string(out), nil
}

// injectAccessLogIntoHCM attaches the stdout JSON access_log entry to the
// single HttpConnectionManager of one listener's filter chain, failing closed
// on any shape the injection does not understand.
func injectAccessLogIntoHCM(listener map[string]any, listenerName string) error {
	chains, ok := listener["filter_chains"].([]any)
	if !ok || len(chains) != 1 {
		return fmt.Errorf("vendored envoy bootstrap: %s listener: expected exactly 1 filter_chain, got %d", listenerName, len(chains))
	}
	chain, ok := chains[0].(map[string]any)
	if !ok {
		return fmt.Errorf("vendored envoy bootstrap: %s listener: filter_chain[0] is not a mapping", listenerName)
	}
	filters, ok := chain["filters"].([]any)
	if !ok || len(filters) == 0 {
		return fmt.Errorf("vendored envoy bootstrap: %s listener: filter_chain[0] has no filters", listenerName)
	}
	hcm, ok := filters[0].(map[string]any)
	if !ok {
		return fmt.Errorf("vendored envoy bootstrap: %s listener: first network filter is not a mapping", listenerName)
	}
	// Fail loudly if the first network filter is not the HCM: on a future
	// upstream re-vendor the filter order could change, and injecting into
	// the wrong filter would silently lose HCM-level HTTP audit logging.
	if name, _ := hcm["name"].(string); name != "envoy.filters.network.http_connection_manager" {
		return fmt.Errorf("vendored envoy bootstrap: %s listener: first network filter is %q, expected envoy.filters.network.http_connection_manager", listenerName, name)
	}
	typedConfig, ok := hcm["typed_config"].(map[string]any)
	if !ok {
		return fmt.Errorf("vendored envoy bootstrap: %s listener: HttpConnectionManager typed_config is not a mapping", listenerName)
	}
	// Fail closed rather than silently discarding an upstream-configured
	// log sink if a re-vendored bootstrap ever gains one.
	if _, exists := typedConfig["access_log"]; exists {
		return fmt.Errorf("vendored envoy bootstrap: %s listener: HttpConnectionManager already declares an access_log; refusing to overwrite it", listenerName)
	}
	typedConfig["access_log"] = []any{envoyStdoutAccessLogEntry(true)}
	return nil
}

// Options customizes defaults during manifest rendering.
type Options struct {
	DefaultRunnerImage          string
	DefaultGitHubAuthImage      string
	ImagePullPolicy             string
	ARCVersion                  string
	ARCControllerNamespace      string
	ARCControllerServiceAccount string
	AgentRunnerPort             int
	ClusterEgressAllowlist      []string
	MCPServers                  []*v1alpha1.AgenticRunnerMCPServer
	BuildCache                  *v1alpha1.AgenticRunnerBuildCache
	// GitHubApp is the resolved AgenticRunnerGitHubApp referenced by
	// spec.agent.githubAppRef (issue #417), following the BuildCache
	// pattern: Render enforces the name-match against the ref, runs the
	// CR's own Validate, and checks intent-vs-mode compatibility before
	// the github-auth sidecar env renders from it. The CR and the inline
	// githubApp* fields are mutually exclusive (AgentSpec.Validate), and
	// the CR path renders byte-identically to the inline fields.
	GitHubApp *v1alpha1.AgenticRunnerGitHubApp
	// DefaultEnvoyImage is the Envoy forward-proxy image used by every
	// render (static and dynamic egress modes).
	DefaultEnvoyImage string
	// DefaultDecisionPointImage is the decision-point ext_proc sidecar image
	// used when spec.agent.egress.mode=dynamic.
	DefaultDecisionPointImage string
	// EgressProxyPort is the port the Envoy forward proxy listens on
	// (Envoy egress contract port 10000). Renders must pin it: the Envoy
	// bootstrap (vendored or generated) hard-codes the loopback listener.
	EgressProxyPort int
	// EgressProctorAddress is the host:port of the central Envoy egress
	// proctor that the decision-point sidecar reports to.
	EgressProctorAddress string
	// EgressProctorCAConfigMap is the ConfigMap name (in each runner
	// namespace) carrying the proctor TLS CA bundle (ca.crt) the
	// decision-point pins when dialing the proctor over TLS
	// (agentrunner-envoyegress >= v0.2.0). Defaults to
	// DefaultEgressProctorCAConfigMap = "proctor-ca" (the name upstream
	// distributes per caller namespace).
	EgressProctorCAConfigMap string
	// EgressProctorTokenAudience is the projected ServiceAccount token
	// audience the decision-point presents for proctor TokenReview auth
	// (--auth-mode=required). Defaults to
	// DefaultEgressProctorTokenAudience = "agentrunner-egress-proctor" (the
	// proctor's --auth-audience default).
	EgressProctorTokenAudience string
	// KubernetesAPIEgressCIDRs lists CIDRs for Kubernetes API server egress
	// in envoy-backend deployments. Empty means the render (and doctor)
	// treat Kubernetes API egress as fail-closed/unroutable.
	KubernetesAPIEgressCIDRs []string
	// EgressStrictPrivateBlock controls blocking of RFC1918, link-local
	// 169.254.0.0/16 (cloud metadata included), and CGNAT 100.64.0.0/10
	// egress in all renders. Nil defaults to true: the block is default-on
	// (EGR-05b); set an explicit false only as an operator opt-out for
	// deployments whose gateway/session-sink/MCP endpoints resolve to
	// private IPs (carve those out with EgressPrivateAllowCIDRs instead of
	// disabling the whole block). Behavior changes when the block is on:
	// dynamic renders with empty KubernetesAPIEgressCIDRs emit the
	// fail-closed 192.0.2.1/32 placeholder (dynamic deployments must set the
	// API CIDRs), and a strict render with a non-cluster DNS proctor address
	// has no proctor egress path at all.
	EgressStrictPrivateBlock *bool
	// EgressPrivateAllowCIDRs lists CIDRs allowed for the internet-wide
	// :443/endpoint-port rule despite strict mode (EGR-05b escape hatch for
	// non-K8s private endpoints: private-VPC gateways, .internal hostnames
	// on NO_PROXY). Each allowed CIDR is carved out of the strict deny list
	// via CIDR splitting (allowing 10.1.0.0/16 keeps 10.0.0.0/8 excepted
	// minus 10.1.0.0/16); an allow covering a whole strict CIDR drops it
	// entirely. The metadataBlockCIDRs are never carved out (IMDS stays
	// blocked even under an over-broad allow). No-op when
	// EgressStrictPrivateBlock is explicitly false (the private ranges are
	// not blocked then anyway).
	EgressPrivateAllowCIDRs []string
	// EgressDNSAllowCIDRs lists additional CIDRs allowed for DNS egress on
	// top of the cluster DNS (kube-dns pods + the GKE NodeLocal DNSCache
	// 169.254.20.10/32 link-local address). Operators with custom upstream
	// DNS resolvers (e.g. outside the cluster on a VPC) use this to allow
	// them; empty means cluster DNS + NodeLocal only (EGR-02).
	EgressDNSAllowCIDRs []string
	// EgressGateAddress is the host:port of the cluster egress-gate Service
	// (1B-Gate / EGR-01). Empty disables egress gating (default off).
	EgressGateAddress string
	// EgressGateNamespace is the namespace hosting the egress-gate Service
	// (defaults to DefaultEgressGateNamespace = "egress-gate"). It scopes the
	// NetworkPolicy egress rule and the UpstreamTlsContext SNI; a namespace
	// embedded in a cluster-scoped EgressGateAddress (<svc>.<ns>.svc) takes
	// precedence over this value for both (see egressGateSelectorNamespace).
	EgressGateNamespace string
	// EgressGateCAConfigMap is the ConfigMap name (in each runner namespace)
	// holding the `ca.crt` bundle trusted by in-pod Envoy when dialing
	// egress-gate over TLS. Required when EgressGateAddress is non-empty.
	EgressGateCAConfigMap string
	// EgressGateAudience is the projected ServiceAccount token audience
	// requested for egress-gate TokenReview auth (defaults to
	// DefaultEgressGateAudience = "agentrunner-egress-gate").
	EgressGateAudience string
	// EgressGateDNSServers lists the cluster DNS resolver IPs pinned as
	// nameservers in the EGR-03 gated-pod dnsConfig (dnsPolicy None +
	// cluster-scoped searches). Required (non-empty, IP literals) whenever
	// egress gating is enabled: kubelet does not fall back to the node
	// resolver for dnsPolicy None, so an unpinned dnsConfig would leave the
	// pod with no resolv.conf nameserver at all. Supply the kube-dns/CoreDNS
	// Service ClusterIP and/or the GKE NodeLocal DNSCache link-local address
	// (169.254.20.10) — the same targets the EGR-02 NetworkPolicy rule scopes
	// port 53 to.
	EgressGateDNSServers []string
	// EgressSinkAddress is the host:port of the optional Envoy ALS
	// (AccessLogService) egress sink (docs/notes/future-addons.md §3.4).
	// Empty disables the sink (default off — renders stay byte-identical).
	// When set, every HCM of the rendered bootstrap streams structured
	// HTTPAccessLogEntry protobufs to the sink over h2c alongside the stdout
	// access log. Fail-open: Envoy drops ALS logs when the sink is
	// unreachable; egress is never blocked by sink health.
	EgressSinkAddress string
	// EgressSinkNamespace is the fallback namespace hosting the egress-sink
	// (defaults to DefaultEgressSinkNamespace = "egress-sink"). It scopes the
	// NetworkPolicy sink rule; a namespace embedded in a cluster-scoped
	// EgressSinkAddress (<svc>.<ns>.svc) takes precedence over this value
	// (see egressSinkSelectorNamespace, derived exactly like
	// egressGateSelectorNamespace so the rule can never disagree about where
	// the sink lives).
	EgressSinkNamespace string
	// GitHubBroker opts every render into the EGR-15b GitHub broker
	// rewiring (--gh-broker): the agent container's gh-token mount is
	// dropped, the agent is pointed at the in-pod gh-broker loopback URL
	// (AGENTRUNNER_GH_BROKER_URL), and GH_BROKER_MODE is wired into the
	// github-auth sidecar. A deployment can also opt in on its own via
	// spec.agent.githubBroker. Off by default: broker-off renders stay
	// byte-identical (gh-token stays mounted read-only into the agent).
	GitHubBroker bool
}

func (o Options) withDefaults() Options {
	if o.DefaultRunnerImage == "" {
		o.DefaultRunnerImage = DefaultRunnerImage
	}
	if o.DefaultGitHubAuthImage == "" {
		o.DefaultGitHubAuthImage = DefaultGitHubAuthImage
	}
	if o.ImagePullPolicy == "" {
		o.ImagePullPolicy = DefaultImagePullPolicy
	}
	if o.ARCVersion == "" {
		o.ARCVersion = DefaultARCVersion
	}
	if o.ARCControllerNamespace == "" {
		o.ARCControllerNamespace = DefaultARCControllerNamespace
	}
	if o.ARCControllerServiceAccount == "" {
		o.ARCControllerServiceAccount = DefaultARCControllerSA
	}
	if o.AgentRunnerPort == 0 {
		o.AgentRunnerPort = DefaultAgentRunnerPort
	}
	if o.DefaultEnvoyImage == "" {
		o.DefaultEnvoyImage = DefaultEnvoyImage
	}
	if o.DefaultDecisionPointImage == "" {
		o.DefaultDecisionPointImage = DefaultDecisionPointImage
	}
	if o.EgressProxyPort == 0 {
		o.EgressProxyPort = DefaultEgressProxyPort
	}
	if strings.TrimSpace(o.EgressProctorAddress) == "" {
		o.EgressProctorAddress = DefaultEgressProctorAddress
	}
	o.EgressProctorCAConfigMap = strings.TrimSpace(o.EgressProctorCAConfigMap)
	if o.EgressProctorCAConfigMap == "" {
		o.EgressProctorCAConfigMap = DefaultEgressProctorCAConfigMap
	}
	o.EgressProctorTokenAudience = strings.TrimSpace(o.EgressProctorTokenAudience)
	if o.EgressProctorTokenAudience == "" {
		o.EgressProctorTokenAudience = DefaultEgressProctorTokenAudience
	}
	o.EgressGateAddress = strings.TrimSpace(o.EgressGateAddress)
	if strings.TrimSpace(o.EgressGateNamespace) == "" {
		o.EgressGateNamespace = DefaultEgressGateNamespace
	}
	o.EgressGateCAConfigMap = strings.TrimSpace(o.EgressGateCAConfigMap)
	if strings.TrimSpace(o.EgressGateAudience) == "" {
		o.EgressGateAudience = DefaultEgressGateAudience
	}
	// Normalize EGR-03 cluster DNS pins: trim whitespace, drop empties.
	// Non-IP entries are rejected by the gating validation below.
	if len(o.EgressGateDNSServers) > 0 {
		servers := make([]string, 0, len(o.EgressGateDNSServers))
		for _, s := range o.EgressGateDNSServers {
			if s = strings.TrimSpace(s); s != "" {
				servers = append(servers, s)
			}
		}
		o.EgressGateDNSServers = servers
	}
	o.EgressSinkAddress = strings.TrimSpace(o.EgressSinkAddress)
	if strings.TrimSpace(o.EgressSinkNamespace) == "" {
		o.EgressSinkNamespace = DefaultEgressSinkNamespace
	}
	if o.EgressStrictPrivateBlock == nil {
		// EGR-05b: strict private block is default-on; the tri-state pointer
		// keeps "unset" (default on) distinct from an explicit opt-out false.
		on := true
		o.EgressStrictPrivateBlock = &on
	}
	if len(o.ClusterEgressAllowlist) == 0 {
		o.ClusterEgressAllowlist = []string{
			"github.com",
			"api.github.com",
			"objects.githubusercontent.com",
		}
	}
	return o
}

// K8sObject is a generic Kubernetes resource map suitable for JSON/YAML output
// and `kubectl apply`.
type K8sObject = map[string]any

// Bundle holds all Kubernetes manifests derived from one deployment + toolchain.
type Bundle struct {
	AgentConfigMap K8sObject
	// EnvoyBootstrapConfigMap is the per-deployment Envoy bootstrap payload:
	// the generated allowlist-enforcing bootstrap in static mode (default),
	// the vendored policy-free bootstrap in dynamic mode plus the injected
	// stdout JSON access_log entry (injectEnvoyAccessLog).
	EnvoyBootstrapConfigMap K8sObject
	// DecisionPointServerOptionsConfigMap, DecisionPointServiceAccount,
	// DecisionPointRole, and DecisionPointRoleBinding are set only when
	// spec.agent.egress.mode=dynamic: the decision-point server-options CM and
	// the namespace-scoped SA/Role/Binding granting the decision-point
	// get/list/watch on egressgrants.
	DecisionPointServerOptionsConfigMap K8sObject
	DecisionPointServiceAccount         K8sObject
	DecisionPointRole                   K8sObject
	DecisionPointRoleBinding            K8sObject
	ARCControllerRole                   K8sObject
	ARCControllerRoleBinding            K8sObject
	AutoscalingRunnerSet                K8sObject
	NetworkPolicy                       K8sObject
	// MCPServerNames lists the names of the MCP servers resolved into the bundle
	// (referenced AgenticRunnerMCPServer manifests plus inline spec.agent.mcpServers).
	MCPServerNames []string
	// BuildCacheName is the name of the referenced AgenticRunnerBuildCache, if any.
	BuildCacheName string
}

// Objects returns the bundle resources in recommended apply order, skipping
// resources that are not part of the render (the decision-point
// server-options CM and RBAC trio exist only in dynamic mode).
func (b *Bundle) Objects() []K8sObject {
	all := []K8sObject{
		b.AgentConfigMap,
		b.EnvoyBootstrapConfigMap,
		b.DecisionPointServerOptionsConfigMap,
		b.DecisionPointServiceAccount,
		b.DecisionPointRole,
		b.DecisionPointRoleBinding,
		b.NetworkPolicy,
		b.ARCControllerRole,
		b.ARCControllerRoleBinding,
		b.AutoscalingRunnerSet,
	}
	objects := make([]K8sObject, 0, len(all))
	for _, obj := range all {
		if obj != nil {
			objects = append(objects, obj)
		}
	}
	return objects
}

// List wraps Objects in a Kubernetes v1 List suitable for `kubectl apply -f -`.
func (b *Bundle) List() K8sObject {
	return K8sObject{
		"apiVersion": "v1",
		"kind":       "List",
		"items":      b.Objects(),
	}
}

// AgentRuntimeConfig is the JSON structure written to /etc/agentrunner/config.json
// and read by agentrunnerd inside the agent sidecar.
type AgentRuntimeConfig struct {
	Harness                     string              `json:"harness"`
	Mode                        string              `json:"mode,omitempty"`
	Provider                    string              `json:"provider,omitempty"`
	Model                       string              `json:"model"`
	AllowedModels               []string            `json:"allowedModels,omitempty"`
	GatewayEndpoint             string              `json:"gatewayEndpoint"`
	SessionSinkEndpoint         string              `json:"sessionSinkEndpoint,omitempty"`
	SessionSinkAttachDirtyPatch bool                `json:"sessionSinkAttachDirtyPatch,omitempty"`
	SessionSinkMaxPatchBytes    int                 `json:"sessionSinkMaxPatchBytes,omitempty"`
	Limits                      v1alpha1.LimitsSpec `json:"limits,omitempty"`
	ProtectedBranches           *[]string           `json:"protectedBranches,omitempty"`
	MCPServers                  []RuntimeMCPServer  `json:"mcpServers,omitempty"`
	Attribution                 map[string]string   `json:"attributionHeaders,omitempty"`
}

// RuntimeMCPServer describes a resolved MCP server written into config.json for agentrunnerd.
type RuntimeMCPServer struct {
	Name         string            `json:"name"`
	URL          string            `json:"url,omitempty"`
	Command      string            `json:"command,omitempty"`
	Args         []string          `json:"args,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
	AuthTokenEnv string            `json:"authTokenEnv,omitempty"`
}

type resolvedMCPServer struct {
	runtime         RuntimeMCPServer
	authSecretRef   *v1alpha1.SecretRef
	projectedToken  *v1alpha1.ProjectedTokenSpec
	egressAllowlist []string
	agentsMD        string
}

func mcpTokenEnvName(name string) string {
	normalized := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(name), "-", "_"))
	return "AGENTRUNNER_MCP_TOKEN_" + normalized
}

func resolveMCPServers(dep *v1alpha1.AgenticRunnerDeployment, available []*v1alpha1.AgenticRunnerMCPServer) ([]resolvedMCPServer, error) {
	byName := make(map[string]*v1alpha1.AgenticRunnerMCPServer, len(available))
	for _, m := range available {
		if m == nil {
			continue
		}
		if err := m.Validate(); err != nil {
			return nil, fmt.Errorf("invalid AgenticRunnerMCPServer %q: %w", m.Metadata.Name, err)
		}
		byName[m.Metadata.Name] = m
	}

	toResolved := func(name string, spec v1alpha1.AgenticRunnerMCPServerSpec) resolvedMCPServer {
		var authEnv string
		if spec.AuthSecretRef != nil {
			authEnv = mcpTokenEnvName(name)
		}
		return resolvedMCPServer{
			runtime: RuntimeMCPServer{
				Name:         name,
				URL:          strings.TrimSpace(spec.URL),
				Command:      strings.TrimSpace(spec.Command),
				Args:         spec.Args,
				Headers:      spec.Headers,
				AuthTokenEnv: authEnv,
			},
			authSecretRef:   spec.AuthSecretRef,
			projectedToken:  spec.ProjectedToken,
			egressAllowlist: spec.EgressAllowlist,
			agentsMD:        spec.AgentsMD,
		}
	}

	var out []resolvedMCPServer
	idxByName := map[string]int{}
	upsert := func(item resolvedMCPServer) {
		if idx, exists := idxByName[item.runtime.Name]; exists {
			out[idx] = item
			return
		}
		idxByName[item.runtime.Name] = len(out)
		out = append(out, item)
	}

	for _, ref := range dep.Spec.Agent.MCPServerRefs {
		m, ok := byName[ref.Name]
		if !ok {
			return nil, fmt.Errorf("referenced AgenticRunnerMCPServer %q not provided", ref.Name)
		}
		upsert(toResolved(ref.Name, m.Spec))
	}
	for _, inline := range dep.Spec.Agent.MCPServers {
		upsert(toResolved(inline.Name, inline.AgenticRunnerMCPServerSpec))
	}
	seenTokenEnv := map[string]string{}
	for _, m := range out {
		envName := mcpTokenEnvName(m.runtime.Name)
		if prev, dup := seenTokenEnv[envName]; dup && prev != m.runtime.Name {
			return nil, fmt.Errorf("MCP servers %q and %q collide on token env var %s", prev, m.runtime.Name, envName)
		}
		seenTokenEnv[envName] = m.runtime.Name
	}
	return out, nil
}

// ValidateGitHubAppIntentMode enforces intent-vs-mode compatibility at render
// time (issue #417): a write-intent App (author, merge) referenced by a
// read-only deployment could never have its writes honored, and a review-
// intent App (read-tier permissions capped by its least-privilege matrix)
// cannot grant the branch pushes write-branch requires. Both combinations
// are rejected rather than silently rendering an unhonored deployment.
// Exported so pkg/doctor can enforce the same matrix on live
// spec.agent.githubAppRef references (issue #420) without duplicating the
// table.
func ValidateGitHubAppIntentMode(dep *v1alpha1.AgenticRunnerDeployment, app *v1alpha1.AgenticRunnerGitHubApp) error {
	mode := effectiveMode(dep)
	switch mode {
	case v1alpha1.AgentModeReadOnly:
		if app.Spec.Intent == v1alpha1.GitHubAppIntentAuthor || app.Spec.Intent == v1alpha1.GitHubAppIntentMerge {
			return fmt.Errorf("spec.agent.githubAppRef %q has intent %q, which requires write permissions a %q deployment can never honor: point the deployment at a read-only-intent App (review, controller) or raise spec.agent.mode",
				dep.Spec.Agent.GitHubAppRef.Name, app.Spec.Intent, v1alpha1.AgentModeReadOnly)
		}
	case v1alpha1.AgentModeWriteBranch:
		if app.Spec.Intent == v1alpha1.GitHubAppIntentReview {
			return fmt.Errorf("spec.agent.githubAppRef %q has intent %q (read-tier permissions), which forbids the branch pushes %q requires: point the deployment at a write-intent App (author, merge, release) or lower spec.agent.mode",
				dep.Spec.Agent.GitHubAppRef.Name, app.Spec.Intent, v1alpha1.AgentModeWriteBranch)
		}
	}
	return nil
}

func effectiveMode(dep *v1alpha1.AgenticRunnerDeployment) string {
	if dep.Spec.Agent.Mode != "" {
		return dep.Spec.Agent.Mode
	}
	return v1alpha1.AgentModeReadOnly
}

// ghBrokerEnabledFor reports whether a deployment's render opts into the
// EGR-15b GitHub broker rewiring: the operator-level --gh-broker flag
// (Options.GitHubBroker) or the deployment's own spec.agent.githubBroker.
// Both default off; broker-off renders stay byte-identical.
func ghBrokerEnabledFor(dep *v1alpha1.AgenticRunnerDeployment, opts Options) bool {
	return opts.GitHubBroker || dep.Spec.Agent.GitHubBrokerEnabled()
}

// ghBrokerURL is the loopback URL the agent-side gh-shim/agentrunnerd
// present to the in-pod gh-broker. Plain HTTP on 127.0.0.1 is deliberate:
// the pod netns is the trust boundary and the broker's only listener
// (docs/SECURITY.md, issue #352 decision record).
func ghBrokerURL() string {
	return fmt.Sprintf("http://127.0.0.1:%d", DefaultGHBrokerPort)
}

// ghBrokerModeFor resolves the broker capability mode (GH_BROKER_MODE, see
// cmd/gh-broker's ParseMode). An explicit spec.agent.githubBrokerMode wins;
// when unset, the mode is derived from the deployment's effective agent mode:
// write-branch allows git-receive-pack pushes and PR creation (write);
// read-only and suggest stay read-only. Release modes (draft-release
// endpoints) are selected explicitly via spec.agent.githubBrokerMode:
// release (the legacy write-superset) or release-draft (read-only plus
// draft releases, the least-privilege release-notes choice; Validate()
// rejects anything outside read-only/write/release/release-draft), which
// lets a release-notes deployment run a release broker without a write agent
// mode.
func ghBrokerModeFor(dep *v1alpha1.AgenticRunnerDeployment) string {
	if m := strings.TrimSpace(dep.Spec.Agent.GitHubBrokerMode); m != "" {
		return m
	}
	if effectiveMode(dep) == v1alpha1.AgentModeWriteBranch {
		return v1alpha1.GHBrokerModeWrite
	}
	return v1alpha1.GHBrokerModeReadOnly
}

// Render validates dep and tc and builds the complete Kubernetes resource bundle.
func Render(dep *v1alpha1.AgenticRunnerDeployment, tc *v1alpha1.AgenticRunnerToolchain, opts Options) (*Bundle, error) {
	if dep == nil || tc == nil {
		return nil, fmt.Errorf("deployment and toolchain must both be non-nil")
	}
	if err := dep.Validate(); err != nil {
		return nil, fmt.Errorf("invalid deployment: %w", err)
	}
	if err := tc.Validate(); err != nil {
		return nil, fmt.Errorf("invalid toolchain: %w", err)
	}
	if dep.Spec.ToolchainRef.Name != tc.Metadata.Name {
		return nil, fmt.Errorf("deployment references toolchain %q, got %q", dep.Spec.ToolchainRef.Name, tc.Metadata.Name)
	}
	if ghBrokerEnabledFor(dep, opts) && extractRepoName(dep.Spec.Runner.GitHubConfigURL) == "" {
		return nil, fmt.Errorf("github broker mode requires a repo-level spec.runner.githubConfigUrl (owner/repo) so the gh-broker can pin its repo allowlist")
	}
	var buildCacheName string
	if dep.Spec.BuildCacheRef != nil {
		if opts.BuildCache == nil {
			return nil, fmt.Errorf("deployment references buildCache %q, but none was provided", dep.Spec.BuildCacheRef.Name)
		}
		if opts.BuildCache.Metadata.Name != dep.Spec.BuildCacheRef.Name {
			return nil, fmt.Errorf("deployment references buildCache %q, got %q", dep.Spec.BuildCacheRef.Name, opts.BuildCache.Metadata.Name)
		}
		if err := opts.BuildCache.Validate(); err != nil {
			return nil, fmt.Errorf("invalid buildCache %q: %w", opts.BuildCache.Metadata.Name, err)
		}
		buildCacheName = dep.Spec.BuildCacheRef.Name
	}

	if dep.Spec.Agent.GitHubAppRef != nil {
		if opts.GitHubApp == nil {
			return nil, fmt.Errorf("deployment references githubApp %q, but none was provided", dep.Spec.Agent.GitHubAppRef.Name)
		}
		if opts.GitHubApp.Metadata.Name != dep.Spec.Agent.GitHubAppRef.Name {
			return nil, fmt.Errorf("deployment references githubApp %q, got %q", dep.Spec.Agent.GitHubAppRef.Name, opts.GitHubApp.Metadata.Name)
		}
		if err := opts.GitHubApp.Validate(); err != nil {
			return nil, fmt.Errorf("invalid githubApp %q: %w", opts.GitHubApp.Metadata.Name, err)
		}
		if err := ValidateGitHubAppIntentMode(dep, opts.GitHubApp); err != nil {
			return nil, err
		}
	}

	mcps, err := resolveMCPServers(dep, opts.MCPServers)
	if err != nil {
		return nil, err
	}

	opts = opts.withDefaults()
	if err := validateKubernetesAPIEgressCIDRs(opts.KubernetesAPIEgressCIDRs); err != nil {
		return nil, err
	}
	if err := validateEgressDNSAllowCIDRs(opts.EgressDNSAllowCIDRs); err != nil {
		return nil, err
	}
	// Issue #310: the ratified 443-only internet posture must fail loudly,
	// not silently: the internet-wide NetworkPolicy rule renders through
	// egresswire.InternetEgressRule(NoPort80: true) and never carries TCP 80,
	// so an external endpoint on the implicit :80 (http:// with no port) or an
	// explicit :80 (any scheme, e.g. https://host:80) would be routed by the
	// static bootstrap and then blackholed by the pod policy with no render- or
	// apply-time signal. Fail here instead.
	// Gated renders skip this: reachability there is settled by the gate's
	// --allowed-ports (runtime config render cannot see), and doctor's
	// k8s.egress_gate.external_non443_endpoint check WARNs on the gated
	// equivalents (implicit :80 included).
	if !opts.egressGateEnabled() {
		if eps := externalPort80Endpoints(dep, mcps, opts.BuildCache); len(eps) > 0 {
			return nil, fmt.Errorf("egress: external endpoint(s) %s ride port 80 (implicit :80 http:// or an explicit :80, any scheme), which is unreachable under this repo's ratified 443-only egress posture: the internet NetworkPolicy rule (egresswire.InternetEgressRule NoPort80) allows port 443 plus explicit non-80 endpoint ports only, so Envoy would route the request and the pod policy would blackhole the upstream dial (issue #310); move the endpoint to https:// on port 443 (or an explicit non-80 port), move it in-cluster (in-cluster endpoints keep namespaceSelector-scoped NetworkPolicy rules), or enable the egress-gate and add port 80 to its --allowed-ports", strings.Join(eps, "; "))
		}
	}
	ns := dep.Metadata.Namespace
	if ns == "" {
		ns = "default"
	}

	agentCMName := dep.Metadata.Name + "-agent-config"
	envoyBootstrapCMName := dep.Metadata.Name + "-envoy-bootstrap"

	// Envoy renders must pin the loopback listener port: both the vendored
	// dynamic-mode bootstrap and the generated static-mode bootstrap
	// hard-code 127.0.0.1:10000, so a custom EgressProxyPort would render an
	// internally contradictory pod (env/probes target the custom port while
	// envoy binds 10000).
	if opts.EgressProxyPort != envoyBootstrapListenerPort {
		return nil, fmt.Errorf("egress does not support egressProxyPort %d: the Envoy bootstrap hard-codes its loopback listener at 127.0.0.1:%d", opts.EgressProxyPort, envoyBootstrapListenerPort)
	}

	// The ext_proc transport field is dynamic-mode only: static renders have
	// no decision-point sidecar, so an explicit transport selection (UDS via
	// true, the legacy loopback TCP via false) is meaningless there (same
	// style as the custom-EgressProxyPort rejection above).
	if dep.Spec.Agent.Egress != nil && dep.Spec.Agent.Egress.ExtProcUnixSocket != nil && dep.Spec.Agent.EgressMode() != v1alpha1.EgressModeDynamic {
		return nil, fmt.Errorf("spec.agent.egress.extProcUnixSocket: only valid with spec.agent.egress.mode: %q (static mode renders no decision-point sidecar, so the ext_proc transport cannot be selected)", v1alpha1.EgressModeDynamic)
	}
	if opts.egressGateEnabled() {
		if _, _, err := opts.parseEgressGateTarget(); err != nil {
			return nil, err
		}
		// EGR-03: dnsPolicy None gives the pod an empty base DNS config —
		// kubelet never falls back to the node resolver — so gated renders
		// must pin explicit cluster DNS nameservers or every in-pod
		// resolution (gate FQDN via STRICT_DNS, in-cluster NO_PROXY
		// endpoints) dies. Fail closed rather than render dead DNS.
		if len(opts.EgressGateDNSServers) == 0 {
			return nil, fmt.Errorf("egress gating requires EgressGateDNSServers (--egress-gate-dns-servers): dnsPolicy None pins no node-resolver fallback, so the gated pod dnsConfig must list the cluster DNS IPs (kube-dns/CoreDNS ClusterIP and/or GKE NodeLocal DNSCache 169.254.20.10)")
		}
		for _, s := range opts.EgressGateDNSServers {
			if ip := net.ParseIP(s); ip == nil {
				return nil, fmt.Errorf("EgressGateDNSServers: %q is not an IP address (dnsConfig.nameservers requires resolver IPs, not hostnames)", s)
			}
		}
	}
	// The ALS sink address is validated fail-closed at Render time in every
	// mode (same host:port shape as the gate address): a malformed sink
	// address must not silently disable the audit trail.
	if opts.egressSinkEnabled() {
		if _, _, err := opts.parseEgressSinkTarget(); err != nil {
			return nil, err
		}
	}

	// EGR-14a: endpoints carrying an authSecretRef (gateway, session sink,
	// MCP servers) route their bearer tokens through the in-pod Envoy
	// credential-injection reverse proxy on 127.0.0.1:10001 instead of
	// living in the agent container's environment. The credential proxy
	// dials its upstreams DIRECTLY from envoy (not through :10000 or
	// egress-gate), so under gating a credentialed endpoint whose address
	// has no NetworkPolicy path would blackhole. The guard admits exactly
	// what the gated policy opens (credentialProxyGatedReachable): loopback
	// IP literals and <svc>.<ns>.svc... cluster service names. Fail loudly
	// instead of rendering a dead upstream dial (issue #310 precedent
	// above).
	//
	// Issue #329 investigated routing these upstreams through the egress-gate
	// instead and found no clean shape: the gate accepts only CONNECT (any
	// other method is a 405, addons/egress-gate/internal/proxy/proxy.go), a
	// CONNECT tunnel carries raw bytes and cannot carry the per-request
	// Authorization header the credential_injector adds, and Envoy has no
	// absolute-form/forward-proxy upstream mode to chain a headered HTTP hop
	// through a gate that would forward it. External credentialed endpoints
	// therefore provably blackhole under gating and this guard keeps failing
	// them; agentrunner-doctor mirrors the condition as
	// k8s.egress_gate.credentialed_external_endpoint so operators get the
	// same documented signal from the doctor side.
	creds, err := resolveCredentialedEndpoints(dep, mcps, opts.BuildCache)
	if err != nil {
		return nil, err
	}
	if opts.egressGateEnabled() {
		var unreachable []string
		for _, ep := range creds {
			if !credentialProxyGatedReachable(ep.address) {
				unreachable = append(unreachable, fmt.Sprintf("%s (%s)", ep.slug, ep.endpoint))
			}
		}
		if len(unreachable) > 0 {
			return nil, fmt.Errorf("credential proxy: credentialed endpoint(s) %s are unreachable under egress gating: the credential-proxy upstream dials originate from envoy directly (bypassing 127.0.0.1:10000 and the egress-gate tunnel), and gating replaces the 0.0.0.0/0 NetworkPolicy rule with the gate-only rule, so only loopback addresses (unrestricted by NetworkPolicy) and cluster service DNS names (<svc>.<ns>.svc..., which get namespaceSelector-scoped NetworkPolicy rules and EGR-06 reachability) have an egress path; the egress-gate cannot be the path either — it carries only raw CONNECT tunnels, which cannot carry the per-request Authorization header the credential_injector adds, and Envoy has no absolute-form/forward-proxy upstream shape to tunnel the :10001 hop through the gate (issue #329) — so single-label names, private IP literals (e.g. 10.0.0.5), and external hosts blackhole with no signal; move the endpoint to a cluster service DNS name (or loopback), or disable egress gating (agentrunner-doctor mirrors this condition as k8s.egress_gate.credentialed_external_endpoint)",
				strings.Join(unreachable, "; "))
		}
	}

	agentCM, err := buildAgentConfigMap(dep, tc, mcps, ns, agentCMName, creds)
	if err != nil {
		return nil, err
	}
	var envoyBootstrapCM, decisionPointOptionsCM K8sObject
	var endpointPorts []int
	var clusterEndpoints []clusterEgressEndpoint
	dynamic := dep.Spec.Agent.EgressMode() == v1alpha1.EgressModeDynamic
	extProcUDS := dynamic && !extProcTCPEnabled(dep)
	if dynamic {
		// Dynamic mode: the vendored static bootstrap + decision-point
		// server-options ConfigMaps (enforcement lives in the decision-point).
		envoyBootstrapCM, err = buildEnvoyBootstrapConfigMap(dep, ns, envoyBootstrapCMName, extProcUDS, opts, creds)
		if err != nil {
			return nil, err
		}
		decisionPointOptionsCM, err = buildDecisionPointServerOptionsConfigMap(dep, ns)
		if err != nil {
			return nil, err
		}
		_, endpointPorts, clusterEndpoints = egressDomainsAndPorts(dep, tc, mcps, opts)
		// The decision-point sidecar reports to the central proctor from the
		// agent pod, so its port must be allowed by the egress NetworkPolicy
		// even when no gateway/session-sink/MCP endpoint happens to use it.
		// The proctor port is deliberately kept out of endpointPorts whenever
		// the proctor address is a cluster DNS name (egressProctorNamespace !=
		// ""): the namespaceSelector-scoped proctor rule in buildNetworkPolicy
		// is then its only egress path, in BOTH strict and non-strict modes —
		// the generic internet rule (443/endpoint ports scoped to 0.0.0.0/0
		// minus RFC1918) would otherwise leave the proctor port open to the
		// entire public internet (EGR-06). Only a non-cluster proctor address
		// (which cannot be namespace-scoped) rides the generic rule, and then
		// only in non-strict mode: strict + non-cluster proctor fails closed
		// with no egress path at all.
		if pp := egressProctorPort(opts.EgressProctorAddress); pp > 0 && egressProctorNamespace(opts.EgressProctorAddress) == "" && !strictPrivateBlockEnabled(opts) {
			endpointPorts = append(endpointPorts, pp)
		}
	} else {
		// Static mode (default): the generated Envoy bootstrap enforces the
		// merged allowlist in its route config — no proctor port plumbed
		// through the NetworkPolicy.
		envoyBootstrapCM, err = buildStaticEnvoyBootstrapConfigMap(dep, tc, mcps, ns, envoyBootstrapCMName, opts, creds)
		if err != nil {
			return nil, err
		}
		_, endpointPorts, clusterEndpoints = egressDomainsAndPorts(dep, tc, mcps, opts)
	}
	var dpSA, dpRole, dpBinding K8sObject
	if dynamic {
		dpSA, dpRole, dpBinding = buildDecisionPointRBAC(dep, ns)
	}
	arcRole, arcRoleBinding := buildARCRBAC(dep, ns, opts)
	runnerSet := buildAutoscalingRunnerSet(dep, tc, mcps, ns, agentCMName, opts, creds)
	netPol := buildNetworkPolicy(dep, ns, endpointPorts, clusterEndpoints, opts)

	mcpNames := make([]string, 0, len(mcps))
	for _, m := range mcps {
		mcpNames = append(mcpNames, m.runtime.Name)
	}

	return &Bundle{
		AgentConfigMap:                      agentCM,
		EnvoyBootstrapConfigMap:             envoyBootstrapCM,
		DecisionPointServerOptionsConfigMap: decisionPointOptionsCM,
		DecisionPointServiceAccount:         dpSA,
		DecisionPointRole:                   dpRole,
		DecisionPointRoleBinding:            dpBinding,
		ARCControllerRole:                   arcRole,
		ARCControllerRoleBinding:            arcRoleBinding,
		AutoscalingRunnerSet:                runnerSet,
		NetworkPolicy:                       netPol,
		MCPServerNames:                      mcpNames,
		BuildCacheName:                      buildCacheName,
	}, nil
}

// BuildCachePVC renders the Kubernetes PersistentVolumeClaim manifest for a
// controller-managed AgenticRunnerBuildCache (returns nil for BYO claimName or hostPath).
func BuildCachePVC(cache *v1alpha1.AgenticRunnerBuildCache, ns string) K8sObject {
	if cache == nil || !cache.IsManagedPVC() {
		return nil
	}
	if ns == "" {
		ns = cache.Metadata.Namespace
	}
	if ns == "" {
		ns = "default"
	}
	accessModes := cache.Spec.PersistentVolumeClaim.AccessModes
	if len(accessModes) == 0 {
		accessModes = []string{"ReadWriteMany"}
	}
	pvcSpec := K8sObject{
		"accessModes": accessModes,
		"resources": K8sObject{
			"requests": K8sObject{
				"storage": cache.Spec.PersistentVolumeClaim.Size,
			},
		},
	}
	if sc := cache.Spec.PersistentVolumeClaim.StorageClassName; sc != "" {
		pvcSpec["storageClassName"] = sc
	}
	return K8sObject{
		"apiVersion": "v1",
		"kind":       "PersistentVolumeClaim",
		"metadata": K8sObject{
			"name":      cache.ResolvedClaimName(),
			"namespace": ns,
			"labels": map[string]string{
				"app.kubernetes.io/managed-by":            "agentrunner-controller",
				"agentrunner.wrossmorrow.org/build-cache": cache.Metadata.Name,
			},
		},
		"spec": pvcSpec,
	}
}

func buildAgentConfigMap(dep *v1alpha1.AgenticRunnerDeployment, tc *v1alpha1.AgenticRunnerToolchain, mcps []resolvedMCPServer, ns, name string, creds []credentialedEndpoint) (K8sObject, error) {
	harness := dep.Spec.Agent.Harness
	if harness == "" {
		harness = "pi"
	}
	// EGR-14a: credentialed endpoints are rewritten to their loopback
	// credential-proxy URLs (base path preserved exactly); tokenless
	// endpoints keep their original URLs (strict no-op).
	gatewayEndpoint := dep.Spec.Agent.Gateway.Endpoint
	if ep, ok := credentialedEndpointBySlug(creds, "gateway"); ok {
		gatewayEndpoint = credentialProxyRewriteURL(ep)
	}
	var sessionSinkEndpoint string
	var sessionSinkAttachDirtyPatch bool
	var sessionSinkMaxPatchBytes int
	if dep.Spec.Agent.SessionSink != nil {
		sessionSinkEndpoint = dep.Spec.Agent.SessionSink.Endpoint
		if ep, ok := credentialedEndpointBySlug(creds, "session-sink"); ok {
			sessionSinkEndpoint = credentialProxyRewriteURL(ep)
		}
		sessionSinkAttachDirtyPatch = dep.Spec.Agent.SessionSink.AttachDirtyPatch
		sessionSinkMaxPatchBytes = dep.Spec.Agent.SessionSink.MaxPatchBytes
	}
	var runtimeMCPs []RuntimeMCPServer
	for _, m := range mcps {
		rt := m.runtime
		if m.authSecretRef != nil || m.projectedToken != nil {
			// EGR-14a: the MCP URL rides the credential proxy and the
			// AGENTRUNNER_MCP_TOKEN_* env is gone, so clear the env handle
			// (piconfig renders MCP servers without an Authorization
			// header; envoy injects the bearer token upstream). Issue #381
			// extends this to projectedToken endpoints (no token env ever
			// existed for them; the rewrite is the only effect).
			if ep, ok := credentialedEndpointBySlug(creds, "mcp-"+rt.Name); ok {
				rt.URL = credentialProxyRewriteURL(ep)
				rt.AuthTokenEnv = ""
			}
		}
		runtimeMCPs = append(runtimeMCPs, rt)
	}
	cfg := AgentRuntimeConfig{
		Harness:                     harness,
		Mode:                        effectiveMode(dep),
		Provider:                    dep.Spec.Agent.Provider,
		Model:                       dep.Spec.Agent.Model,
		AllowedModels:               dep.Spec.Agent.AllowedModels,
		GatewayEndpoint:             gatewayEndpoint,
		SessionSinkEndpoint:         sessionSinkEndpoint,
		SessionSinkAttachDirtyPatch: sessionSinkAttachDirtyPatch,
		SessionSinkMaxPatchBytes:    sessionSinkMaxPatchBytes,
		Limits:                      dep.Spec.Agent.Limits,
		ProtectedBranches:           dep.Spec.Agent.ProtectedBranches,
		MCPServers:                  runtimeMCPs,
		Attribution: map[string]string{
			"sessionId":   "x-session-id",
			"sessionKind": "x-session-kind",
			"sessionName": "x-session-name",
			"repo":        "x-github-repo",
			"runId":       "x-github-run-id",
			"pr":          "x-github-pr",
		},
	}
	cfgBytes, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal agent config: %w", err)
	}

	data := map[string]string{
		"config.json": string(cfgBytes) + "\n",
	}
	if strings.TrimSpace(tc.Spec.AgentsMD) != "" {
		data["15-toolchain-crd.md"] = strings.TrimSpace(tc.Spec.AgentsMD) + "\n"
	}
	for _, m := range mcps {
		if strings.TrimSpace(m.agentsMD) != "" {
			data["18-mcp-"+m.runtime.Name+".md"] = strings.TrimSpace(m.agentsMD) + "\n"
		}
	}
	if strings.TrimSpace(dep.Spec.Agent.AgentsMD) != "" {
		data["20-deployment.md"] = strings.TrimSpace(dep.Spec.Agent.AgentsMD) + "\n"
	}

	return K8sObject{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata": K8sObject{
			"name":      name,
			"namespace": ns,
			"labels":    commonLabels(dep),
		},
		"data": data,
	}, nil
}

// mergedEgressAllowlist returns the deduped, sorted static allowlist merged
// from cluster defaults, toolchain, deployment, and MCP egressAllowlists.
// It feeds both the generated Envoy allowlist entries and the
// decision-point --allow args.
func mergedEgressAllowlist(dep *v1alpha1.AgenticRunnerDeployment, tc *v1alpha1.AgenticRunnerToolchain, mcps []resolvedMCPServer, opts Options) []string {
	seen := map[string]struct{}{}
	var domains []string
	addHost := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			return
		}
		if _, ok := seen[h]; ok {
			return
		}
		seen[h] = struct{}{}
		domains = append(domains, h)
	}
	for _, h := range opts.ClusterEgressAllowlist {
		addHost(h)
	}
	for _, h := range tc.Spec.EgressAllowlist {
		addHost(h)
	}
	for _, h := range dep.Spec.Agent.EgressAllowlist {
		addHost(h)
	}
	for _, m := range mcps {
		for _, h := range m.egressAllowlist {
			addHost(h)
		}
	}
	// EGR-01 (1B-Gate): once egress-gate replaces the pod's 0.0.0.0/0 egress,
	// every dial — including ARC's own control-plane traffic from the stock
	// runner container — rides the in-pod Envoy allowlist, so the GitHub
	// Actions service domains ARC needs must be allowlisted in BOTH modes.
	if opts.egressGateEnabled() {
		for _, h := range githubActionsGatedDomains {
			addHost(h)
		}
	}
	if rh := remoteHTTPBuildCache(dep, opts.BuildCache); rh != nil {
		if u, err := url.Parse(strings.TrimSpace(rh.Endpoint)); err == nil && u.Hostname() != "" && clusterServiceNamespace(u.Hostname()) == "" {
			addHost(u.Hostname())
		}
	}
	sort.Strings(domains)
	return domains
}

// clusterEgressEndpoint is a gateway/session-sink/MCP endpoint whose hostname
// is a cluster service DNS name (<svc>.<ns>.svc...). Its port gets a dedicated
// namespaceSelector-scoped egress rule instead of joining the internet-wide
// portsRule (EGR-06): a custom port like 8443 for an in-cluster gateway must
// never open :8443 to 0.0.0.0/0 for unrelated hosts.
type clusterEgressEndpoint struct {
	namespace string
	port      int
}

// egressDomainsAndPorts returns the deduped, sorted set of domains the egress
// path must reach (static allowlist plus gateway/session-sink/MCP endpoint
// hosts), the external endpoint ports for the internet-wide NetworkPolicy
// rule, and the in-cluster (<svc>.<ns>.svc...) endpoints that buildNetworkPolicy
// scopes with namespaceSelector rules instead (EGR-06).
func egressDomainsAndPorts(dep *v1alpha1.AgenticRunnerDeployment, tc *v1alpha1.AgenticRunnerToolchain, mcps []resolvedMCPServer, opts Options) (domains []string, ports []int, clusterEndpoints []clusterEgressEndpoint) {
	seen := map[string]struct{}{}
	addHost := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			return
		}
		if _, ok := seen[h]; ok {
			return
		}
		seen[h] = struct{}{}
		domains = append(domains, h)
	}
	for _, h := range mergedEgressAllowlist(dep, tc, mcps, opts) {
		addHost(h)
	}

	seenPorts := map[int]struct{}{}
	seenCluster := map[clusterEgressEndpoint]struct{}{}
	addEndpoint := func(rawURL string) {
		u, err := url.Parse(strings.TrimSpace(rawURL))
		if err != nil || u.Host == "" {
			return
		}
		addHost(u.Hostname())
		port := 443
		if p := u.Port(); p != "" {
			if parsed, err := strconv.Atoi(p); err == nil && parsed > 0 {
				port = parsed
			}
		} else if u.Scheme == "http" {
			port = 80
		}
		// In-cluster endpoints (EGR-06) get namespaceSelector-scoped egress
		// rules instead of the internet-wide portsRule; their ports stay out of
		// the returned global set.
		if ns := clusterServiceNamespace(u.Hostname()); ns != "" {
			ep := clusterEgressEndpoint{namespace: ns, port: port}
			if _, ok := seenCluster[ep]; !ok {
				seenCluster[ep] = struct{}{}
				clusterEndpoints = append(clusterEndpoints, ep)
			}
			return
		}
		if _, ok := seenPorts[port]; !ok {
			seenPorts[port] = struct{}{}
			ports = append(ports, port)
		}
	}

	addEndpoint(dep.Spec.Agent.Gateway.Endpoint)
	if dep.Spec.Agent.SessionSink != nil {
		addEndpoint(dep.Spec.Agent.SessionSink.Endpoint)
	}
	for _, m := range mcps {
		if m.runtime.URL != "" {
			addEndpoint(m.runtime.URL)
		}
	}
	if rh := remoteHTTPBuildCache(dep, opts.BuildCache); rh != nil {
		addEndpoint(rh.Endpoint)
	}

	sort.Strings(domains)
	sort.Ints(ports)
	sort.Slice(clusterEndpoints, func(i, j int) bool {
		if clusterEndpoints[i].namespace != clusterEndpoints[j].namespace {
			return clusterEndpoints[i].namespace < clusterEndpoints[j].namespace
		}
		return clusterEndpoints[i].port < clusterEndpoints[j].port
	})
	return domains, ports, clusterEndpoints
}

// externalPort80Endpoints lists the labeled gateway/session-sink/MCP endpoint
// URLs that are external (non-cluster) and whose effective port is 80 —
// implicit :80 (an http:// URL with no port) or an explicit :80 for any
// scheme (https://host:80 is blackholed just the same). These are the
// blackhole shape the ratified 443-only internet posture
// (egresswire.InternetEgressRule NoPort80) must reject at render time
// instead of rendering silently-unreachable routes (issue #310); external
// endpoints on other explicit ports (e.g. :8080) stay allowed via the
// endpoint-ports extras path, and in-cluster (<svc>.<ns>.svc...) hosts keep
// namespaceSelector-scoped rules (EGR-06) on any port, :80 included.
func externalPort80Endpoints(dep *v1alpha1.AgenticRunnerDeployment, mcps []resolvedMCPServer, buildCache *v1alpha1.AgenticRunnerBuildCache) []string {
	var out []string
	add := func(label, raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return
		}
		// Effective port: the implicit port is 80 for http:// and 443
		// otherwise; an explicit port overrides it, so an explicit :80
		// is rejected regardless of scheme.
		port := 443
		if u.Scheme == "http" {
			port = 80
		}
		if p := u.Port(); p != "" {
			n, err := strconv.Atoi(p)
			if err != nil || n <= 0 {
				return
			}
			port = n
		}
		if port != 80 || clusterServiceNamespace(u.Hostname()) != "" {
			return
		}
		// u.Redacted() keeps userinfo passwords out of reconciler logs.
		out = append(out, fmt.Sprintf("%s=%q", label, u.Redacted()))
	}
	add("spec.agent.gateway.endpoint", dep.Spec.Agent.Gateway.Endpoint)
	if dep.Spec.Agent.SessionSink != nil {
		add("spec.agent.sessionSink.endpoint", dep.Spec.Agent.SessionSink.Endpoint)
	}
	for i, m := range mcps {
		add(fmt.Sprintf("spec.agent.mcpServers[%d].url", i), m.runtime.URL)
	}
	if rh := remoteHTTPBuildCache(dep, buildCache); rh != nil {
		add("buildCache.spec.remote.http.endpoint", rh.Endpoint)
	}
	return out
}

func effectiveBuildCacheReadOnly(dep *v1alpha1.AgenticRunnerDeployment, cache *v1alpha1.AgenticRunnerBuildCache) bool {
	if cache == nil {
		return false
	}
	ro := cache.Spec.ReadOnly
	if dep != nil && dep.Spec.BuildCacheRef != nil && dep.Spec.BuildCacheRef.ReadOnly != nil {
		ro = *dep.Spec.BuildCacheRef.ReadOnly
	}
	return ro
}

func remoteHTTPBuildCache(dep *v1alpha1.AgenticRunnerDeployment, cache *v1alpha1.AgenticRunnerBuildCache) *v1alpha1.RemoteHTTPBuildCacheSpec {
	if dep == nil || dep.Spec.BuildCacheRef == nil || cache == nil || cache.Spec.Remote == nil {
		return nil
	}
	return cache.Spec.Remote.HTTP
}

func remoteBuildCachePrefix(dep *v1alpha1.AgenticRunnerDeployment, cache *v1alpha1.AgenticRunnerBuildCache, ns string) string {
	var parts []string
	if rh := remoteHTTPBuildCache(dep, cache); rh != nil {
		if p := strings.Trim(strings.TrimSpace(rh.Prefix), "/"); p != "" {
			parts = append(parts, p)
		}
	}
	if dep != nil && dep.Spec.BuildCacheRef != nil {
		if s := strings.Trim(strings.TrimSpace(dep.Spec.BuildCacheRef.SubPath), "/"); s != "" {
			parts = append(parts, s)
		}
	}
	if len(parts) == 0 && dep != nil {
		if repo := extractRepoName(dep.Spec.Runner.GitHubConfigURL); repo != "" {
			parts = append(parts, repo)
		} else {
			parts = append(parts, ns+"/"+dep.Metadata.Name)
		}
	}
	return path.Clean(strings.Join(parts, "/"))
}

// extProcTCPEnabled reports whether the deployment explicitly opts back into
// the legacy loopback TCP ext_proc transport (spec.agent.
// egress.extProcUnixSocket: false; requires dynamic). The pod-private Unix
// domain socket transport is the default (nil or true).
func extProcTCPEnabled(dep *v1alpha1.AgenticRunnerDeployment) bool {
	return dep.Spec.Agent.Egress != nil && dep.Spec.Agent.Egress.ExtProcTCPEnabled()
}

// switchExtProcEndpointToSocket rewrites the vendored dynamic-mode bootstrap's
// decision-point ext_proc cluster endpoint from the pod-private Unix domain
// socket pipe (pipe: /var/run/decision-point/extproc.sock — the default,
// verbatim from upstream) to the legacy loopback TCP literal
// (socket_address 127.0.0.1:8443) rendered for the explicit
// spec.agent.egress.extProcUnixSocket: false opt-out. STATIC +
// typed_extension_protocol_options are kept: the SDK TCP path speaks gRPC
// exactly like a pipe. The substitution fails closed on any shape it does
// not recognize (a re-vendored bootstrap that moves or reshapes the endpoint
// must not silently render a TCP cluster pointing at nothing).
func switchExtProcEndpointToSocket(payload string) (string, error) {
	var bootstrap map[string]any
	if err := yaml.Unmarshal([]byte(payload), &bootstrap); err != nil {
		return "", fmt.Errorf("unmarshal vendored envoy bootstrap for ext_proc socket swap: %w", err)
	}
	statics, ok := bootstrap["static_resources"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("vendored envoy bootstrap: static_resources missing or not a mapping")
	}
	clusters, ok := statics["clusters"].([]any)
	if !ok {
		return "", fmt.Errorf("vendored envoy bootstrap: clusters missing or not a list")
	}
	var dpCluster map[string]any
	for _, raw := range clusters {
		c, ok := raw.(map[string]any)
		if !ok {
			return "", fmt.Errorf("vendored envoy bootstrap: cluster entry is not a mapping")
		}
		if name, _ := c["name"].(string); name == "decision-point" {
			dpCluster = c
			break
		}
	}
	if dpCluster == nil {
		return "", fmt.Errorf("vendored envoy bootstrap: missing decision-point ext_proc cluster")
	}
	loadAssignment, ok := dpCluster["load_assignment"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("vendored envoy bootstrap: decision-point cluster: load_assignment missing or not a mapping")
	}
	endpointGroups, ok := loadAssignment["endpoints"].([]any)
	if !ok || len(endpointGroups) != 1 {
		return "", fmt.Errorf("vendored envoy bootstrap: decision-point cluster: expected exactly 1 endpoint group, got %d", len(endpointGroups))
	}
	group, ok := endpointGroups[0].(map[string]any)
	if !ok {
		return "", fmt.Errorf("vendored envoy bootstrap: decision-point cluster: endpoint group is not a mapping")
	}
	lbEndpoints, ok := group["lb_endpoints"].([]any)
	if !ok || len(lbEndpoints) != 1 {
		return "", fmt.Errorf("vendored envoy bootstrap: decision-point cluster: expected exactly 1 lb_endpoint, got %d", len(lbEndpoints))
	}
	lbEndpoint, ok := lbEndpoints[0].(map[string]any)
	if !ok {
		return "", fmt.Errorf("vendored envoy bootstrap: decision-point cluster: lb_endpoint is not a mapping")
	}
	endpoint, ok := lbEndpoint["endpoint"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("vendored envoy bootstrap: decision-point cluster: endpoint is not a mapping")
	}
	address, ok := endpoint["address"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("vendored envoy bootstrap: decision-point cluster: endpoint address is not a mapping")
	}
	// Fail closed unless the endpoint is the expected pipe literal.
	pipe, ok := address["pipe"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("vendored envoy bootstrap: decision-point cluster: expected a pipe endpoint, got %v", address)
	}
	if pipe["path"] != decisionPointExtProcUDSPath {
		return "", fmt.Errorf("vendored envoy bootstrap: decision-point cluster: expected pipe %s, got %v", decisionPointExtProcUDSPath, pipe)
	}
	endpoint["address"] = map[string]any{
		"socket_address": map[string]any{
			"address":    "127.0.0.1",
			"port_value": envoyExtProcPort,
		},
	}
	out, err := yaml.Marshal(bootstrap)
	if err != nil {
		return "", fmt.Errorf("re-marshal vendored envoy bootstrap after ext_proc socket swap: %w", err)
	}
	// Post-check: the swap must have taken, and no pipe ext_proc endpoint may
	// survive (fail-closed guard against a silent re-marshal surprise).
	var swapped map[string]any
	if err := yaml.Unmarshal(out, &swapped); err != nil {
		return "", fmt.Errorf("re-parse swapped envoy bootstrap: %w", err)
	}
	if !strings.Contains(string(out), fmt.Sprintf("port_value: %d", envoyExtProcPort)) || !strings.Contains(string(out), "127.0.0.1") {
		return "", fmt.Errorf("swapped envoy bootstrap lost the 127.0.0.1:%d ext_proc endpoint", envoyExtProcPort)
	}
	if strings.Contains(string(out), decisionPointExtProcUDSPath) {
		return "", fmt.Errorf("swapped envoy bootstrap still carries the ext_proc pipe path %s", decisionPointExtProcUDSPath)
	}
	return string(out), nil
}

// buildEnvoyBootstrapConfigMap renders the vendored dynamic-mode Envoy
// bootstrap (upstream deploy/envoy/proctor-bootstrap.yaml payload) as a
// per-deployment ConfigMap. The bootstrap carries no host policy: enforcement
// lives in the decision-point sidecar. The vendored file itself stays
// verbatim; the render-time payload additionally carries the injected stdout
// JSON access_log entry on both HttpConnectionManagers — the outer egress
// listener and the sni_ext_proc SNI re-check hop (injectEnvoyAccessLog,
// EGR-00 item 3). The default (UDS) topology renders the verbatim pipe
// bootstrap; only the explicit extProcUnixSocket: false TCP opt-out swaps
// the decision-point ext_proc cluster endpoint to the loopback TCP literal
// (switchExtProcEndpointToSocket).
func buildEnvoyBootstrapConfigMap(dep *v1alpha1.AgenticRunnerDeployment, ns, name string, extProcUDS bool, opts Options, creds []credentialedEndpoint) (K8sObject, error) {
	bootpayload := envoyBootstrapYAML
	if !extProcUDS {
		var err error
		bootpayload, err = switchExtProcEndpointToSocket(envoyBootstrapYAML)
		if err != nil {
			return nil, err
		}
	}
	renderedBootstrap, err := injectEnvoyAccessLog(bootpayload)
	if err != nil {
		return nil, err
	}
	data := map[string]string{
		"envoy.yaml": renderedBootstrap,
	}
	if opts.egressGateEnabled() {
		renderedBootstrap, err = injectEgressGateDynamic(renderedBootstrap, opts)
		if err != nil {
			return nil, err
		}
		data["envoy.yaml"] = renderedBootstrap
		data[egressGateSDSFile] = egressGateSDSDocument()
	}
	if len(creds) > 0 {
		// EGR-14a: credential-injection reverse proxy on 127.0.0.1:10001.
		renderedBootstrap, err = injectCredentialProxy(renderedBootstrap, creds)
		if err != nil {
			return nil, err
		}
		data["envoy.yaml"] = renderedBootstrap
		// EGR-14a / issue #347: one ConfigMap key per credentialed endpoint
		// (sds-<slug>.yaml), each a one-resource DiscoveryResponse; no shared
		// multi-resource sds.yaml/credential-sds.yaml key anymore.
		sdsDocs, serr := credentialSDSDocuments(creds)
		if serr != nil {
			return nil, serr
		}
		for filename, doc := range sdsDocs {
			data[filename] = doc
		}
	}
	if opts.egressSinkEnabled() {
		// Optional ALS egress sink (future-addons.md §3.4): runs LAST so the
		// ALS entry also lands on the egress_gate_hop HCM built by
		// injectEgressGateDynamic, and the node enrichment sees the
		// GenericSecretSdsApi node block (which it preserves, not clobbers).
		renderedBootstrap, err = injectEgressSink(renderedBootstrap, ns, dep.Metadata.Name, opts)
		if err != nil {
			return nil, err
		}
		data["envoy.yaml"] = renderedBootstrap
	}
	return K8sObject{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata": K8sObject{
			"name":      name,
			"namespace": ns,
			"labels":    commonLabels(dep),
		},
		"data": data,
	}, nil
}

// The four envoy-backend decision-point resources are prefixed with the
// deployment name (<dep.Metadata.Name + "-">), like every other per-deployment
// resource, so multiple envoy-backend AgenticRunnerDeployments can coexist in
// one namespace without object-name collisions.

// decisionPointServerOptionsConfigMapName is the per-deployment name of the
// decision-point server-options ConfigMap emitted for envoy-backend
// deployments (the payload matches the upstream reference manifest
// agentrunner-envoyegress deploy/decision-point.yaml).
func decisionPointServerOptionsConfigMapName(dep *v1alpha1.AgenticRunnerDeployment) string {
	return dep.Metadata.Name + "-decision-point-server-options"
}

// decisionPointServiceAccountName is the per-deployment ServiceAccount the
// envoy-backend decision-point pod runs as. The grant-scope identity is the
// pod's {namespace, serviceAccount}, so it is per-deployment too: each
// envoy-backend deployment gets its own distinct identity in proctor
// escalations and EgressGrant specs (issue #222). An explicit
// spec.runner.serviceAccountName still wins on the pod (the projected token
// and EGRESS_SERVICE_ACCOUNT follow it), and the decision-point RoleBinding
// binds that explicit SA as well, so either pod SA can read egressgrants.
func decisionPointServiceAccountName(dep *v1alpha1.AgenticRunnerDeployment) string {
	return dep.Metadata.Name + "-decision-point"
}

// decisionPointRoleName is the per-deployment namespaced read-only Role
// (and RoleBinding, which shares the name) binding the decision-point SA to
// egressgrant get/list/watch.
func decisionPointRoleName(dep *v1alpha1.AgenticRunnerDeployment) string {
	return dep.Metadata.Name + "-agentrunner-envoyegress-decision-point"
}

// buildDecisionPointServerOptionsConfigMap renders the decision-point
// server-options ConfigMap via egresswire.DecisionPointServerOptionsForTCP:
// extproc_port pinned to the settled 8443 contract with all SDK ServerOptions
// fields spelled out (ServerOptions replaces defaults wholesale). The payload
// carries the same SDK ServerOptions field values as the pre-swap vendored
// options.yaml; only the leading comment block and trailing newline differ
// (TestEnvoyServerOptionsParity pins the five SDK ServerOptions fields,
// not byte identity). This repo renders it in BOTH transports:
// the default UDS transport ignores extproc_port; the pin remains for the
// explicit extProcUnixSocket: false TCP opt-out, whose bootstrap endpoint
// targets 127.0.0.1:8443.
func buildDecisionPointServerOptionsConfigMap(dep *v1alpha1.AgenticRunnerDeployment, ns string) (K8sObject, error) {
	payload, err := egresswire.DecisionPointServerOptionsForTCP(envoyExtProcPort)
	if err != nil {
		return nil, fmt.Errorf("render decision-point server options: %w", err)
	}
	return K8sObject{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata": K8sObject{
			"name":      decisionPointServerOptionsConfigMapName(dep),
			"namespace": ns,
			"labels":    commonLabels(dep),
		},
		"data": map[string]string{
			"options.yaml": payload,
		},
	}, nil
}

// sidecarOptionsForRender maps consumer Options onto the upstream
// egresswire.SidecarOptions — the shared contract that drives
// egresswire.SidecarVolumes, DecisionPointContainer, and EnvoyContainer
// (issue #307). The ConfigMap-name fields (BootstrapConfigMapName /
// ServerOptionsConfigMapName) and ExtProcTCP are transport/volume-specific
// and are set by the callers; container builders never read the ConfigMap
// names. Consumer-specific composition (pod selectors, ingress posture,
// policy metadata) stays local: egresswire owns the sidecar containers,
// volumes, and mounts, per its package contract.
func sidecarOptionsForRender(opts Options) egresswire.SidecarOptions {
	sopts := egresswire.SidecarOptions{
		DecisionPointImage: opts.DefaultDecisionPointImage,
		EnvoyImage:         opts.DefaultEnvoyImage,
		ImagePullPolicy:    corev1.PullPolicy(opts.ImagePullPolicy),
		ProctorAddress:     opts.EgressProctorAddress,
		// This repo pins explicit sizing on every helper sidecar
		// (smallContainerResources rationale): GKE Autopilot would otherwise
		// default each container to 500m/2Gi/1Gi. The ephemeral-storage
		// entries are consumer-specific; upstream defaults omit them.
		DecisionPointResources: sidecarResourceRequirements(
			"50m", "64Mi", "128Mi", "250m", "256Mi", "256Mi"),
		EnvoyResources: sidecarResourceRequirements(
			"100m", "128Mi", "128Mi", "500m", "512Mi", "256Mi"),
		ProctorCAConfigMapName: opts.EgressProctorCAConfigMap,
	}
	if opts.egressGateEnabled() {
		sopts.Gate = egresswire.GateOptions{
			Address:     opts.EgressGateAddress,
			Namespace:   opts.EgressGateNamespace,
			CAConfigMap: opts.EgressGateCAConfigMap,
			Audience:    opts.EgressGateAudience,
		}
	}
	return sopts
}

// sidecarResourceRequirements builds the explicit resources block of an
// enforcement sidecar (GKE Autopilot: sidecars need explicit sizing, see
// smallContainerResources).
func sidecarResourceRequirements(cpuReq, memReq, ephemeralReq, cpuLim, memLim, ephemeralLim string) *corev1.ResourceRequirements {
	return &corev1.ResourceRequirements{
		Requests: corev1.ResourceList{
			corev1.ResourceCPU:              resource.MustParse(cpuReq),
			corev1.ResourceMemory:           resource.MustParse(memReq),
			corev1.ResourceEphemeralStorage: resource.MustParse(ephemeralReq),
		},
		Limits: corev1.ResourceList{
			corev1.ResourceCPU:              resource.MustParse(cpuLim),
			corev1.ResourceMemory:           resource.MustParse(memLim),
			corev1.ResourceEphemeralStorage: resource.MustParse(ephemeralLim),
		},
	}
}

// egresswireObject renders one typed upstream builder result (egresswire's
// corev1 containers/volumes and networkingv1 rules) into the K8sObject map
// representation the Bundle carries. Integral JSON numbers are normalized
// back to int so rendered manifests and in-memory consumers see the same
// concrete types the local literal builders always produced. A marshal or
// decode failure is unreachable for the builders' fixed shapes and is
// treated as a programming error.
func egresswireObject(v any) K8sObject {
	data, err := json.Marshal(v)
	if err != nil {
		panic(fmt.Sprintf("render: marshal upstream %T: %v", v, err))
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var obj K8sObject
	if err := dec.Decode(&obj); err != nil {
		panic(fmt.Sprintf("render: decode upstream %T: %v", v, err))
	}
	for k, val := range obj {
		obj[k] = jsonNumbersToInt(val)
	}
	return obj
}

// egresswireObjects renders a typed upstream list into K8sObject maps.
func egresswireObjects[V any](list []V) []K8sObject {
	out := make([]K8sObject, 0, len(list))
	for _, v := range list {
		out = append(out, egresswireObject(v))
	}
	return out
}

// jsonNumbersToInt rewrites the json.Number values produced by a UseNumber
// decode into Go ints (integral values) or float64s, so downstream
// consumers see the same concrete types as the pre-swap local literals.
// Homogeneous object lists are normalized to []K8sObject (the Bundle's
// convention for nested list fields like volumeMounts/ports/items/sources)
// and homogeneous string lists to []string (args/command), keeping
// assertions and downstream tooling unchanged.
func jsonNumbersToInt(v any) any {
	switch t := v.(type) {
	case json.Number:
		if i, err := t.Int64(); err == nil {
			return int(i)
		}
		f, err := t.Float64()
		if err != nil {
			panic(fmt.Sprintf("render: non-numeric JSON number %q", t.String()))
		}
		return f
	case map[string]any:
		for k, val := range t {
			t[k] = jsonNumbersToInt(val)
		}
		return t
	case []any:
		converted := make([]any, len(t))
		allObjects := len(t) > 0
		allStrings := len(t) > 0
		for i, val := range t {
			converted[i] = jsonNumbersToInt(val)
			if _, ok := converted[i].(map[string]any); !ok {
				allObjects = false
			}
			if _, ok := converted[i].(string); !ok {
				allStrings = false
			}
		}
		if allObjects {
			objs := make([]K8sObject, len(t))
			for i := range converted {
				objs[i] = converted[i].(K8sObject)
			}
			return objs
		}
		if allStrings {
			// Homogeneous string lists (args/command/capability drops) render
			// as []string, matching the pre-swap local literals.
			strs := make([]string, len(t))
			for i := range converted {
				strs[i] = converted[i].(string)
			}
			return strs
		}
		return converted
	default:
		return v
	}
}

// legacySidecarVolumeOrder is the volume order the rendered manifests
// carried before the pkg/egresswire swap (issue #307). egresswire.
// SidecarVolumes emits its own stable order; the reorder preserves the
// pre-swap volume order in the rendered manifests with no behavior impact —
// Kubernetes does not care about volume order.
var legacySidecarVolumeOrder = []string{
	"server-options",
	"envoy-bootstrap",
	"proctor-ca",
	"proctor-token",
	"kube-api-token",
	"decision-point-extproc",
	"egress-gate-token",
	"egress-gate-ca",
}

// reorderSidecarVolumes stably sorts upstream volumes into the legacy
// rendered order (names outside the legacy list sort last, keeping their
// relative order).
func reorderSidecarVolumes(vols []K8sObject) []K8sObject {
	rank := func(v K8sObject) int {
		name, _ := v["name"].(string)
		for i, n := range legacySidecarVolumeOrder {
			if n == name {
				return i
			}
		}
		return len(legacySidecarVolumeOrder)
	}
	sort.SliceStable(vols, func(i, j int) bool { return rank(vols[i]) < rank(vols[j]) })
	return vols
}

// reorderDecisionPointMounts restores the legacy decision-point container
// mount order (server-options, kube-api-token, proctor-ca, proctor-token,
// then the extproc UDS emptyDir last) for the same byte-identity
// constraint as reorderSidecarVolumes: upstream mounts the extproc
// directory second, the pre-swap render carried it last.
func reorderDecisionPointMounts(mounts []corev1.VolumeMount) []corev1.VolumeMount {
	legacy := []string{"server-options", "kube-api-token", "proctor-ca", "proctor-token", "decision-point-extproc"}
	rank := func(m corev1.VolumeMount) int {
		for i, n := range legacy {
			if n == m.Name {
				return i
			}
		}
		return len(legacy)
	}
	sort.SliceStable(mounts, func(i, j int) bool { return rank(mounts[i]) < rank(mounts[j]) })
	return mounts
}

// sidecarVolumesForRender returns the envoy sidecar-pair volumes via
// egresswire.SidecarVolumes. Dynamic mode keeps the full set — server-options,
// envoy bootstrap, the projected credential volumes (kube-api-token with the
// full client-go InClusterConfig trio; the proctor-ca/proctor-token
// authenticated-dial pair, mounted ONLY in decision-point), and in the UDS
// transport the pod-private decision-point-extproc emptyDir (decision-point
// mounts it writable, envoy read-only; no other container sees it) —
// reordered into the legacy manifest order; static mode keeps only the
// envoy-shaped subset (bootstrap ConfigMap + optional gate volumes),
// matching the pre-swap local builders byte-for-byte. It also restores the
// consumer-configurable proctor token audience: egresswire pins
// DefaultProctorTokenAudience on the projected volume, while this repo lets
// Options.EgressProctorTokenAudience override it (consumer-specific
// composition stays local).
//
// No NetworkPolicy rule backs either proctor volume: the TLS dial rides the
// existing namespace-scoped proctor :8443 rule, and the projected audience
// token is issued by the kubelet (no Kubernetes API egress) — do not
// "helpfully" widen any egress rule for these volumes (pinned by
// TestDynamicProctorTLSChannelNetworkPolicyUnchanged).
func sidecarVolumesForRender(bootstrapCMName, serverOptionsCMName string, extProcUDS bool, opts Options, dynamic bool) []K8sObject {
	sopts := sidecarOptionsForRender(opts)
	sopts.ExtProcTCP = !extProcUDS
	sopts.BootstrapConfigMapName = bootstrapCMName
	sopts.ServerOptionsConfigMapName = serverOptionsCMName
	vols := egresswireObjects(egresswire.SidecarVolumes(sopts))
	if !dynamic {
		// Static mode: the envoy sidecar only mounts its own bootstrap (plus
		// the gate volumes when gating); no server-options, no projected
		// decision-point credentials.
		keep := map[string]bool{
			egresswire.VolumeNameEnvoyBootstrap:  true,
			egresswire.VolumeNameEgressGateToken: true,
			egresswire.VolumeNameEgressGateCA:    true,
		}
		var out []K8sObject
		for _, v := range vols {
			if keep[v["name"].(string)] {
				out = append(out, v)
			}
		}
		return out
	}
	if opts.EgressProctorTokenAudience != egresswire.DefaultProctorTokenAudience {
		for _, v := range vols {
			if v["name"] != egresswire.VolumeNameProctorToken {
				continue
			}
			projected, _ := v["projected"].(K8sObject)
			sources, _ := projected["sources"].([]K8sObject)
			if len(sources) != 1 {
				continue
			}
			if sat, ok := sources[0]["serviceAccountToken"].(K8sObject); ok {
				sat["audience"] = opts.EgressProctorTokenAudience
			}
		}
	}
	return reorderSidecarVolumes(vols)
}

// smallContainerResources builds an explicit resources block for a helper
// container sharing the runner pod. Without explicit requests/limits, GKE
// Autopilot defaults every container to 500m CPU / 2Gi memory / 1Gi
// ephemeral-storage — across the helper sidecars (and the mostly-idle runner)
// that over-reserves multiple nodes' worth of capacity per runner pod. The
// agent sidecar is deliberately excluded: its resources come from the
// AgenticRunnerToolchain CRD.
func smallContainerResources(cpuReq, memReq, ephemeralReq, cpuLim, memLim, ephemeralLim string) K8sObject {
	return K8sObject{
		"requests": K8sObject{
			"cpu":               cpuReq,
			"memory":            memReq,
			"ephemeral-storage": ephemeralReq,
		},
		"limits": K8sObject{
			"cpu":               cpuLim,
			"memory":            memLim,
			"ephemeral-storage": ephemeralLim,
		},
	}
}

// podRequestsTotals computes the total requested resources of the rendered
// runner pod (CPU millicores, memory bytes, ephemeral-storage bytes) per the
// Kubernetes/Autopilot scheduling math: sum resources.requests across the
// restartable containers (plain containers plus initContainers with
// restartPolicy: Always), and for any one-shot (non-restartable) init
// containers take max(steady_state_sum, max_one_shot_init) per dimension.
// The render has no one-shot init containers today, so the formula reduces
// to the plain sum; the helper stays generic so future additions are counted
// correctly. known is false when any in-scope container renders without a
// requests block or carries an unparseable quantity: the true requests are
// then unknowable and the caller must omit rather than under-report. A
// requests block missing individual keys sums those dimensions as 0 (K8s
// treats unspecified request keys as 0).
func podRequestsTotals(containers []K8sObject, initContainers []K8sObject) (cpuMillis int64, memBytes int64, ephemeralBytes int64, known bool) {
	var steady, maxOneShot [3]int64
	for _, c := range containers {
		totals, ok := containerRequestTotals(c)
		if !ok {
			return 0, 0, 0, false
		}
		steady[0] += totals[0]
		steady[1] += totals[1]
		steady[2] += totals[2]
	}
	for _, c := range initContainers {
		totals, ok := containerRequestTotals(c)
		if !ok {
			return 0, 0, 0, false
		}
		if c["restartPolicy"] == "Always" {
			steady[0] += totals[0]
			steady[1] += totals[1]
			steady[2] += totals[2]
			continue
		}
		for i := range totals {
			if totals[i] > maxOneShot[i] {
				maxOneShot[i] = totals[i]
			}
		}
	}
	for i := range steady {
		if maxOneShot[i] > steady[i] {
			steady[i] = maxOneShot[i]
		}
	}
	return steady[0], steady[1], steady[2], true
}

// containerRequestTotals parses one rendered container's resources.requests
// block into {cpuMillis, memBytes, ephemeralBytes}. ok is false when the
// container has no resources block, no requests block, or an unparseable
// quantity. The requests map may be a K8sObject (literal builders and
// egresswireObject's typed decode, values string/json.Number) or the
// toolchain pass-through's map[string]string.
func containerRequestTotals(c K8sObject) ([3]int64, bool) {
	var totals [3]int64
	res, ok := c["resources"].(K8sObject)
	if !ok {
		return totals, false
	}
	var reqs map[string]any
	switch r := res["requests"].(type) {
	case K8sObject:
		reqs = make(map[string]any, len(r))
		for k, v := range r {
			reqs[k] = v
		}
	case map[string]string:
		reqs = make(map[string]any, len(r))
		for k, v := range r {
			reqs[k] = v
		}
	default:
		return totals, false
	}
	for i, key := range []string{"cpu", "memory", "ephemeral-storage"} {
		raw, exists := reqs[key]
		if !exists {
			continue
		}
		q, err := resource.ParseQuantity(containerRequestQuantityString(raw))
		if err != nil {
			return [3]int64{}, false
		}
		if i == 0 {
			totals[0] = q.MilliValue()
		} else {
			totals[i] = q.Value()
		}
	}
	return totals, true
}

// containerRequestQuantityString renders a request quantity value as the
// string resource.ParseQuantity expects.
func containerRequestQuantityString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	default:
		return fmt.Sprint(v)
	}
}

// buildDecisionPointSidecar renders the decision-point ext_proc native sidecar
// (initContainer with restartPolicy: Always, first in the sidecar pair) via
// the upstream egresswire.DecisionPointContainer builder (issue #307):
// args, ports, probes, security context, identity env, and mounts all come
// from egresswire, with the consumer-settled image, resources, allowlist, and
// transport supplied here. The byte-identity reorder keeps the extproc UDS
// mount last (upstream mounts it second); see reorderDecisionPointMounts.
// Caller identity (EGRESS_NAMESPACE / EGRESS_SERVICE_ACCOUNT / EGRESS_
// INSTANCE_ID) comes from the downward API inside egresswire: empty identity
// denies every non-static host, so the render must populate them.
func buildDecisionPointSidecar(allowlist []string, opts Options, extProcUDS bool) K8sObject {
	sopts := sidecarOptionsForRender(opts)
	sopts.AllowHosts = allowlist
	sopts.ExtProcTCP = !extProcUDS
	c := egresswire.DecisionPointContainer(sopts)
	c.VolumeMounts = reorderDecisionPointMounts(c.VolumeMounts)
	return egresswireObject(c)
}

// buildEnvoySidecar renders the Envoy forward-proxy native sidecar (init
// Container with restartPolicy: Always, second in the sidecar pair, after
// decision-point) via the upstream egresswire.EnvoyContainer builder (issue
// #307). Envoy binds loopback only (127.0.0.1:10000), so its startup/
// readiness checks are exec probes dialing the loopback listener. In static
// mode the render passes extProcUDS=false, which selects the no-socket
// mount shape (the TCP transport flag is the only UDS/opt-out axis the
// mount/volume builders know about; a static-mode envoy simply has no
// decision-point to talk to).
func buildEnvoySidecar(opts Options, extProcUDS bool) K8sObject {
	sopts := sidecarOptionsForRender(opts)
	sopts.ExtProcTCP = !extProcUDS
	return egresswireObject(egresswire.EnvoyContainer(sopts))
}

// agentrunnerContainerSecurityContext renders the EGR-09 container
// securityContext shared by the agent, github-auth, and runner containers:
// drop ALL capabilities (closing CAP_NET_RAW and CAP_NET_BIND_SERVICE, which
// together enabled the loopback DNS-rebinding path in EGR-10a), refuse
// privilege escalation, pin the image's own non-root user numerically (so
// kubelet accepts runAsNonRoot: true despite the symbolic `USER node` /
// `runner` / `minter` names in the Dockerfiles), and force the RuntimeDefault
// seccomp profile. Deliberately NOT readOnlyRootFilesystem: agent writes
// /tmp/agentrunner-pi-* and $HOME, runner writes /home/runner/_diag and /tmp
// (docs/SECURITY.md Pitfall #3).
func agentrunnerContainerSecurityContext(uid int) K8sObject {
	return K8sObject{
		"allowPrivilegeEscalation": false,
		"runAsNonRoot":             true,
		"runAsUser":                uid,
		"runAsGroup":               uid,
		"capabilities":             K8sObject{"drop": []string{"ALL"}},
		"seccompProfile":           K8sObject{"type": "RuntimeDefault"},
	}
}

func buildAutoscalingRunnerSet(
	dep *v1alpha1.AgenticRunnerDeployment,
	tc *v1alpha1.AgenticRunnerToolchain,
	mcps []resolvedMCPServer,
	ns, agentCMName string,
	opts Options,
	creds []credentialedEndpoint,
) K8sObject {
	runnerImage := dep.Spec.Runner.RunnerImage
	if runnerImage == "" {
		runnerImage = opts.DefaultRunnerImage
	}

	dynamic := dep.Spec.Agent.EgressMode() == v1alpha1.EgressModeDynamic
	extProcUDS := dynamic && !extProcTCPEnabled(dep)
	envoyBootstrapCMName := dep.Metadata.Name + "-envoy-bootstrap"
	brokerOn := ghBrokerEnabledFor(dep, opts)

	volumes := []K8sObject{
		{"name": "work", "emptyDir": K8sObject{}},
		{"name": "gh-token", "emptyDir": K8sObject{"medium": "Memory"}},
		{"name": "agent-config", "configMap": K8sObject{"name": agentCMName}},
	}
	// Envoy sidecar-pair volumes via egresswire.SidecarVolumes (issue #307):
	// dynamic mode renders the full set — server-options, the bootstrap
	// ConfigMap (envoy.yaml -> bootstrap.yaml remap), the projected credential
	// volumes, and in the UDS transport the pod-private ext_proc socket
	// emptyDir (decision-point mounts it writable, envoy read-only; no other
	// container sees it) — plus the gate credential volumes when gating; static
	// mode keeps only the envoy-shaped subset (bootstrap + gate volumes).
	volumes = append(volumes, sidecarVolumesForRender(envoyBootstrapCMName, decisionPointServerOptionsConfigMapName(dep), extProcUDS, opts, dynamic)...)

	// EGR-14a: one projected volume carries every credentialed endpoint's
	// bearer token (agent's token env vars are gone) plus the per-credential
	// SDS DiscoveryResponses (sds-<slug>.yaml, one file per endpoint,
	// issue #347). The token files and the SDS documents share one
	// directory (/var/run/secrets/egress-creds) — the EGR-01 same-directory
	// rotation invariant: kubelet swaps the projected symlinks inside
	// that directory and envoy's watched_directory SDS reload picks up the
	// rotation without a pod restart. Tokenless renders (len(creds) == 0)
	// render no volume at all (strict no-op, byte-identical).
	if len(creds) > 0 {
		volumes = append(volumes, credentialProxyVolume(envoyBootstrapCMName, creds))
	}

	// Every render points runner-side clients at the Envoy loopback listener
	// (EgressProxyPort, pinned to the bootstrap's hard-coded 10000).
	proxyPort := opts.EgressProxyPort
	proxyAddr := fmt.Sprintf("http://127.0.0.1:%d", proxyPort)
	noProxyHosts := []string{"localhost", "127.0.0.1", "::1"}
	javaNonProxyHosts := []string{"localhost", "127.0.0.1"}
	seenNoProxy := map[string]struct{}{"localhost": {}, "127.0.0.1": {}, "::1": {}}
	addNoProxy := func(rawURL string) {
		h := gatewayHost(rawURL)
		if h == "" || !isInternalHost(h) {
			return
		}
		if _, ok := seenNoProxy[h]; ok {
			return
		}
		seenNoProxy[h] = struct{}{}
		noProxyHosts = append(noProxyHosts, h)
		javaNonProxyHosts = append(javaNonProxyHosts, h)
	}
	addNoProxy(dep.Spec.Agent.Gateway.Endpoint)
	if dep.Spec.Agent.SessionSink != nil {
		addNoProxy(dep.Spec.Agent.SessionSink.Endpoint)
	}
	for _, m := range mcps {
		if m.runtime.URL != "" {
			addNoProxy(m.runtime.URL)
		}
	}
	if rh := remoteHTTPBuildCache(dep, opts.BuildCache); rh != nil {
		addNoProxy(rh.Endpoint)
	}
	// Gating-off byte-identical guarantee: runner and github-auth only receive
	// the loopback NO_PROXY set (proxyEnv below) when egress-gate is enabled;
	// agent keeps the full loopback + internal-host set.
	const loopbackNoProxy = "localhost,127.0.0.1,::1"
	noProxy := strings.Join(noProxyHosts, ",")
	// EGR-01 (1B-Gate): agent already proxies through the in-pod Envoy;
	// when gating is on, runner and github-auth do too (see below), so the
	// pod's only off-cluster egress path is Envoy -> egress-gate.
	agentEnv := proxyEnv(proxyAddr, noProxy)
	agentEnv = append(agentEnv,
		K8sObject{
			"name":  "JAVA_TOOL_OPTIONS",
			"value": fmt.Sprintf("-Dhttp.proxyHost=127.0.0.1 -Dhttp.proxyPort=%d -Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort=%d -Dhttp.nonProxyHosts=%s", proxyPort, proxyPort, strings.Join(javaNonProxyHosts, "|")),
		},
		K8sObject{"name": "AGENTRUNNER_ADDR", "value": fmt.Sprintf("127.0.0.1:%d", opts.AgentRunnerPort)},
		K8sObject{"name": "AGENTRUNNER_CONFIG", "value": "/etc/agentrunner/config.json"},
		K8sObject{"name": "AGENTRUNNER_MODE", "value": effectiveMode(dep)},
		K8sObject{"name": "PI_CODING_AGENT_DIR", "value": "/home/node/.pi/agent"},
		K8sObject{
			"name":  "AGENTRUNNER_CACHE_DIR",
			"value": SharedCachePath,
		},
	)

	// EGR-15b: broker-on renders point the agent's gh-shim and agentrunnerd
	// at the in-pod gh-broker over plain-HTTP loopback. The loopback address
	// is already inside the rendered NO_PROXY set, so the broker URL is
	// dialed directly (never through envoy). Broker-off renders gain nothing
	// here and stay byte-identical.
	if brokerOn {
		agentEnv = append(agentEnv, K8sObject{
			"name":  "AGENTRUNNER_GH_BROKER_URL",
			"value": ghBrokerURL(),
		})
	}

	// EGR-14a: AGENT_GATEWAY_TOKEN / SESSION_SINK_TOKEN /
	// AGENTRUNNER_MCP_TOKEN_* env vars are no longer rendered: those tokens
	// ride the envoy credential-injection proxy (see
	// envoy_credential_proxy.go). The runtime consumers degrade gracefully
	// to tokenless requests (piconfig omits the Authorization header;
	// metrics.go skips the header when the token is empty) and envoy
	// injects "Authorization: Bearer <token>" upstream.
	if dep.Spec.Agent.SessionSink != nil && dep.Spec.Agent.SessionSink.FlushIntervalSeconds > 0 {
		agentEnv = append(agentEnv, K8sObject{
			"name":  "AGENTRUNNER_SESSION_SINK_FLUSH_INTERVAL_SECONDS",
			"value": fmt.Sprintf("%d", dep.Spec.Agent.SessionSink.FlushIntervalSeconds),
		})
	}

	agentMounts := []K8sObject{
		{"name": "work", "mountPath": SharedWorkPath},
	}
	// EGR-15b: broker-off keeps the gh-token (minted GitHub token) mount in
	// the agent container; broker-on drops it — the token stays behind in
	// github-auth (whose readiness probe still gates on /tokens/token) and
	// gh/git traffic rides the broker instead. Slice order keeps the
	// broker-off render byte-identical.
	if !brokerOn {
		agentMounts = append(agentMounts, K8sObject{"name": "gh-token", "mountPath": "/tokens", "readOnly": true})
	}
	agentMounts = append(agentMounts, K8sObject{"name": "agent-config", "mountPath": "/etc/agentrunner", "readOnly": true})

	// Optional run-token auth (spec.agent.runAuthSecretRef): mount the Secret
	// read-only into both `agent` (agentrunnerd verifies the bearer token) and
	// `runner` (the composite action reads it to authenticate), pointing both
	// containers at the same file via AGENTRUNNER_RUN_TOKEN_FILE.
	runAuthTokenPath := ""
	if ref := dep.Spec.Agent.RunAuthSecretRef; ref != nil {
		key := ref.Key
		if key == "" {
			key = "token"
		}
		runAuthTokenPath = "/etc/agentrunner/run-token/" + key
		volumes = append(volumes, K8sObject{
			"name":   "run-token",
			"secret": K8sObject{"secretName": ref.Name},
		})
		agentEnv = append(agentEnv, K8sObject{
			"name":  "AGENTRUNNER_RUN_TOKEN_FILE",
			"value": runAuthTokenPath,
		})
		agentMounts = append(agentMounts, K8sObject{
			"name":      "run-token",
			"mountPath": "/etc/agentrunner/run-token",
			"readOnly":  true,
		})
	}

	if dep.Spec.BuildCacheRef != nil && opts.BuildCache != nil {
		cacheReadOnly := effectiveBuildCacheReadOnly(dep, opts.BuildCache)

		if opts.BuildCache.Spec.PersistentVolumeClaim != nil || opts.BuildCache.Spec.HostPath != nil {
			var subParts []string
			if s := strings.Trim(opts.BuildCache.Spec.SubPath, "/"); s != "" {
				subParts = append(subParts, s)
			}
			if s := strings.Trim(dep.Spec.BuildCacheRef.SubPath, "/"); s != "" {
				subParts = append(subParts, s)
			}
			effectiveSubPath := ""
			if len(subParts) > 0 {
				effectiveSubPath = path.Clean(strings.Join(subParts, "/"))
			}

			const buildCacheVolName = "build-cache"
			switch {
			case opts.BuildCache.Spec.PersistentVolumeClaim != nil:
				pvcSource := K8sObject{
					"claimName": opts.BuildCache.ResolvedClaimName(),
				}
				if cacheReadOnly {
					pvcSource["readOnly"] = true
				}
				volumes = append(volumes, K8sObject{
					"name":                  buildCacheVolName,
					"persistentVolumeClaim": pvcSource,
				})
			case opts.BuildCache.Spec.HostPath != nil:
				hpType := opts.BuildCache.Spec.HostPath.Type
				if hpType == "" {
					hpType = "DirectoryOrCreate"
				}
				volumes = append(volumes, K8sObject{
					"name": buildCacheVolName,
					"hostPath": K8sObject{
						"path": opts.BuildCache.Spec.HostPath.Path,
						"type": hpType,
					},
				})
			}

			cacheMount := K8sObject{
				"name":      buildCacheVolName,
				"mountPath": SharedCachePath,
			}
			if effectiveSubPath != "" {
				cacheMount["subPath"] = effectiveSubPath
			}
			if cacheReadOnly {
				cacheMount["readOnly"] = true
			}
			agentMounts = append(agentMounts, cacheMount)
		}

		if rh := remoteHTTPBuildCache(dep, opts.BuildCache); rh != nil {
			effectiveEndpoint := strings.TrimRight(strings.TrimSpace(rh.Endpoint), "/")
			if ep, ok := credentialedEndpointBySlug(creds, "build-cache"); ok {
				effectiveEndpoint = credentialProxyRewriteURL(ep)
			}
			prefix := remoteBuildCachePrefix(dep, opts.BuildCache, ns)
			// spec.remote.http.protocol (issue #441) selects which toolchain
			// env injection applies. All protocols reuse the same security
			// boundary computed above: on read-write pods the endpoint rides
			// the Envoy 127.0.0.1:10001 credential proxy (when the build-cache
			// credential is registered, mounting authSecretRef into envoy only),
			// and on readOnly pods effectiveEndpoint stays the direct endpoint
			// with no credential wiring. EGR-06 NetworkPolicy / NO_PROXY plumbing
			// is endpoint-based and protocol-independent.
			switch strings.TrimSpace(rh.Protocol) {
			case "", "bazel-remote":
				// Go: GOCACHEPROG against a bazel-remote CAS/AC endpoint.
				cmd := fmt.Sprintf("/usr/local/bin/gocacheprog --endpoint %s --prefix %s", effectiveEndpoint, prefix)
				if cacheReadOnly {
					cmd += " --read-only"
				}
				agentEnv = append(agentEnv, K8sObject{
					"name":  "GOCACHEPROG",
					"value": cmd,
				})
			case "webdav":
				// Rust: sccache WebDAV backend (/usr/local/bin/sccache is baked
				// into the rust toolchain image). sccache/opendal builds request
				// URLs as raw endpoint + '/' + rooted key path, so trim any
				// trailing slash the credentialed path preserved via
				// credentialProxyRewriteURL to avoid a doubled slash between the
				// base path and the key prefix (same defect class as the Gradle
				// arm below). The direct endpoint is already slash-free.
				agentEnv = append(agentEnv,
					K8sObject{"name": "RUSTC_WRAPPER", "value": "/usr/local/bin/sccache"},
					K8sObject{"name": "SCCACHE_WEBDAV_ENDPOINT", "value": strings.TrimRight(effectiveEndpoint, "/")},
					K8sObject{"name": "SCCACHE_WEBDAV_KEY_PREFIX", "value": prefix},
				)
				if cacheReadOnly {
					// sccache reads only SCCACHE_WEBDAV_RW_MODE for the WebDAV
					// backend cache mode (default READ_WRITE); there is no
					// SCCACHE_READ_ONLY setting (see sccache docs/Webdav.md).
					agentEnv = append(agentEnv, K8sObject{"name": "SCCACHE_WEBDAV_RW_MODE", "value": "READ_ONLY"})
				}
			case "http":
				// Java/Gradle: HttpBuildCache via the fail-open init script baked
				// into the java toolchain image at
				// /opt/agentrunner/gradle-init/cache.init.gradle and installed
				// into $GRADLE_HOME/init.d, which the baked `gradle` binary
				// auto-loads. The `./gradlew` wrapper resolves its own
				// distribution and does not read $GRADLE_HOME/init.d (and
				// /home/runner/_work is mounted at runtime), so wrapper-based
				// jobs must pass the script explicitly, e.g.
				// `gradle -I /opt/agentrunner/gradle-init/cache.init.gradle`.
				// No GRADLE_OPTS
				// wiring: GRADLE_OPTS is handed to the JVM as JVM arguments by
				// gradle/gradlew, so an "-I" flag there is JVM-fatal; Gradle has
				// no env-var-based init-script discovery. The init script enables
				// org.gradle.caching and the buildCache.remote(HttpBuildCache)
				// block from these env vars, so no separate --build-cache flag is
				// needed. HttpBuildCache
				// requires a trailing-slash namespace, so join the endpoint and
				// prefix cleanly instead of path.Join, which would collapse the
				// URL's "//". The direct endpoint was slash-trimmed above, but the
				// credentialed path (credentialProxyRewriteURL) preserves the base
				// path verbatim including any trailing slash, so trim again here to
				// avoid a doubled slash between base path and prefix.
				cacheURL := strings.TrimRight(effectiveEndpoint, "/")
				if p := strings.Trim(prefix, "/"); p != "" {
					cacheURL += "/" + p
				}
				cacheURL += "/"
				agentEnv = append(agentEnv,
					K8sObject{"name": "AGENTRUNNER_GRADLE_CACHE_URL", "value": cacheURL},
					K8sObject{"name": "AGENTRUNNER_GRADLE_CACHE_READONLY", "value": strconv.FormatBool(cacheReadOnly)},
				)
			}
		}
	}

	if dep.Spec.Agent.SystemPromptRef != nil {
		volumes = append(volumes, K8sObject{
			"name":      "system-prompt",
			"configMap": K8sObject{"name": dep.Spec.Agent.SystemPromptRef.ConfigMapName},
		})
		agentMounts = append(agentMounts, K8sObject{
			"name":      "system-prompt",
			"mountPath": "/etc/agentrunner/prompts",
			"readOnly":  true,
		})
	}

	agentSidecar := K8sObject{
		"name":            "agent",
		"image":           tc.Spec.Image,
		"imagePullPolicy": opts.ImagePullPolicy,
		"restartPolicy":   "Always",
		"command":         []string{"/usr/local/bin/agentrunnerd"},
		"env":             agentEnv,
		// EGR-09: drop all capabilities and privilege escalation, pinned to the
		// image's own numeric UID. No readOnlyRootFilesystem: agent writes
		// /tmp/agentrunner-pi-* and $HOME (docs/SECURITY.md Pitfall #3).
		"securityContext": agentrunnerContainerSecurityContext(agentSidecarUID),
		"volumeMounts":    agentMounts,
		"readinessProbe": K8sObject{
			"exec": K8sObject{
				"command": []string{"curl", "-fsS", fmt.Sprintf("http://127.0.0.1:%d/healthz", opts.AgentRunnerPort)},
			},
			"initialDelaySeconds": 1,
			"periodSeconds":       2,
		},
	}
	// Toolchain resources pass through to the agent sidecar as-is. When the
	// toolchain omits them entirely, the agent deliberately renders with no
	// resources block (on GKE Autopilot the platform defaults then apply);
	// sizing an arbitrary agent workload is left to the toolchain author
	// rather than defaulted here.
	if len(tc.Spec.Resources.Requests) > 0 || len(tc.Spec.Resources.Limits) > 0 {
		res := K8sObject{}
		if len(tc.Spec.Resources.Requests) > 0 {
			res["requests"] = tc.Spec.Resources.Requests
		}
		if len(tc.Spec.Resources.Limits) > 0 {
			res["limits"] = tc.Spec.Resources.Limits
		}
		agentSidecar["resources"] = res
	}

	var enforcementSidecars []K8sObject
	if dynamic {
		enforcementSidecars = []K8sObject{
			buildDecisionPointSidecar(mergedEgressAllowlist(dep, tc, mcps, opts), opts, extProcUDS),
			buildEnvoySidecar(opts, extProcUDS),
		}
	} else {
		// Static mode: exactly one enforcement native sidecar (envoy); the
		// allowlist lives in its generated bootstrap route config.
		enforcementSidecars = []K8sObject{
			buildEnvoySidecar(opts, false),
		}
	}
	if len(creds) > 0 {
		// EGR-14a: the egress-creds volume (bearer tokens + per-credential
		// sds-<slug>.yaml SDS documents) is mounted read-only into envoy ONLY — never into agent, runner,
		// github-auth, or decision-point (that is the whole point of
		// EGR-14a). buildEnvoySidecar delegates to egresswire.EnvoyContainer,
		// so the mount is appended locally here (sidecarVolumesForRender
		// style: consumer-local composition stays in this repo).
		for i := range enforcementSidecars {
			if enforcementSidecars[i]["name"] != "envoy" {
				continue
			}
			mounts, _ := enforcementSidecars[i]["volumeMounts"].([]K8sObject)
			enforcementSidecars[i]["volumeMounts"] = append(mounts, credentialProxyVolumeMount())
		}
	}

	ghAuthMounts := []K8sObject{
		{"name": "gh-token", "mountPath": "/tokens"},
	}
	var ghAuthEnv []K8sObject
	// githubAppRef (issue #417): opts.GitHubApp carries the CR resolved by
	// Render (name-matched, Validate'd, intent-vs-mode checked); the ref and
	// the inline githubApp* fields are mutually exclusive (AgentSpec.
	// Validate), so at most one of the two paths below renders. The CR path
	// renders the same gh-app-key volume/mount and env shapes as the inline
	// fields (resolveGitHubAppRefEnv mirrors resolveGitHubAppEnv's shapes).
	var ghApp *v1alpha1.AgenticRunnerGitHubApp
	if dep.Spec.Agent.GitHubAppRef != nil {
		ghApp = opts.GitHubApp
	}
	var ghKeyRef *v1alpha1.SecretRef
	if ghApp != nil {
		ghKeyRef = ghApp.Spec.PrivateKeySecretRef
	} else if dep.Spec.Agent.GitHubAppSecretRef != nil {
		ghKeyRef = dep.Spec.Agent.GitHubAppSecretRef
	}
	if ghKeyRef != nil {
		volumes = append(volumes, K8sObject{
			"name":   "gh-app-key",
			"secret": K8sObject{"secretName": ghKeyRef.Name},
		})
		ghAuthMounts = append(ghAuthMounts, K8sObject{
			"name":      "gh-app-key",
			"mountPath": "/run/secrets/gh-app",
			"readOnly":  true,
		})
		keyFile := ghKeyRef.Key
		if keyFile == "" {
			keyFile = "private-key.pem"
		}
		ghAuthEnv = append(ghAuthEnv, K8sObject{
			"name":  "GITHUB_APP_PRIVATE_KEY_PATH",
			"value": "/run/secrets/gh-app/" + keyFile,
		})
	}
	if ghApp != nil {
		if envObj, ok := resolveGitHubAppRefEnv("GITHUB_APP_ID", ghApp.Spec.AppID, ghApp.Spec.AppIDRef, "github_app_id"); ok {
			ghAuthEnv = append(ghAuthEnv, envObj)
		}
		if envObj, ok := resolveGitHubAppRefEnv("GITHUB_APP_INSTALLATION_ID", ghApp.Spec.InstallationID, ghApp.Spec.InstallationIDRef, "github_app_installation_id"); ok {
			ghAuthEnv = append(ghAuthEnv, envObj)
		}
	} else {
		if envObj, ok := resolveGitHubAppEnv("GITHUB_APP_ID", dep.Spec.Agent.GitHubAppID, "github_app_id", dep.Spec.Agent); ok {
			ghAuthEnv = append(ghAuthEnv, envObj)
		}
		if envObj, ok := resolveGitHubAppEnv("GITHUB_APP_INSTALLATION_ID", dep.Spec.Agent.GitHubInstallID, "github_app_installation_id", dep.Spec.Agent); ok {
			ghAuthEnv = append(ghAuthEnv, envObj)
		}
	}
	if repoName := extractRepoName(dep.Spec.Runner.GitHubConfigURL); repoName != "" {
		ghAuthEnv = append(ghAuthEnv, K8sObject{"name": "GITHUB_REPO_NAME", "value": repoName})
	}
	if brokerOn {
		// EGR-15b: wire the broker capability mode into the github-auth
		// sidecar (GH_BROKER_MODE, cmd/gh-broker). Render already validated
		// that GITHUB_REPO_NAME resolved (broker repo pinning is required).
		ghAuthEnv = append(ghAuthEnv, K8sObject{"name": "GH_BROKER_MODE", "value": ghBrokerModeFor(dep)})
	}
	if opts.egressGateEnabled() {
		// EGR-01 (1B-Gate): github-auth mints tokens with plain curl to
		// api.github.com (images/github-auth/github-token.sh honors
		// HTTPS_PROXY); route it through the in-pod Envoy -> egress-gate
		// tunnel so github-auth keeps working once 0.0.0.0/0 is gone. The
		// loopback-only NO_PROXY set (no internal-host carve-outs) matches
		// the runner container's gated proxy env below.
		ghAuthEnv = append(ghAuthEnv, proxyEnv(proxyAddr, loopbackNoProxy)...)
	}

	ghAuthSidecar := K8sObject{
		"name":            "github-auth",
		"image":           opts.DefaultGitHubAuthImage,
		"imagePullPolicy": opts.ImagePullPolicy,
		"restartPolicy":   "Always",
		"resources":       smallContainerResources("25m", "32Mi", "64Mi", "100m", "128Mi", "64Mi"),
		// EGR-09: same hardening as the agent sidecar; github-auth's `minter`
		// user is UID 1000. Not readOnlyRootFilesystem: refresh.sh may write
		// runtime state (Pitfall #3).
		"securityContext": agentrunnerContainerSecurityContext(agentSidecarUID),
		"volumeMounts":    ghAuthMounts,
		"readinessProbe": K8sObject{
			"exec": K8sObject{
				"command": []string{"test", "-s", "/tokens/token"},
			},
			"initialDelaySeconds": 1,
			"periodSeconds":       2,
		},
	}
	if len(ghAuthEnv) > 0 {
		ghAuthSidecar["env"] = ghAuthEnv
	}

	podSpec := K8sObject{
		"securityContext": K8sObject{
			"fsGroup":             SharedFSGroup,
			"fsGroupChangePolicy": "OnRootMismatch",
		},
		"initContainers": append(append([]K8sObject{}, enforcementSidecars...), ghAuthSidecar, agentSidecar),
		"volumes":        volumes,
	}
	if opts.egressGateEnabled() {
		// EGR-03: with the gate tunnel carrying all external name resolution
		// (the gate dials upstream by name), confine the pod's DNS to
		// cluster-internal names: dnsPolicy None + cluster-scoped dnsConfig
		// pinned to the operator-supplied cluster DNS IPs (see
		// EgressGateDNSLockdown for the rationale — kubelet does NOT fall
		// back to the node resolver for dnsPolicy None, so the nameservers
		// must be explicit). Gating off keeps the default
		// dnsPolicy: Cluster render byte-identical.
		podSpec["dnsPolicy"], podSpec["dnsConfig"] = EgressGateDNSLockdown(ns, opts.EgressGateDNSServers)
	}

	runnerContainer := K8sObject{
		"name":    "runner",
		"image":   runnerImage,
		"command": []string{"/home/runner/run.sh"},
		// Fixed and intentionally small (not configurable per
		// deployment): the stock runner only waits for jobs and runs the
		// thin `uses: ./action` step — the build/toolchain work happens in
		// the agent sidecar, whose headroom comes from the
		// AgenticRunnerToolchain resources (see docs/ONBOARDING.md sizing).
		"resources": smallContainerResources("100m", "512Mi", "1Gi", "1", "2Gi", "1Gi"),
		// EGR-09: harden the stock ARC runner container (user `runner`,
		// UID 1001). Not readOnlyRootFilesystem: ARC writes /home/runner/_diag
		// and /tmp (Pitfall #3).
		"securityContext": agentrunnerContainerSecurityContext(runnerContainerUID),
		"volumeMounts": []K8sObject{
			{"name": "work", "mountPath": SharedWorkPath},
		},
	}
	if runAuthTokenPath != "" {
		// The composite action presents the run token to agentrunnerd when
		// the file is present (AGENTRUNNER_RUN_TOKEN_FILE).
		runnerContainer["env"] = []K8sObject{
			{"name": "AGENTRUNNER_RUN_TOKEN_FILE", "value": runAuthTokenPath},
		}
		runnerContainer["volumeMounts"] = append(runnerContainer["volumeMounts"].([]K8sObject), K8sObject{
			"name":      "run-token",
			"mountPath": "/etc/agentrunner/run-token",
			"readOnly":  true,
		})
	}
	if opts.egressGateEnabled() {
		// EGR-01 (1B-Gate): proxy ARC's stock runner container through the
		// in-pod Envoy -> egress-gate tunnel as well: the runner's GitHub API
		// traffic (job handshake, cache/artifact SAS URLs dialed by actions
		// like upload-artifact and cache) must survive the 0.0.0.0/0 removal.
		// Appended after AGENTRUNNER_RUN_TOKEN_FILE when present.
		env, _ := runnerContainer["env"].([]K8sObject)
		runnerContainer["env"] = append(env, proxyEnv(proxyAddr, loopbackNoProxy)...)
	}
	podSpec["containers"] = []K8sObject{runnerContainer}
	if sa := strings.TrimSpace(dep.Spec.Runner.ServiceAccountName); sa != "" {
		// An explicit runner SA takes precedence over the decision-point SA on
		// the pod; buildDecisionPointRBAC binds that SA as a RoleBinding subject
		// so it keeps its egressgrants get/list/watch access.
		podSpec["serviceAccountName"] = sa
	} else if dynamic {
		podSpec["serviceAccountName"] = decisionPointServiceAccountName(dep)
	}
	// No container needs an API token in either mode: static mode has no
	// Kubernetes API consumer at all, and dynamic mode's decision-point gets
	// its credentials from the projected kube-api-token trio volume.
	podSpec["automountServiceAccountToken"] = false
	// Disable kubelet per-Service env injection (<SVC>_SERVICE_HOST/PORT for
	// every Service in the namespace) for the untrusted agent/runner
	// containers: namespace-recon surface and a collision hazard with CLI
	// tools that read same-named env vars. KUBERNETES_SERVICE_HOST/PORT are
	// still injected with service links disabled, so dynamic mode's decision
	// point keeps rest.InClusterConfig().
	podSpec["enableServiceLinks"] = false

	// Issue #498: pod_requests telemetry. Compute the rendered runner pod's
	// total requested resources and inject them into the agent sidecar (where
	// agentrunnerd runs) so session sinks can bill run cost from the pod's
	// actual requests instead of per-kind guesses.
	//
	// Issue #500: the scope is derived from the FINAL rendered pod spec —
	// every container in podSpec["containers"] plus every entry in
	// podSpec["initContainers"] — instead of a hand-assembled list, so a
	// container added to the pod spec in the future cannot silently escape
	// the sum. podRequestsTotals does the classification: plain containers
	// and initContainers with restartPolicy: Always (the native sidecars —
	// envoy in both modes, decision-point in dynamic mode, github-auth,
	// agent) sum into the steady state; any one-shot init container goes
	// through max(steady_sum, max_one_shot_init). This block runs after
	// podSpec["containers"] is set; env injection does not affect
	// resources, so the ordering is safe.
	//
	// Unknown => omit: when any in-scope container renders without a
	// requests block (the agent sidecar deliberately renders resource-less
	// when the toolchain omits them, so GKE Autopilot platform defaults
	// apply and the true requests are unknowable), no env is injected rather
	// than under-reporting. The listener container (listenerTemplate
	// Deployment) is not part of the runner pod and stays out of scope.
	podContainers, _ := podSpec["containers"].([]K8sObject)
	podInitContainers, _ := podSpec["initContainers"].([]K8sObject)
	if cpuMillis, memBytes, ephemeralBytes, known := podRequestsTotals(podContainers, podInitContainers); known {
		agentEnvOut, _ := agentSidecar["env"].([]K8sObject)
		agentSidecar["env"] = append(agentEnvOut,
			K8sObject{"name": "AGENTRUNNER_POD_REQUESTS_CPU_MILLIS", "value": strconv.FormatInt(cpuMillis, 10)},
			K8sObject{"name": "AGENTRUNNER_POD_REQUESTS_MEM_BYTES", "value": strconv.FormatInt(memBytes, 10)},
			K8sObject{"name": "AGENTRUNNER_POD_REQUESTS_EPHEMERAL_BYTES", "value": strconv.FormatInt(ephemeralBytes, 10)},
		)
	}

	// ARC v2 natively supports spec.listenerTemplate (the listener
	// Deployment's pod template; the injected container is named
	// `listener`). Without an explicit resources block, GKE Autopilot
	// defaults it to 500m CPU / 2Gi RAM per listener — across a scale-set
	// of listener Deployments that dwarfs actual usage (measured in
	// production: 0–1m CPU / 8–9 MiB per listener; see
	// docs/ONBOARDING.md → "Resource & timeout sizing (GKE Autopilot)").
	// Fixed and intentionally small (mirroring the runner container's note):
	// 50m/64Mi satisfies Autopilot's general-purpose minimums and its
	// 1:1–1:6.5 CPU:memory ratio, with burstable limits. The same block
	// carries cpu/memory/ephemeral-storage keys as every other helper
	// container (smallContainerResources).
	listenerResources := smallContainerResources("50m", "64Mi", "64Mi", "200m", "128Mi", "64Mi")
	// Per-deployment override (issue #376): spec.runner.listenerResources
	// replaces the default block's resources verbatim (toolchain-pass-through
	// style, like the agent sidecar): requests/limits pass through as-is, no
	// invented defaults, no key validation. Only the resources block is
	// overridden — the `listener` container name and the rest of the listener
	// template stay fixed by the render.
	if lr := dep.Spec.Runner.ListenerResources; lr != nil {
		res := K8sObject{}
		if len(lr.Requests) > 0 {
			res["requests"] = lr.Requests
		}
		if len(lr.Limits) > 0 {
			res["limits"] = lr.Limits
		}
		listenerResources = res
	}

	runnerSpec := K8sObject{
		"githubConfigUrl":    dep.Spec.Runner.GitHubConfigURL,
		"runnerScaleSetName": dep.Spec.Runner.RunnerScaleSetName,
		"minRunners":         dep.Spec.Runner.MinRunners,
		"maxRunners":         dep.Spec.Runner.MaxRunners,
		"template": K8sObject{
			"metadata": K8sObject{
				"labels": commonLabels(dep),
			},
			"spec": podSpec,
		},
		"listenerTemplate": K8sObject{
			"spec": K8sObject{
				"containers": []K8sObject{
					{"name": "listener", "resources": listenerResources},
				},
			},
		},
	}
	if dep.Spec.Runner.GitHubConfigSecret != "" {
		runnerSpec["githubConfigSecret"] = dep.Spec.Runner.GitHubConfigSecret
	}

	labels := commonLabels(dep)
	labels["app.kubernetes.io/version"] = opts.ARCVersion
	labels["app.kubernetes.io/part-of"] = "gha-rs"
	labels["app.kubernetes.io/component"] = "runner-scale-set"

	return K8sObject{
		"apiVersion": "actions.github.com/v1alpha1",
		"kind":       "AutoscalingRunnerSet",
		"metadata": K8sObject{
			"name":      dep.Spec.Runner.RunnerScaleSetName,
			"namespace": ns,
			"labels":    labels,
		},
		"spec": runnerSpec,
	}
}

// proxyEnv renders the six HTTP(S)_PROXY/NO_PROXY env entries (uppercase +
// lowercase variants) pointing in-pod clients at the Envoy loopback listener.
// agent receives the full NO_PROXY set (loopback + internal gateway/
// session-sink/MCP hosts); when egress-gate is enabled, runner and
// github-auth receive the loopback-only set (EGR-01).
func proxyEnv(proxyAddr, noProxy string) []K8sObject {
	return []K8sObject{
		{"name": "HTTP_PROXY", "value": proxyAddr},
		{"name": "HTTPS_PROXY", "value": proxyAddr},
		{"name": "NO_PROXY", "value": noProxy},
		{"name": "http_proxy", "value": proxyAddr},
		{"name": "https_proxy", "value": proxyAddr},
		{"name": "no_proxy", "value": noProxy},
	}
}

func resolveGitHubAppEnv(envName, inlineVal, key string, agent v1alpha1.AgentSpec) (K8sObject, bool) {
	if inlineVal != "" {
		return K8sObject{"name": envName, "value": inlineVal}, true
	}
	if agent.GitHubAppConfigMapRef != nil && agent.GitHubAppConfigMapRef.ConfigMapName != "" {
		return K8sObject{
			"name": envName,
			"valueFrom": K8sObject{
				"configMapKeyRef": K8sObject{
					"name":     agent.GitHubAppConfigMapRef.ConfigMapName,
					"key":      key,
					"optional": true,
				},
			},
		}, true
	}
	if agent.GitHubAppSecretRef != nil && agent.GitHubAppSecretRef.Name != "" {
		return K8sObject{
			"name": envName,
			"valueFrom": K8sObject{
				"secretKeyRef": K8sObject{
					"name":     agent.GitHubAppSecretRef.Name,
					"key":      key,
					"optional": true,
				},
			},
		}, true
	}
	return nil, false
}

// resolveGitHubAppRefEnv renders one github-auth App/Installation ID env
// entry for an AgenticRunnerGitHubApp CR field (issue #417), mirroring
// resolveGitHubAppEnv's inline shapes: the literal value wins; otherwise the
// ConfigMapKeyRef renders the identical configMapKeyRef valueFrom shape
// (optional: true). defaultKey is the inline-convention key
// ("github_app_id" / "github_app_installation_id"), used when the CR ref
// leaves key unset.
func resolveGitHubAppRefEnv(envName, literal string, ref *v1alpha1.ConfigMapKeyRef, defaultKey string) (K8sObject, bool) {
	if literal != "" {
		return K8sObject{"name": envName, "value": literal}, true
	}
	if ref != nil && ref.ConfigMapName != "" {
		key := ref.Key
		if key == "" {
			key = defaultKey
		}
		return K8sObject{
			"name": envName,
			"valueFrom": K8sObject{
				"configMapKeyRef": K8sObject{
					"name":     ref.ConfigMapName,
					"key":      key,
					"optional": true,
				},
			},
		}, true
	}
	return nil, false
}

func gatewayHost(endpoint string) string {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(u.Hostname()))
}

// credentialProxyGatedReachable reports whether the credential-proxy
// upstream dial to address has a NetworkPolicy path when egress gating is
// enabled. The gated policy opens exactly two shapes relevant here:
//   - loopback IP literals — traffic never leaves the pod netns, so the
//     NetworkPolicy never applies to it;
//   - cluster service DNS names (<svc>.<ns>.svc[.cluster.local]) —
//     buildNetworkPolicy opens those with namespaceSelector-scoped rules
//     (EGR-06), regardless of gating.
//
// Deliberately NOT the broader isInternalHost: single-label names,
// "host.docker.internal", ".svc"/".internal" suffixes, and private/RFC1918
// IP literals (e.g. a 10.0.0.5 private-VIP gateway) have no rule at all in
// a gated render — the 0.0.0.0/0 internet rule is replaced by the gate-only
// rule and the namespaceSelector rules never match — so the guard must
// reject them fail-closed instead of rendering a dial that blackholes.
func credentialProxyGatedReachable(address string) bool {
	if addr, err := netip.ParseAddr(address); err == nil {
		return addr.IsLoopback()
	}
	return clusterServiceNamespace(address) != ""
}

// CredentialProxyGatedReachable exports credentialProxyGatedReachable for
// pkg/doctor so the doctor check (k8s.egress_gate.credentialed_external_endpoint,
// issue #329) and the render-time EGR-14a gating guard can never drift about
// which credentialed endpoint addresses have an egress path under gating
// (same precedent as EgressGateDNSLockdown: render and doctor share one
// predicate).
func CredentialProxyGatedReachable(address string) bool {
	return credentialProxyGatedReachable(address)
}

func isInternalHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.IsLoopback() || addr.IsPrivate()
	}
	return !strings.Contains(h, ".") ||
		h == "host.docker.internal" ||
		strings.HasSuffix(h, ".svc.cluster.local") ||
		strings.HasSuffix(h, ".svc") ||
		strings.HasSuffix(h, ".internal")
}

func extractRepoName(configURL string) string {
	u, err := url.Parse(configURL)
	if err != nil {
		return ""
	}
	// Strip a single trailing ".git" so clone-style URLs like
	// https://github.com/<org>/<repo>.git yield the same repo name as the
	// canonical form; otherwise github-auth receives GITHUB_REPO_NAME
	// "<repo>.git" and the per-repo token mint 422s.
	path := strings.TrimSuffix(strings.Trim(u.Path, "/"), ".git")
	parts := strings.Split(path, "/")
	if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
		return parts[0] + "/" + parts[1]
	}
	return ""
}

// buildDecisionPointRBAC renders the namespace-scoped RBAC trio the
// envoy-backend decision-point authenticates as: a per-deployment ServiceAccount
// (all three names carry the deployment-name prefix so multiple envoy-backend
// deployments can share a namespace), a read-only Role with exactly
// get/list/watch on egressgrants.agentrunner.wrossmorrow.org (never the proctor's
// cluster CRUD), and the RoleBinding binding them. The grant scope keys on
// {namespace, serviceAccount}, so the grant-scope identity is per-deployment.
// An explicit spec.runner.serviceAccountName wins on the pod, so the projected
// kube-api-token (and the decision-point's EGRESS_SERVICE_ACCOUNT downward-API
// value) resolve to THAT SA: the RoleBinding therefore binds the explicit SA
// too (in addition to the default decision-point SA), so whichever SA the pod
// actually runs as can read egressgrants. The trio is always emitted so the
// default decision-point SA always exists.
func buildDecisionPointRBAC(dep *v1alpha1.AgenticRunnerDeployment, ns string) (K8sObject, K8sObject, K8sObject) {
	labels := commonLabels(dep)
	saName := decisionPointServiceAccountName(dep)
	roleName := decisionPointRoleName(dep)

	sa := K8sObject{
		"apiVersion": "v1",
		"kind":       "ServiceAccount",
		"metadata": K8sObject{
			"name":      saName,
			"namespace": ns,
			"labels":    labels,
		},
	}

	role := K8sObject{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "Role",
		"metadata": K8sObject{
			"name":      roleName,
			"namespace": ns,
			"labels":    labels,
		},
		"rules": []K8sObject{
			{
				"apiGroups": []string{egressGrantAPIGroup},
				"resources": []string{"egressgrants"},
				"verbs":     []string{"get", "list", "watch"},
			},
		},
	}

	binding := K8sObject{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "RoleBinding",
		"metadata": K8sObject{
			"name":      roleName,
			"namespace": ns,
			"labels":    labels,
		},
		"roleRef": K8sObject{
			"apiGroup": "rbac.authorization.k8s.io",
			"kind":     "Role",
			"name":     roleName,
		},
		"subjects": decisionPointBindingSubjects(dep, ns),
	}

	return sa, role, binding
}

// decisionPointBindingSubjects returns the RoleBinding subjects for the
// decision-point Role: the per-deployment decision-point SA, plus the explicit
// spec.runner.serviceAccountName when set (the pod — and thus the projected
// token and EGRESS_SERVICE_ACCOUNT — run as the explicit SA, which must have
// the same egressgrants access or the decision-point fails closed).
func decisionPointBindingSubjects(dep *v1alpha1.AgenticRunnerDeployment, ns string) []K8sObject {
	subjects := []K8sObject{
		{
			"kind":      "ServiceAccount",
			"name":      decisionPointServiceAccountName(dep),
			"namespace": ns,
		},
	}
	if sa := strings.TrimSpace(dep.Spec.Runner.ServiceAccountName); sa != "" {
		subjects = append(subjects, K8sObject{
			"kind":      "ServiceAccount",
			"name":      sa,
			"namespace": ns,
		})
	}
	return subjects
}

// egressProctorNamespace returns the namespace component of an
// EgressProctorAddress that is a cluster service DNS name
// (<svc>.<ns>.svc.<cluster-domain>), so the NetworkPolicy can scope proctor
// egress with a namespaceSelector instead of a bare port. Returns "" when the
// address is not a cluster-scoped name (caller skips the selector rule).
func egressProctorNamespace(address string) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(address))
	if err != nil {
		host = strings.TrimSpace(address)
	}
	return clusterServiceNamespace(host)
}

// clusterServiceNamespace returns the namespace component of a host that is a
// cluster service DNS name, or "" when the host is not cluster-scoped.
// Supported spellings (a trailing-dot FQDN form like
// gw.ns.svc.cluster.local. is normalized first):
//
//   - <svc>.<ns>.svc[.<cluster-domain>...] — the canonical form, with any
//     number of trailing cluster-domain labels (e.g.
//     gw.agentrunner-egress.svc.cluster.local);
//   - <svc>.<ns>.svc — the bare three-label form without a trailing cluster
//     domain ("svc" is the last label).
//
// Matching is positional: for the canonical form parts[len-3] must be exactly
// "svc" and the namespace label parts[len-4] must be non-empty; for the bare
// form parts[2] must be "svc" and parts[1] must be non-empty. Spellings
// where "svc" is not in the suffix position — e.g. a single-label cluster
// domain like gw.ns.svc.local — are NOT recognized and return "" (the
// endpoint is then treated as external). Used both for proctor addresses and
// for gateway/session-sink/MCP endpoint hostnames (EGR-06).
func clusterServiceNamespace(host string) string {
	parts := strings.Split(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), "."), ".")
	if len(parts) == 3 {
		if parts[2] == "svc" && parts[1] != "" {
			return parts[1]
		}
		return ""
	}
	if len(parts) < 4 || parts[len(parts)-3] != "svc" || parts[len(parts)-4] == "" {
		return ""
	}
	return parts[len(parts)-4]
}

// validateEgressDNSAllowCIDRs rejects malformed CIDRs in
// --egress-dns-allow-cidrs before they are rendered into the port-53 egress
// rule (same fail-at-render-time convention as the Kubernetes-API CIDRs).
// Empty/whitespace-only entries are skipped (the render drops them too).
func validateEgressDNSAllowCIDRs(cidrs []string) error {
	for _, c := range cidrs {
		trimmed := strings.TrimSpace(c)
		if trimmed == "" {
			continue
		}
		if _, _, err := net.ParseCIDR(trimmed); err != nil {
			return fmt.Errorf("invalid egress-dns-allow-cidr %q: %w", c, err)
		}
	}
	return nil
}

// validateKubernetesAPIEgressCIDRs rejects malformed CIDRs before they are
// rendered into the egress NetworkPolicy, so an invalid
// --kubernetes-api-egress-cidrs value fails at render time instead of at
// kubectl apply time. Empty/whitespace-only entries are skipped (the render
// already drops them); the fail-closed strict placeholder is internal and not
// part of user input.
func validateKubernetesAPIEgressCIDRs(cidrs []string) error {
	for _, c := range cidrs {
		trimmed := strings.TrimSpace(c)
		if trimmed == "" {
			continue
		}
		if _, _, err := net.ParseCIDR(trimmed); err != nil {
			return fmt.Errorf("invalid kubernetes-api-egress-cidr %q: %w", c, err)
		}
	}
	return nil
}

// egressProctorPort returns the TCP port of an EgressProctorAddress
// (host:port). decision-point reports to the central proctor from the agent
// pod, so envoy-backend renders must allow this port in the egress
// NetworkPolicy. Returns 0 for a missing/invalid port.
func egressProctorPort(address string) int {
	_, portStr, err := net.SplitHostPort(strings.TrimSpace(address))
	if err != nil {
		return 0
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p <= 0 || p > 65535 {
		return 0
	}
	return p
}

// strictPrivateBlockEnabled reports whether the strict private block (EGR-05b)
// applies to opts: default-on unless EgressStrictPrivateBlock is explicitly
// set to false. Must be called on defaulted options (Render applies
// withDefaults before any render path).
func strictPrivateBlockEnabled(opts Options) bool {
	return opts.EgressStrictPrivateBlock == nil || *opts.EgressStrictPrivateBlock
}

// The CIDR subtraction helpers (carveAllowedCIDRs and friends) were removed
// with the issue #307 egresswire swap: InternetEgressRule performs the
// PrivateAllowCIDRs carve via upstream egresswire.CarveAllowedCIDRs, which
// carries its own unit tests. The local strictPrivateBlockCIDRs /
// metadataBlockCIDRs lists above stay as the render-posture test oracle.

// buildNetworkPolicy renders the runner egress NetworkPolicy with
// policyTypes [Ingress, Egress] and no ingress rules: all pod-to-pod ingress
// is default-denied (EGR-07a; K8s CNIs exempt node-local kubelet probes). The
// envoy-shaped
// policy (443 + endpoint ports, always scoped to exclude the cloud-metadata
// CIDRs and, under strict mode, additionally RFC1918) applies to every
// render. The UDP/TCP 53 rule is scoped to cluster DNS (kube-dns pods via
// namespaceSelector + podSelector, plus the GKE NodeLocal DNSCache
// 169.254.20.10/32 link-local address and any --egress-dns-allow-cidrs
// overrides) so raw :53 sockets cannot use external attacker-controlled
// nameservers as an exfiltration/C2 channel that never touches Envoy
// (EGR-02). DNS tunneling through legit cluster DNS resolution is the
// separate EGR-03 architectural item, not solved here. The internet-facing
// rule stays IPv4-scoped (0.0.0.0/0): no ::/0 egress is ever added, matching
// Envoy's V4_ONLY resolver — IPv6 egress is denied by absence. Dynamic mode
// additionally renders: (a) TCP 443 egress to each configured Kubernetes-API
// CIDR (grant watch) — empty list renders nothing unless strict mode, which
// gets the fail-closed unroutable placeholder 192.0.2.1/32; and (b) TCP
// egress to the proctor namespace via namespaceSelector (+ podSelector for the
// proctor pods). In-cluster gateway/session-sink/MCP endpoints
// (<svc>.<ns>.svc...) get dedicated namespaceSelector rules for their ports
// (EGR-06), so the internet-wide rule carries only 443 + genuinely external
// endpoint ports. In strict mode the proctor port stays out of the generic
// internet rule so the namespaceSelector proctor rule is its only egress path.
// When the opt-in egress-gate (EGR-01 1B-Gate) is enabled, the internet-wide
// 0.0.0.0/0 rule is REPLACED (not merely joined) by a TCP egress rule to the
// gate Service on the gate port (gate namespace via namespaceSelector,
// egress-gate pods via podSelector): every internet-facing dial rides the
// in-pod Envoy -> egress-gate tunnel, so no 0.0.0.0/0 remains anywhere in
// the pod policy and `curl --noproxy '*'` cannot escape on :443. Without the
// gate rule Envoy's TLS dial to the gate — a ClusterIP the strict private
// block excludes and a port outside the 443 allowlist — would fail closed
// and cut off all egress.
func buildNetworkPolicy(dep *v1alpha1.AgenticRunnerDeployment, ns string, endpointPorts []int, clusterEndpoints []clusterEgressEndpoint, opts Options) K8sObject {
	dynamic := dep.Spec.Agent.EgressMode() == v1alpha1.EgressModeDynamic

	// DNS egress (EGR-02): scoped to cluster DNS so port 53 never reaches
	// 0.0.0.0/0. The rule is rendered by egresswire.ScopedDNSRuleWithOptions
	// (issue #307) with NoNodeLocalDNS: this repo never renders the
	// node-local-dns pod peer (clusters using NodeLocal DNSCache go through
	// the GKE link-local address below instead). The kube-dns selector is
	// generic (CNI-agnostic: kube-system namespace + k8s-app=kube-dns pods,
	// no vendor CRDs); custom upstream resolvers arrive via
	// EgressDNSAllowCIDRs (--egress-dns-allow-cidrs).
	dnsRule := egresswire.ScopedDNSRuleWithOptions(egresswire.ScopedDNSOptions{
		NoNodeLocalDNS: true,
		ExtraCIDRs:     append([]string{gkeNodeLocalDNSCacheCIDR}, opts.EgressDNSAllowCIDRs...),
	})
	egress := []K8sObject{egresswireObject(dnsRule)}

	// EGR-01 (1B-Gate): when egress-gate is enabled, the internet-wide
	// portsRule is dropped entirely — the scoped gate rule rendered below is
	// the pod's only path off-cluster (agent/runner/github-auth all proxy
	// through the in-pod Envoy, which tunnels to the gate), so no 0.0.0.0/0
	// remains anywhere in the rendered policy. Gating off keeps today's
	// render byte-identical.
	if !opts.egressGateEnabled() {
		// The rule is rendered by egresswire.InternetEgressRule (issue #307):
		// 443 + endpoint ports to 0.0.0.0/0 (IPv4-scoped, no ::/0, matching
		// Envoy's V4_ONLY resolver), the metadata /32s excepted in every render
		// (EGR-04) so a compromised agent cannot reach IMDS or the IPv6 IMDS
		// directly, bypassing Envoy; strict mode (default-on, EGR-05b)
		// additionally excepts RFC1918/link-local/CGNAT, with
		// EgressPrivateAllowCIDRs carved back out (the metadata /32s are never
		// carved, so IMDS stays blocked even under an over-broad allow).
		// NoPort80 keeps this repo's ratified 443-only posture: the implicit TCP
		// 80 entry stays suppressed (the opt-out also refuses a stray 80 via
		// the extras path) — do not drop it without an explicit posture
		// decision. The posture is ratified end-to-end (issue #310): ungated
		// renders hard-fail external endpoints on implicit/explicit :80 (any
		// scheme) in Render before this rule is built, and doctor's
		// k8s.egress_gate.external_non443_endpoint check WARNs on the gated
		// equivalents, so a stray 80 can never render an Envoy route without a
		// NetworkPolicy path behind it.
		extraPorts := make([]int32, 0, len(endpointPorts))
		for _, p := range endpointPorts {
			extraPorts = append(extraPorts, int32(p))
		}
		egress = append(egress, egresswireObject(egresswire.InternetEgressRule(egresswire.InternetEgressOptions{
			NoPort80:           true,
			ExtraPorts:         extraPorts,
			StrictPrivateBlock: opts.EgressStrictPrivateBlock,
			PrivateAllowCIDRs:  opts.EgressPrivateAllowCIDRs,
		})))
	}

	// In-cluster endpoint egress (EGR-06): gateway/session-sink/MCP endpoints
	// whose host is a cluster service DNS name (<svc>.<ns>.svc...) get a
	// dedicated rule scoped to the endpoint's namespace via namespaceSelector,
	// instead of joining the internet-wide portsRule above (or, under
	// egress-gate, the in-pod Envoy tunnel). Each rule carries exactly the
	// endpoint's port, so a custom port like 8443 on an in-cluster gateway
	// never opens :8443 to 0.0.0.0/0 for unrelated hosts.
	for _, ce := range clusterEndpoints {
		egress = append(egress, K8sObject{
			"ports": []K8sObject{{"protocol": "TCP", "port": ce.port}},
			"to": []K8sObject{
				{
					"namespaceSelector": K8sObject{
						"matchLabels": map[string]string{
							"kubernetes.io/metadata.name": ce.namespace,
						},
					},
				},
			},
		})
	}

	// Egress-gate egress (EGR-01 1B-Gate): when the opt-in gate is enabled,
	// the in-pod Envoy dials the gate Service ClusterIP on the gate port and
	// the internet-wide 0.0.0.0/0 rule was dropped above, so this rule is the
	// pod's sole path off-cluster. The gate ClusterIP sits in the RFC1918
	// service CIDR — excluded by the strict private block — so this rule must
	// exist regardless of mode or the strict private block. It is scoped by
	// namespaceSelector
	// (the gate namespace) + podSelector (egress-gate pods, per
	// addons/egress-gate/deploy) so the gate port is never opened to
	// 0.0.0.0/0.
	if opts.egressGateEnabled() {
		if _, gatePort, err := opts.parseEgressGateTarget(); err == nil {
			egress = append(egress, K8sObject{
				"ports": []K8sObject{{"protocol": "TCP", "port": gatePort}},
				"to": []K8sObject{
					{
						"namespaceSelector": K8sObject{
							"matchLabels": map[string]string{
								"kubernetes.io/metadata.name": opts.egressGateSelectorNamespace(),
							},
						},
						"podSelector": K8sObject{
							"matchLabels": map[string]string{
								"app.kubernetes.io/name": "egress-gate",
							},
						},
					},
				},
			})
		}
	}

	// Egress-sink egress: when the optional ALS sink (future-addons.md
	// §3.4) is enabled, the in-pod Envoy streams structured access-log
	// protobufs to the sink Service on the sink port. Like the gate rule,
	// the sink ClusterIP sits in RFC1918 service CIDR space (excluded by
	// the strict private block, default-on) and the gated render has no
	// 0.0.0.0/0 rule, so this rule must exist in EVERY mode and regardless
	// of egressGateEnabled / strict-private-block, or Envoy's h2c dials to
	// the sink would fail closed and the audit trail would go dark. Scoped
	// by namespaceSelector (sink namespace via egressSinkSelectorNamespace,
	// the same derivation as the gate rule) + podSelector (egress-sink
	// pods) so the sink port is never opened to 0.0.0.0/0.
	if opts.egressSinkEnabled() {
		if _, sinkPort, err := opts.parseEgressSinkTarget(); err == nil {
			egress = append(egress, K8sObject{
				"ports": []K8sObject{{"protocol": "TCP", "port": sinkPort}},
				"to": []K8sObject{
					{
						"namespaceSelector": K8sObject{
							"matchLabels": map[string]string{
								"kubernetes.io/metadata.name": opts.egressSinkSelectorNamespace(),
							},
						},
						"podSelector": K8sObject{
							"matchLabels": map[string]string{
								"app.kubernetes.io/name": "egress-sink",
							},
						},
					},
				},
			})
		}
	}

	if dynamic {
		// Kubernetes-API server egress for the grant watch. Unconfigured +
		// strict: fail-closed unroutable placeholder so an unconfigured
		// cluster denies grants instead of silently widening access. The
		// placeholder is emitted only in strict mode to avoid breaking
		// non-strict deployments (whose 443 rule is unscoped today).
		var cidrs []string
		for _, c := range opts.KubernetesAPIEgressCIDRs {
			if trimmed := strings.TrimSpace(c); trimmed != "" {
				cidrs = append(cidrs, trimmed)
			}
		}
		if len(cidrs) == 0 && strictPrivateBlockEnabled(opts) {
			cidrs = []string{failClosedKubernetesAPIPlaceholderCIDR}
		}
		if len(cidrs) > 0 {
			to := make([]K8sObject, 0, len(cidrs))
			for _, c := range cidrs {
				to = append(to, K8sObject{"ipBlock": K8sObject{"cidr": c}})
			}
			egress = append(egress, K8sObject{
				"ports": []K8sObject{{"protocol": "TCP", "port": 443}},
				"to":    to,
			})
		}

		// Proctor egress scoped to the proctor's namespace (default
		// agentrunner-egress); namespace is overridable via the proctor
		// address. Skipped for non-cluster DNS addresses. The podSelector
		// further narrows egress to proctor pods rather than every pod in the
		// namespace (EGR-06). The v0.2.0 authenticated decision-point ->
		// proctor TLS dial (--proctor-ca / --proctor-token) rides this same
		// :8443 rule, and the projected audience token is issued by the
		// kubelet (no Kubernetes API egress), so the authenticated channel
		// must NOT add or widen any egress rule here (pinned by
		// TestDynamicProctorTLSChannelNetworkPolicyUnchanged). The pod labels
		// below were verified against the upstream chart (wrossmorrow/agentrunner-envoyegress
		// deploy/proctor-deployment.yaml pod template labels); if you deploy a
		// fork with different pod labels, adjust both here and the
		// verification step in docs/ONBOARDING.md — otherwise the scoped proctor
		// rule matches no pods and decision-point sidecars fail closed with no
		// egress path to the proctor at all.
		if pp := egressProctorPort(opts.EgressProctorAddress); pp > 0 {
			if pns := egressProctorNamespace(opts.EgressProctorAddress); pns != "" {
				egress = append(egress, K8sObject{
					"ports": []K8sObject{{"protocol": "TCP", "port": pp}},
					"to": []K8sObject{
						{
							"namespaceSelector": K8sObject{
								"matchLabels": map[string]string{
									"kubernetes.io/metadata.name": pns,
								},
							},
							"podSelector": K8sObject{
								"matchLabels": map[string]string{
									"app.kubernetes.io/name":      "agentrunner-envoyegress",
									"app.kubernetes.io/component": "proctor",
								},
							},
						},
					},
				})
			}
		}
	}

	return K8sObject{
		"apiVersion": "networking.k8s.io/v1",
		"kind":       "NetworkPolicy",
		"metadata": K8sObject{
			"name":      dep.Metadata.Name + "-egress",
			"namespace": ns,
			"labels":    commonLabels(dep),
		},
		"spec": K8sObject{
			"podSelector": K8sObject{
				"matchLabels": map[string]string{
					"agentrunner.wrossmorrow.org/deployment": dep.Metadata.Name,
				},
			},
			// EGR-07a: default-deny all pod-to-pod ingress on the runner pod.
			// In opt-in dynamic mode the decision-point sidecar binds
			// 0.0.0.0:8443 (unauthenticated h2c ext_proc) and :9090 (metrics)
			// on the shared pod network; without an Ingress policyType any
			// other pod could reach them. This shield applies to the default
			// TCP mode: with spec.agent.egress.extProcUnixSocket the
			// decision-point's ext_proc listener moves off the pod network
			// entirely onto a pod-private Unix socket (no listener left to
			// shield), and the same default-deny posture still covers the
			// :9090 metrics listener. No ingress rules are rendered, so
			// all pod-to-pod ingress is denied (K8s CNIs exempt node-local
			// kubelet probes, so startup/readiness/liveness probes are
			// unaffected). The policy applies in both static and dynamic
			// modes: there is no listener risk in static mode, and the
			// uniform posture is simpler. The residual same-pod agent ->
			// 127.0.0.1 exposure is EGR-07b, out of scope here.
			"policyTypes": []string{"Ingress", "Egress"},
			"egress":      egress,
		},
	}
}

func buildARCRBAC(dep *v1alpha1.AgenticRunnerDeployment, ns string, opts Options) (K8sObject, K8sObject) {
	name := dep.Spec.Runner.RunnerScaleSetName + "-arc-manager"
	labels := commonLabels(dep)

	role := K8sObject{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "Role",
		"metadata": K8sObject{
			"name":      name,
			"namespace": ns,
			"labels":    labels,
		},
		"rules": arcManagerRoleRuleObjects(),
	}

	binding := K8sObject{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "RoleBinding",
		"metadata": K8sObject{
			"name":      name,
			"namespace": ns,
			"labels":    labels,
		},
		"roleRef": K8sObject{
			"apiGroup": "rbac.authorization.k8s.io",
			"kind":     "Role",
			"name":     name,
		},
		"subjects": []K8sObject{
			{
				"kind":      "ServiceAccount",
				"name":      opts.ARCControllerServiceAccount,
				"namespace": opts.ARCControllerNamespace,
			},
		},
	}

	return role, binding
}

// PolicyRule mirrors one rbac.authorization.k8s.io/v1 PolicyRule: the shape
// shared by the rendered arc-manager Role and the chart-installed RBAC
// delegator ClusterRole.
type PolicyRule struct {
	APIGroups []string `json:"apiGroups,omitempty"`
	Resources []string `json:"resources,omitempty"`
	Verbs     []string `json:"verbs,omitempty"`
}

// ARCManagerRoleRules is the single source of truth for the RBAC rule set of
// the per-deployment Role/<runnerScaleSetName>-arc-manager (and, by contract,
// of the chart-installed <fullname>-rbac-delegator ClusterRole that the
// controller impersonates when it applies that Role — issue #428).
//
// The verbs mirror upstream ARC v2's manager_role.yaml, which genuinely needs
// secrets [create delete get list patch update] in the runner namespace to
// manage per-runner token Secrets. The controller ClusterRole deliberately
// holds no secrets read verbs (issue #417), so the controller cannot create or
// update this Role itself: Kubernetes' privilege-escalation check rejects any
// Role granting verbs its creator lacks. The chart therefore installs the
// delegator identity holding exactly this rule set, and the controller applies
// only Role/RoleBinding objects through it (--rbac-impersonate-as).
//
// pkg/controller/clusterrole_arcmanager_test.go is the drift gate: it fails if
// this rule set grows a verb the delegator ClusterRole does not hold in either
// manifest copy.
func ARCManagerRoleRules() []PolicyRule {
	return []PolicyRule{
		{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"create", "delete", "get"}},
		{APIGroups: []string{""}, Resources: []string{"pods/status"}, Verbs: []string{"get"}},
		{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"create", "delete", "get", "list", "patch", "update"}},
		{APIGroups: []string{""}, Resources: []string{"serviceaccounts"}, Verbs: []string{"create", "delete", "get", "patch", "update"}},
		{APIGroups: []string{"rbac.authorization.k8s.io"}, Resources: []string{"roles", "rolebindings"}, Verbs: []string{"create", "delete", "get", "list", "patch", "update", "watch"}},
	}
}

// arcManagerRoleRuleObjects renders ARCManagerRoleRules as the []K8sObject rule
// list embedded in the arc-manager Role manifest.
func arcManagerRoleRuleObjects() []K8sObject {
	rules := ARCManagerRoleRules()
	out := make([]K8sObject, 0, len(rules))
	for _, rule := range rules {
		out = append(out, K8sObject{
			"apiGroups": append([]string(nil), rule.APIGroups...),
			"resources": append([]string(nil), rule.Resources...),
			"verbs":     append([]string(nil), rule.Verbs...),
		})
	}
	return out
}

func commonLabels(dep *v1alpha1.AgenticRunnerDeployment) map[string]string {
	return map[string]string{
		"app.kubernetes.io/managed-by":           "agentrunner",
		"agentrunner.wrossmorrow.org/deployment": dep.Metadata.Name,
		"agentrunner.wrossmorrow.org/toolchain":  dep.Spec.ToolchainRef.Name,
		"actions.github.com/scale-set":           dep.Spec.Runner.RunnerScaleSetName,
	}
}
