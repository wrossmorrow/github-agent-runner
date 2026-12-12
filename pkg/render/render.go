// Package render compiles AgenticRunnerDeployment and AgenticRunnerToolchain
// resources into ARC v2 AutoscalingRunnerSet, ConfigMap, and NetworkPolicy
// Kubernetes manifests.
package render

import (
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

	"github.com/wrossmorrow/github-agent-runner/api/v1alpha1"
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
	DefaultEgressProxyPort        = 10000
	DefaultEgressProctorAddress   = "agentrunner-envoyegress.agentrunner-egress.svc.cluster.local:8443"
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
	DefaultDecisionPointImage         = "ghcr.io/wrossmorrow/agentrunner-envoyegress-decision-point:latest"
	SharedWorkPath                    = "/home/runner/_work"
	SharedCachePath                   = SharedWorkPath + "/_cache"
	SharedFSGroup                     = 1001

	// egressGrantAPIGroup is the API group of the EgressGrant CRD the
	// decision-point watches in its own namespace.
	egressGrantAPIGroup = "egress.agentrunner.dev"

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
	// --extproc-unix-socket, always passed since v0.1.0+).
	decisionPointExtProcUDSPath = "/var/run/decision-point/extproc.sock"
	// decisionPointExtProcUDSDir is the shared emptyDir mount path for the
	// UDS: decision-point mounts it writable (readOnlyRootFilesystem: true),
	// envoy mounts it readOnly; no other container mounts it.
	decisionPointExtProcUDSDir = "/var/run/decision-point"
	// decisionPointProctorCAMountPath is where the proctor-ca ConfigMap
	// (key ca.crt) is mounted in the decision-point container, pinned for the
	// v0.2.0 authenticated decision-point -> proctor dial. It is deliberately
	// nested inside the read-only /etc/envoyegress server-options mount (same
	// pattern the upstream deploy/decision-point.yaml reference manifest
	// ships); nested mounts are a supported kubelet volumeMount shape.
	decisionPointProctorCAMountPath = "/etc/envoyegress/proctor-ca"
	// decisionPointProctorTokenDir is where the projected
	// serviceAccountToken volume (audience
	// DefaultEgressProctorTokenAudience, path "token") is mounted in the
	// decision-point container. Token separation: the projected proctor token
	// and the kube-api-token API credentials are separate volumes, both
	// mounted ONLY in decision-point — never envoy, agent, or runner — so a
	// leaked proctor token cannot authenticate to the Kubernetes API and vice
	// versa.
	decisionPointProctorTokenDir = "/var/run/secrets/agentrunner/proctor-token"
	// envoyHealthPort is the decision-point /healthz port (internal/healthz).
	envoyHealthPort = 8080
	// envoySidecarUID/GID is the envoy image's own non-root user; GKE
	// Autopilot rejects root containers, so the envoy sidecar is pinned to it.
	envoySidecarUID = 101
	// decisionPointUID is the decision-point image's non-root user
	// (USER 65532:65532, matching images/controller/Dockerfile and
	// addons/usage-sink/Dockerfile); pinned numerically so runAsNonRoot
	// compliance is self-contained in the pod spec.
	decisionPointUID = 65532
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

// strictPrivateBlockCIDRs are the ranges --egress-strict-private-block
// (default-on, EGR-05b) denies by absence (deny-by-absence: the egress rules
// simply exclude them, and Egress-only NetworkPolicy semantics deny anything
// not allowed). RFC1918, the full link-local range 169.254.0.0/16 (cloud
// metadata plus vCenter/ESXi hosts, router UIs, other metadata variants),
// and CGNAT 100.64.0.0/10 (RFC 6598, common EKS/GKE/Cilium pod and service
// CIDRs); the outer DNS-rebinding guardrail. Known friction: blanket blocking
// breaks private-IP gateway/session-sink/MCP endpoints reached directly (they
// are on NO_PROXY); --egress-private-allow-cidrs carves those ranges back out
// of the deny list (EGR-05b escape hatch). Dynamic-mode exceptions must also
// be covered by the configured Kubernetes-API CIDRs and the proctor
// namespace rule.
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
// the Envoy proxy (EGR-04). Keep the list easy to extend; unlike
// strictPrivateBlockCIDRs this never conflicts with RFC1918 private
// endpoints.
var metadataBlockCIDRs = []string{
	"169.254.169.254/32", // EC2/GCP/Azure IMDS
	"169.254.170.2/32",   // EKS Pod Identity / AWS NodeLocal pattern
	"169.254.170.23/32",  // AWS NodeLocal DNS/pod pattern
}

// Vendored configs from wrossmorrow/agentrunner-envoyegress: envoyBootstrapYAML
// and decisionPointServerOptionsYAML are kept verbatim in
// pkg/render/testdata with parity tests (they remain the canonical dynamic-
// mode payloads). The static-mode bootstrap render and the gate/static
// bootstrap surfaces live in the upstream pkg/egresswire Go package
// (imported since issue #306); only the netpol/sidecar/volume builders and
// the dynamic-mode render-time mutations remain local until a later part.
//
//   - envoyBootstrapYAML is the Envoy bootstrap payload of upstream
//     deploy/envoy/proctor-bootstrap.yaml: a static, policy-free forward-proxy
//     bootstrap whose ext_proc cluster targets the local decision-point over
//     the pod-private Unix socket pipe endpoint (the default topology since
//     upstream v0.1.0+; the loopback TCP shape is a render-time swap for the
//     explicit extProcUnixSocket: false opt-out).
//   - decisionPointServerOptionsYAML is the options.yaml payload of upstream
//     deploy/decision-point.yaml, keeping extproc_port pinned to the settled
//     8443 contract with all SDK ServerOptions fields spelled out (the SDK
//     replaces defaults wholesale).

//go:embed testdata/envoy-bootstrap.yaml
var envoyBootstrapYAML string

//go:embed testdata/decision-point-server-options.yaml
var decisionPointServerOptionsYAML string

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

func effectiveMode(dep *v1alpha1.AgenticRunnerDeployment) string {
	if dep.Spec.Agent.Mode != "" {
		return dep.Spec.Agent.Mode
	}
	return v1alpha1.AgentModeReadOnly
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

	agentCM, err := buildAgentConfigMap(dep, tc, mcps, ns, agentCMName)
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
		envoyBootstrapCM, err = buildEnvoyBootstrapConfigMap(dep, ns, envoyBootstrapCMName, extProcUDS, opts)
		if err != nil {
			return nil, err
		}
		decisionPointOptionsCM = buildDecisionPointServerOptionsConfigMap(dep, ns)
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
		envoyBootstrapCM, err = buildStaticEnvoyBootstrapConfigMap(dep, tc, mcps, ns, envoyBootstrapCMName, opts)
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
	runnerSet := buildAutoscalingRunnerSet(dep, tc, mcps, ns, agentCMName, opts)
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

func buildAgentConfigMap(dep *v1alpha1.AgenticRunnerDeployment, tc *v1alpha1.AgenticRunnerToolchain, mcps []resolvedMCPServer, ns, name string) (K8sObject, error) {
	harness := dep.Spec.Agent.Harness
	if harness == "" {
		harness = "pi"
	}
	var sessionSinkEndpoint string
	var sessionSinkAttachDirtyPatch bool
	var sessionSinkMaxPatchBytes int
	if dep.Spec.Agent.SessionSink != nil {
		sessionSinkEndpoint = dep.Spec.Agent.SessionSink.Endpoint
		sessionSinkAttachDirtyPatch = dep.Spec.Agent.SessionSink.AttachDirtyPatch
		sessionSinkMaxPatchBytes = dep.Spec.Agent.SessionSink.MaxPatchBytes
	}
	var runtimeMCPs []RuntimeMCPServer
	for _, m := range mcps {
		runtimeMCPs = append(runtimeMCPs, m.runtime)
	}
	cfg := AgentRuntimeConfig{
		Harness:                     harness,
		Mode:                        effectiveMode(dep),
		Provider:                    dep.Spec.Agent.Provider,
		Model:                       dep.Spec.Agent.Model,
		AllowedModels:               dep.Spec.Agent.AllowedModels,
		GatewayEndpoint:             dep.Spec.Agent.Gateway.Endpoint,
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
func buildEnvoyBootstrapConfigMap(dep *v1alpha1.AgenticRunnerDeployment, ns, name string, extProcUDS bool, opts Options) (K8sObject, error) {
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
// server-options ConfigMap (vendored upstream options.yaml payload) pinning
// extproc_port to the settled 8443 contract with all SDK ServerOptions fields
// spelled out (ServerOptions replaces defaults wholesale). The default UDS
// transport ignores extproc_port; the pin remains for the explicit
// extProcUnixSocket: false TCP opt-out, whose bootstrap endpoint targets
// 127.0.0.1:8443.
func buildDecisionPointServerOptionsConfigMap(dep *v1alpha1.AgenticRunnerDeployment, ns string) K8sObject {
	return K8sObject{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata": K8sObject{
			"name":      decisionPointServerOptionsConfigMapName(dep),
			"namespace": ns,
			"labels":    commonLabels(dep),
		},
		"data": map[string]string{
			"options.yaml": decisionPointServerOptionsYAML,
		},
	}
}

// buildEnvoyBootstrapVolume returns the per-deployment Envoy bootstrap
// volume (key remapped to the bootstrap.yaml path envoy loads).
func buildEnvoyBootstrapVolume(bootstrapCMName string) K8sObject {
	return K8sObject{
		"name": "envoy-bootstrap",
		"configMap": K8sObject{
			"name": bootstrapCMName,
			"items": []K8sObject{
				{"key": "envoy.yaml", "path": "bootstrap.yaml"},
			},
		},
	}
}

// buildEnvoyEgressVolumes returns the pod volumes the dynamic-mode envoy
// sidecar pair needs: the decision-point server-options ConfigMap, the
// per-deployment Envoy bootstrap ConfigMap (key remapped to the bootstrap.yaml
// path envoy loads), the projected kube-api-token volume carrying the full
// client-go InClusterConfig trio, and the v0.2.0 authenticated proctor-dial
// pair: the proctor-ca ConfigMap (ca.crt, CA pin for the decision-point ->
// proctor TLS dial) and the proctor-token projected volume (audience-scoped
// ServiceAccount token for proctor TokenReview auth). The projected
// kube-api-token, proctor-ca, and proctor-token volumes are mounted ONLY in
// the decision-point container.
//
// No NetworkPolicy rule backs either proctor volume: the TLS dial rides the
// existing namespace-scoped proctor :8443 rule, and the projected audience
// token is issued by the kubelet (no Kubernetes API egress) — do not "helpfully"
// widen any egress rule for these volumes (pinned by
// TestDynamicProctorTLSChannelNetworkPolicyUnchanged).
func buildEnvoyEgressVolumes(bootstrapCMName, serverOptionsCMName string, opts Options) []K8sObject {
	return []K8sObject{
		{
			"name":      "server-options",
			"configMap": K8sObject{"name": serverOptionsCMName},
		},
		buildEnvoyBootstrapVolume(bootstrapCMName),
		{
			"name": "proctor-ca",
			"configMap": K8sObject{
				"name": opts.EgressProctorCAConfigMap,
				"items": []K8sObject{
					{"key": "ca.crt", "path": "ca.crt"},
				},
			},
		},
		{
			"name": "proctor-token",
			"projected": K8sObject{
				"sources": []K8sObject{
					{
						"serviceAccountToken": K8sObject{
							"audience":          opts.EgressProctorTokenAudience,
							"expirationSeconds": 3600,
							"path":              "token",
						},
					},
				},
			},
		},
		{
			"name": "kube-api-token",
			"projected": K8sObject{
				// All three files client-go's InClusterConfig() reads out of the
				// mount directory — not just the token: a projected
				// serviceAccountToken source alone yields only the token file,
				// and InClusterConfig() fails before any request when ca.crt or
				// namespace is missing.
				"sources": []K8sObject{
					{
						"serviceAccountToken": K8sObject{
							"expirationSeconds": 3600,
							"path":              "token",
						},
					},
					{
						"configMap": K8sObject{
							"name": "kube-root-ca.crt",
							"items": []K8sObject{
								{"key": "ca.crt", "path": "ca.crt"},
							},
						},
					},
					{
						"downwardAPI": K8sObject{
							"items": []K8sObject{
								{
									"path":     "namespace",
									"fieldRef": K8sObject{"fieldPath": "metadata.namespace"},
								},
							},
						},
					},
				},
			},
		},
	}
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

// buildDecisionPointSidecar renders the decision-point ext_proc native sidecar
// (initContainer with restartPolicy: Always, first in the sidecar pair).
// In the default UDS mode there is no TCP listener at all: the binary binds
// the pod-private Unix socket *before* /healthz (upstream agentrunner-envoyegress
// #80 contract), so the startupProbe is an httpGet /healthz check — a green
// health check is a valid envoy cold-start gate. Only the explicit
// extProcUnixSocket: false TCP opt-out restores the legacy shape: kubelet
// still only waits on the previous sidecar's startupProbe, and the binary
// binds /healthz before the gRPC listener there, so the startupProbe targets
// the ext_proc port (8443, safe as tcpSocket: decision-point binds the pod
// IP). Caller identity
// (EGRESS_NAMESPACE / EGRESS_SERVICE_ACCOUNT / EGRESS_INSTANCE_ID) comes from
// the downward API: empty identity denies every non-static host, so the render
// must populate them.
func buildDecisionPointSidecar(allowlist []string, opts Options, extProcUDS bool) K8sObject {
	args := make([]string, 0, len(allowlist)+4)
	for _, h := range allowlist {
		args = append(args, "--allow="+h)
	}
	args = append(args,
		"--health-addr=:8080",
		"--server-options=/etc/envoyegress/options.yaml",
		"--proctor-address="+opts.EgressProctorAddress,
		// v0.2.0 authenticated decision-point -> proctor dial: the CA pin and
		// the audience-scoped projected token are REQUIRED (upstream removed
		// the plaintext fallback and the binary fails at startup without the
		// pair) — no toggle.
		"--proctor-ca="+decisionPointProctorCAMountPath+"/ca.crt",
		"--proctor-token="+decisionPointProctorTokenDir+"/token",
	)
	if extProcUDS {
		// The UDS flag flips the binary to the socket transport; the socket
		// stays at the binary's 0666 default so envoy (uid 101) reaches it
		// without a pod fsGroup. options.yaml's extproc_port is ignored in
		// socket mode (it only configures the SDK TCP path).
		args = append(args, "--extproc-unix-socket="+decisionPointExtProcUDSPath)
	}
	ports := []K8sObject{
		{"name": "health", "containerPort": envoyHealthPort, "protocol": "TCP"},
	}
	if !extProcUDS {
		ports = append([]K8sObject{
			{"name": "grpc-extproc", "containerPort": envoyExtProcPort, "protocol": "TCP"},
		}, ports...)
	}
	// Cold-start ordering gate for the native-sidecar pair: kubelet waits on
	// this startupProbe before starting envoy (readiness probes do not gate
	// sidecar ordering). In the default UDS mode the socket binds before
	// /healthz, so the httpGet /healthz probe is the valid gate; in the TCP
	// opt-out the ext_proc gRPC listener binds after /healthz, so the probe
	// must target the ext_proc port there.
	startupProbe := K8sObject{
		"periodSeconds":    2,
		"failureThreshold": 15,
	}
	if extProcUDS {
		startupProbe["httpGet"] = K8sObject{"path": "/healthz", "port": "health"}
	} else {
		startupProbe["tcpSocket"] = K8sObject{"port": "grpc-extproc"}
	}
	volumeMounts := []K8sObject{
		{"name": "server-options", "mountPath": "/etc/envoyegress", "readOnly": true},
		// The projected API credentials are mounted ONLY in decision-point
		// (the sole container that talks to the Kubernetes API).
		{"name": "kube-api-token", "mountPath": "/var/run/secrets/kubernetes.io/serviceaccount", "readOnly": true},
		// v0.2.0 proctor-dial credentials, mounted ONLY in decision-point
		// (token separation: envoy/agent/runner never see the CA pin or the
		// audience-scoped proctor token). The CA mount nests inside the
		// read-only /etc/envoyegress server-options mount — the same shape
		// upstream deploy/decision-point.yaml ships.
		{"name": "proctor-ca", "mountPath": decisionPointProctorCAMountPath, "readOnly": true},
		{"name": "proctor-token", "mountPath": decisionPointProctorTokenDir, "readOnly": true},
	}
	if extProcUDS {
		// Writable mount: the decision-point creates the socket in this
		// directory (readOnlyRootFilesystem: true would otherwise block it).
		volumeMounts = append(volumeMounts, K8sObject{
			"name":      "decision-point-extproc",
			"mountPath": decisionPointExtProcUDSDir,
		})
	}
	return K8sObject{
		"name":            "decision-point",
		"image":           opts.DefaultDecisionPointImage,
		"imagePullPolicy": opts.ImagePullPolicy,
		"restartPolicy":   "Always",
		"args":            args,
		"resources":       smallContainerResources("50m", "64Mi", "128Mi", "250m", "256Mi", "256Mi"),
		"ports":           ports,
		"securityContext": K8sObject{
			"allowPrivilegeEscalation": false,
			"readOnlyRootFilesystem":   true,
			"runAsNonRoot":             true,
			"runAsUser":                decisionPointUID,
			"runAsGroup":               decisionPointUID,
			"capabilities":             K8sObject{"drop": []string{"ALL"}},
		},
		"env": []K8sObject{
			{
				"name": "EGRESS_NAMESPACE",
				"valueFrom": K8sObject{
					"fieldRef": K8sObject{"fieldPath": "metadata.namespace"},
				},
			},
			{
				"name": "EGRESS_SERVICE_ACCOUNT",
				"valueFrom": K8sObject{
					"fieldRef": K8sObject{"fieldPath": "spec.serviceAccountName"},
				},
			},
			{
				"name": "EGRESS_INSTANCE_ID",
				"valueFrom": K8sObject{
					"fieldRef": K8sObject{"fieldPath": "metadata.name"},
				},
			},
		},
		"startupProbe": startupProbe,
		"readinessProbe": K8sObject{
			"httpGet":             K8sObject{"path": "/healthz", "port": "health"},
			"initialDelaySeconds": 2,
			"periodSeconds":       10,
		},
		"livenessProbe": K8sObject{
			"httpGet":             K8sObject{"path": "/healthz", "port": "health"},
			"initialDelaySeconds": 10,
			"periodSeconds":       20,
		},
		"volumeMounts": volumeMounts,
	}
}

// buildEnvoySidecar renders the Envoy forward-proxy native sidecar (init
// Container with restartPolicy: Always, second in the sidecar pair, after
// decision-point). Envoy binds loopback only (127.0.0.1:<port>), so its
// startup/readiness checks must be exec probes dialing the loopback listener —
// a tcpSocket probe dials the pod IP and fails on GKE. Envoy is pinned to the
// image's own non-root uid/gid (GKE Autopilot rejects root containers). In
// the default UDS mode envoy additionally mounts the decision-point's
// pod-private ext_proc socket directory read-only (the TCP opt-out has no
// socket volume).
func buildEnvoySidecar(opts Options, extProcUDS bool) K8sObject {
	execProbe := K8sObject{
		"exec": K8sObject{
			"command": []string{
				"/usr/bin/bash",
				"-c",
				fmt.Sprintf("exec 3<>/dev/tcp/127.0.0.1/%d", opts.EgressProxyPort),
			},
		},
	}
	startupProbe := K8sObject{
		"exec":             execProbe["exec"],
		"periodSeconds":    2,
		"failureThreshold": 30,
	}
	readinessProbe := K8sObject{
		"exec":          execProbe["exec"],
		"periodSeconds": 10,
	}
	return K8sObject{
		"name":            "envoy",
		"image":           opts.DefaultEnvoyImage,
		"imagePullPolicy": opts.ImagePullPolicy,
		"restartPolicy":   "Always",
		"resources":       smallContainerResources("100m", "128Mi", "128Mi", "500m", "512Mi", "256Mi"),
		// Explicit command: do not rely on the image's default entrypoint.
		"command": []string{"envoy"},
		"args":    []string{"-c", "/etc/envoy/bootstrap.yaml"},
		"securityContext": K8sObject{
			"runAsUser":                envoySidecarUID,
			"runAsGroup":               envoySidecarUID,
			"runAsNonRoot":             true,
			"allowPrivilegeEscalation": false,
			"readOnlyRootFilesystem":   true,
			"capabilities":             K8sObject{"drop": []string{"ALL"}},
		},
		"startupProbe":   startupProbe,
		"readinessProbe": readinessProbe,
		"volumeMounts":   envoyVolumeMounts(opts, extProcUDS),
	}
}

// envoyVolumeMounts returns the envoy sidecar's volumeMounts: its bootstrap
// ConfigMap, plus — in the default UDS mode — the decision-point's ext_proc socket
// directory mounted read-only, plus — when egress-gate tunneling (EGR-01) is
// enabled — the projected ServiceAccount token + SDS document directory and
// the gate CA ConfigMap (both read-only, mounted ONLY into envoy).
func envoyVolumeMounts(opts Options, extProcUDS bool) []K8sObject {
	mounts := []K8sObject{
		{"name": "envoy-bootstrap", "mountPath": "/etc/envoy", "readOnly": true},
	}
	if extProcUDS {
		mounts = append(mounts, K8sObject{
			"name":      "decision-point-extproc",
			"mountPath": decisionPointExtProcUDSDir,
			"readOnly":  true,
		})
	}
	if opts.egressGateEnabled() {
		mounts = append(mounts,
			K8sObject{
				"name":      "egress-gate-token",
				"mountPath": egressGateTokenDir,
				"readOnly":  true,
			},
			K8sObject{
				"name":      "egress-gate-ca",
				"mountPath": egressGateCADir,
				"readOnly":  true,
			},
		)
	}
	return mounts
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
) K8sObject {
	runnerImage := dep.Spec.Runner.RunnerImage
	if runnerImage == "" {
		runnerImage = opts.DefaultRunnerImage
	}

	dynamic := dep.Spec.Agent.EgressMode() == v1alpha1.EgressModeDynamic
	extProcUDS := dynamic && !extProcTCPEnabled(dep)
	envoyBootstrapCMName := dep.Metadata.Name + "-envoy-bootstrap"

	volumes := []K8sObject{
		{"name": "work", "emptyDir": K8sObject{}},
		{"name": "gh-token", "emptyDir": K8sObject{"medium": "Memory"}},
		{"name": "agent-config", "configMap": K8sObject{"name": agentCMName}},
	}
	if dynamic {
		volumes = append(volumes, buildEnvoyEgressVolumes(envoyBootstrapCMName, decisionPointServerOptionsConfigMapName(dep), opts)...)
		if extProcUDS {
			// Pod-private ext_proc socket: decision-point mounts it writable
			// (it creates the socket there), envoy mounts it read-only. No
			// other container mounts this volume (the runner/agent/github-auth
			// containers never see the ext_proc transport).
			volumes = append(volumes, K8sObject{
				"name":     "decision-point-extproc",
				"emptyDir": K8sObject{},
			})
		}
	} else {
		// Static mode: the envoy sidecar only mounts its own bootstrap; no
		// server-options and no kube-api-token volume.
		volumes = append(volumes, buildEnvoyBootstrapVolume(envoyBootstrapCMName))
	}
	if opts.egressGateEnabled() {
		volumes = append(volumes, buildEgressGateVolumes(envoyBootstrapCMName, opts)...)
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

	if dep.Spec.Agent.Gateway.AuthSecretRef != nil {
		key := dep.Spec.Agent.Gateway.AuthSecretRef.Key
		if key == "" {
			key = "token"
		}
		agentEnv = append(agentEnv, K8sObject{
			"name": "AGENT_GATEWAY_TOKEN",
			"valueFrom": K8sObject{
				"secretKeyRef": K8sObject{
					"name": dep.Spec.Agent.Gateway.AuthSecretRef.Name,
					"key":  key,
				},
			},
		})
	}
	if dep.Spec.Agent.SessionSink != nil && dep.Spec.Agent.SessionSink.FlushIntervalSeconds > 0 {
		agentEnv = append(agentEnv, K8sObject{
			"name":  "AGENTRUNNER_SESSION_SINK_FLUSH_INTERVAL_SECONDS",
			"value": fmt.Sprintf("%d", dep.Spec.Agent.SessionSink.FlushIntervalSeconds),
		})
	}
	if dep.Spec.Agent.SessionSink != nil && dep.Spec.Agent.SessionSink.AuthSecretRef != nil {
		key := dep.Spec.Agent.SessionSink.AuthSecretRef.Key
		if key == "" {
			key = "token"
		}
		agentEnv = append(agentEnv, K8sObject{
			"name": "SESSION_SINK_TOKEN",
			"valueFrom": K8sObject{
				"secretKeyRef": K8sObject{
					"name": dep.Spec.Agent.SessionSink.AuthSecretRef.Name,
					"key":  key,
				},
			},
		})
	}
	for _, m := range mcps {
		if m.authSecretRef == nil {
			continue
		}
		key := m.authSecretRef.Key
		if key == "" {
			key = "token"
		}
		agentEnv = append(agentEnv, K8sObject{
			"name": m.runtime.AuthTokenEnv,
			"valueFrom": K8sObject{
				"secretKeyRef": K8sObject{
					"name": m.authSecretRef.Name,
					"key":  key,
				},
			},
		})
	}

	agentMounts := []K8sObject{
		{"name": "work", "mountPath": SharedWorkPath},
		{"name": "gh-token", "mountPath": "/tokens", "readOnly": true},
		{"name": "agent-config", "mountPath": "/etc/agentrunner", "readOnly": true},
	}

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
		cacheReadOnly := opts.BuildCache.Spec.ReadOnly
		if dep.Spec.BuildCacheRef.ReadOnly != nil {
			cacheReadOnly = *dep.Spec.BuildCacheRef.ReadOnly
		}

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

	ghAuthMounts := []K8sObject{
		{"name": "gh-token", "mountPath": "/tokens"},
	}
	var ghAuthEnv []K8sObject
	if dep.Spec.Agent.GitHubAppSecretRef != nil {
		volumes = append(volumes, K8sObject{
			"name":   "gh-app-key",
			"secret": K8sObject{"secretName": dep.Spec.Agent.GitHubAppSecretRef.Name},
		})
		ghAuthMounts = append(ghAuthMounts, K8sObject{
			"name":      "gh-app-key",
			"mountPath": "/run/secrets/gh-app",
			"readOnly":  true,
		})
		keyFile := dep.Spec.Agent.GitHubAppSecretRef.Key
		if keyFile == "" {
			keyFile = "private-key.pem"
		}
		ghAuthEnv = append(ghAuthEnv, K8sObject{
			"name":  "GITHUB_APP_PRIVATE_KEY_PATH",
			"value": "/run/secrets/gh-app/" + keyFile,
		})
	}
	if envObj, ok := resolveGitHubAppEnv("GITHUB_APP_ID", dep.Spec.Agent.GitHubAppID, "github_app_id", dep.Spec.Agent); ok {
		ghAuthEnv = append(ghAuthEnv, envObj)
	}
	if envObj, ok := resolveGitHubAppEnv("GITHUB_APP_INSTALLATION_ID", dep.Spec.Agent.GitHubInstallID, "github_app_installation_id", dep.Spec.Agent); ok {
		ghAuthEnv = append(ghAuthEnv, envObj)
	}
	if repoName := extractRepoName(dep.Spec.Runner.GitHubConfigURL); repoName != "" {
		ghAuthEnv = append(ghAuthEnv, K8sObject{"name": "GITHUB_REPO_NAME", "value": repoName})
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

func gatewayHost(endpoint string) string {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(u.Hostname()))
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
// get/list/watch on egressgrants.egress.agentrunner.dev (never the proctor's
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

// carveAllowedCIDRs removes the IP ranges covered by allow from each CIDR in
// block, splitting block entries via CIDR math when an allow only overlaps
// them partially (allowing 10.1.0.0/16 replaces 10.0.0.0/8 with the /8-minus-
// /16 sibling CIDRs; an allow covering a whole block CIDR drops it entirely).
// Invalid allow entries — and entries whose mask is not pure IPv4 (IPv4-mapped
// IPv6 forms like ::ffff:10.0.0.0/104 carry a 16-byte mask that breaks the
// bisection math) — are ignored; when no allow parses, block is returned
// unchanged (caller-visible CIDR strings are preserved verbatim).
func carveAllowedCIDRs(block, allow []string) []string {
	allows := make([]*net.IPNet, 0, len(allow))
	for _, a := range allow {
		// Skip non-IPv4 masks: IPv4-mapped forms such as ::ffff:10.0.0.0/104
		// parse fine and pass the To4() family check but carry a 16-byte mask
		// with Ones()>32, which breaks the bisection in subtractOne.
		_, ipNet, err := net.ParseCIDR(strings.TrimSpace(a))
		if err != nil || len(ipNet.Mask) != net.IPv4len {
			continue
		}
		allows = append(allows, ipNet)
	}
	if len(allows) == 0 {
		return block
	}
	var out []string
	for _, b := range block {
		_, ipNet, err := net.ParseCIDR(strings.TrimSpace(b))
		if err != nil {
			out = append(out, b)
			continue
		}
		out = append(out, subtractCIDRs(ipNet, allows)...)
	}
	return out
}

// subtractCIDRs returns the CIDR strings of base minus every range in allows.
func subtractCIDRs(base *net.IPNet, allows []*net.IPNet) []string {
	pieces := []*net.IPNet{base}
	for _, a := range allows {
		var next []*net.IPNet
		for _, p := range pieces {
			next = append(next, subtractOne(p, a)...)
		}
		pieces = next
	}
	out := make([]string, 0, len(pieces))
	for _, p := range pieces {
		out = append(out, p.String())
	}
	return out
}

// subtractOne returns p minus a: p unchanged when they are disjoint, nothing
// when a covers p, otherwise p bisected recursively (prefixes are either
// nested or disjoint, so an intersecting pair where a does not cover p means
// p strictly contains a).
func subtractOne(p, a *net.IPNet) []*net.IPNet {
	if !ipNetsIntersect(p, a) {
		return []*net.IPNet{p}
	}
	if ipNetContains(a, p) {
		return nil
	}
	low, high := splitCIDRInHalf(p)
	return append(subtractOne(low, a), subtractOne(high, a)...)
}

// splitCIDRInHalf bisects a CIDR into its two sibling /+1 subnets.
func splitCIDRInHalf(p *net.IPNet) (*net.IPNet, *net.IPNet) {
	low := p.IP.Mask(p.Mask)
	ones, bits := p.Mask.Size()
	high := make(net.IP, len(low))
	copy(high, low)
	high[ones/8] |= 1 << (7 - uint(ones%8))
	mask := net.CIDRMask(ones+1, bits)
	return &net.IPNet{IP: low, Mask: mask}, &net.IPNet{IP: high, Mask: mask}
}

// ipNetContains reports whether outer fully covers inner (same family only).
// The base-address check alone is insufficient: an allow CIDR with a longer
// prefix (e.g. 10.0.0.0/16) contains the base address of a larger block
// (10.0.0.0/8) without covering it, so outer's prefix must be at least as
// long as inner's for full containment.
func ipNetContains(outer, inner *net.IPNet) bool {
	if (outer.IP.To4() == nil) != (inner.IP.To4() == nil) {
		return false
	}
	outerOnes, _ := outer.Mask.Size()
	innerOnes, _ := inner.Mask.Size()
	if outerOnes > innerOnes {
		return false
	}
	return outer.Contains(inner.IP)
}

// ipNetsIntersect reports whether two CIDRs overlap (same family only).
// Prefixes are either nested or disjoint, so a mutual base-address check
// suffices.
func ipNetsIntersect(a, b *net.IPNet) bool {
	return ipNetContains(a, b) || ipNetContains(b, a)
}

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

	ports := []K8sObject{
		{"protocol": "TCP", "port": 443},
	}
	seen := map[int]struct{}{443: {}}
	for _, p := range endpointPorts {
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		if p > 0 {
			ports = append(ports, K8sObject{"protocol": "TCP", "port": p})
		}
	}

	portsRule := K8sObject{"ports": ports}

	// DNS egress (EGR-02): scoped to cluster DNS so port 53 never reaches
	// 0.0.0.0/0. The kube-dns selector is generic (CNI-agnostic: kube-system
	// namespace + k8s-app=kube-dns pods, no vendor CRDs); NodeLocal DNSCache
	// uses the 169.254.20.10/32 link-local address; custom upstream resolvers
	// are added via EgressDNSAllowCIDRs (--egress-dns-allow-cidrs).
	dnsTo := []K8sObject{
		{
			"namespaceSelector": K8sObject{
				"matchLabels": map[string]string{
					"kubernetes.io/metadata.name": "kube-system",
				},
			},
			"podSelector": K8sObject{
				"matchLabels": map[string]string{
					"k8s-app": "kube-dns",
				},
			},
		},
		{"ipBlock": K8sObject{"cidr": gkeNodeLocalDNSCacheCIDR}},
	}
	for _, c := range opts.EgressDNSAllowCIDRs {
		if trimmed := strings.TrimSpace(c); trimmed != "" {
			dnsTo = append(dnsTo, K8sObject{"ipBlock": K8sObject{"cidr": trimmed}})
		}
	}
	egress := []K8sObject{
		{
			"ports": []K8sObject{
				{"protocol": "UDP", "port": 53},
				{"protocol": "TCP", "port": 53},
			},
			"to": dnsTo,
		},
	}

	// EGR-01 (1B-Gate): when egress-gate is enabled, the internet-wide
	// portsRule is dropped entirely — the scoped gate rule rendered below is
	// the pod's only path off-cluster (agent/runner/github-auth all proxy
	// through the in-pod Envoy, which tunnels to the gate), so no 0.0.0.0/0
	// remains anywhere in the rendered policy. Gating off keeps today's
	// render byte-identical.
	if !opts.egressGateEnabled() {
		// Deny-by-absence: scope the internet 443/endpoint-port rule to exclude
		// the cloud-metadata CIDRs in every render (EGR-04), so a compromised
		// agent cannot reach IMDS or the IPv6 IMDS directly, bypassing Envoy.
		// The rule stays IPv4-scoped (0.0.0.0/0, no ::/0) to match Envoy's
		// V4_ONLY resolver. Strict mode (default-on, EGR-05b) additionally
		// excludes RFC1918/link-local/CGNAT; private endpoints reached directly
		// (NO_PROXY) are re-allowed by carving EgressPrivateAllowCIDRs out of the
		// strict deny list below — the metadata /32s are never carved out, so
		// IMDS stays blocked even under an over-broad allow.
		except := append([]string{}, metadataBlockCIDRs...)
		if strictPrivateBlockEnabled(opts) {
			strict := strictPrivateBlockCIDRs
			if len(opts.EgressPrivateAllowCIDRs) > 0 {
				strict = carveAllowedCIDRs(strictPrivateBlockCIDRs, opts.EgressPrivateAllowCIDRs)
			}
			for _, c := range strict {
				dup := false
				for _, e := range except {
					if e == c {
						dup = true
						break
					}
				}
				if !dup {
					except = append(except, c)
				}
			}
		}
		portsRule["to"] = []K8sObject{
			{
				"ipBlock": K8sObject{
					"cidr":   "0.0.0.0/0",
					"except": except,
				},
			},
		}
		egress = append(egress, portsRule)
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
		"rules": []K8sObject{
			{
				"apiGroups": []string{""},
				"resources": []string{"pods"},
				"verbs":     []string{"create", "delete", "get"},
			},
			{
				"apiGroups": []string{""},
				"resources": []string{"pods/status"},
				"verbs":     []string{"get"},
			},
			{
				"apiGroups": []string{""},
				"resources": []string{"secrets"},
				"verbs":     []string{"create", "delete", "get", "list", "patch", "update"},
			},
			{
				"apiGroups": []string{""},
				"resources": []string{"serviceaccounts"},
				"verbs":     []string{"create", "delete", "get", "patch", "update"},
			},
			{
				"apiGroups": []string{"rbac.authorization.k8s.io"},
				"resources": []string{"roles", "rolebindings"},
				"verbs":     []string{"create", "delete", "get", "list", "patch", "update", "watch"},
			},
		},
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

func commonLabels(dep *v1alpha1.AgenticRunnerDeployment) map[string]string {
	return map[string]string{
		"app.kubernetes.io/managed-by":           "agentrunner",
		"agentrunner.wrossmorrow.org/deployment": dep.Metadata.Name,
		"agentrunner.wrossmorrow.org/toolchain":  dep.Spec.ToolchainRef.Name,
		"actions.github.com/scale-set":           dep.Spec.Runner.RunnerScaleSetName,
	}
}
