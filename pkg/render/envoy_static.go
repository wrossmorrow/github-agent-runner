package render

import (
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/wrossmorrow/github-agent-runner/api/v1alpha1"
	"github.com/wrossmorrow/github-agent-runner/pkg/egresswire"
)

// Static Envoy egress mode (the default): the merged allowlist is enforced
// inside the per-deployment Envoy bootstrap itself, so the pod needs no
// decision-point sidecar, no EgressGrant CRD, and no external proctor.
//
// The generated bootstrap keeps the vendored dynamic-mode bootstrap's
// dynamic_forward_proxy shape (same cluster name and dns_cache_config
// invariants) but:
//
//   - has no ext_proc HTTP filter and no decision-point cluster,
//   - runs one HttpConnectionManager with upgrade_configs: CONNECT and
//     deliberately NO port-stripping option (neither
//     strip_matching_host_port nor strip_any_host_port). A CONNECT target
//     carries an explicit port (CONNECT api.github.com:443), so :authority
//     reaches routing as "api.github.com:443"; keeping the port visible is
//     what makes EGR-10a (port-scoped CONNECT) enforceable, because
//     strip_any_host_port removes the host/authority port "before any
//     processing of request by HTTP filters or routing", which would make
//     any :authority port check unreachable. Envoy still dials the original
//     CONNECT target (host and port) upstream for the tunnel.
//   - pairs one virtual_host per allowlisted/endpoint host with domains for
//     the bare host plus host:<allowed port> (the port-suffixed domains are
//     what a CONNECT authority matches once routing keeps the port, and —
//     for EXTERNAL endpoints only — what an http://host:8080/ absolute-form
//     authority matches for explicit http:// endpoint ports), and a CONNECT
//     route whose :authority regex anchors on an explicit allowed port:
//     :443 plus any explicit external HTTPS endpoint port (EGR-10a). Every
//     other CONNECT — allowed hosts on other ports, and port-less CONNECT
//     targets — falls through to the per-host 403 direct_response; the
//     absolute-form plain-HTTP allow route is rendered only for hosts with
//     an external (non-NO_PROXY) http:// endpoint and is itself
//     :authority-scoped to the implicit port (:80) plus that host's
//     explicitly pinned http ports (EGR-10a), so cleartext absolute-form
//     egress stays inside the declared http ports; every other absolute-form
//     request (including the host's CONNECT-only ports, e.g. http://host:443/
//     and in-cluster hosts' explicit http ports) gets a per-host 403 deny
//     route, and
//   - keeps a final catch-all domains: ["*"] virtual host whose routes
//     return the ratified 403 direct_response (x-agentrunner-egress-reason
//     header + EGRESS_HOST_NOT_ALLOWED body) for everything else.
//
// EGR-11 (static mode): allowed CONNECT tunnels no longer go straight to
// dynamic_forward_proxy_cluster. The CONNECT route now targets the in-process
// "tls-inspect" internal listener (reached through an envoy_internal_address
// cluster, enabled by the envoy.bootstrap.internal_listener bootstrap
// extension), which runs the tls_inspector listener filter and matches
// filter_chain_match transport_protocol: "tls" + server_names: [<merged
// allowlist>]. The tunnel's TLS ClientHello SNI must therefore be an
// allowlisted host: a matching SNI is forwarded via sni_dynamic_forward_proxy
// (port_value: 443, shared egress-dns-cache) + tcp_proxy on
// dynamic_forward_proxy_cluster, while an SNI mismatch, a missing SNI, or raw
// non-TLS tunnel bytes (SSH/C2 over CONNECT :443) match no filter chain and
// are closed fail-closed inside Envoy without any upstream connection. The
// ratified 403 EGRESS_HOST_NOT_ALLOWED direct_response routes are unchanged
// for everything rejected at the outer HttpConnectionManager (an established
// CONNECT tunnel is raw bytes and cannot carry an HTTP response body).
// Endpoint-pinned non-443 HTTPS ports stay route-allowed (EGR-10a), but the
// fixed port_value: 443 sni hop ignores them on the data path; the generated
// bootstrap emits a per-host WARNING comment above each affected CONNECT
// route so the mismatch is visible at deploy time.
// Trade-offs (docs/SECURITY.md Pitfall #4): IP-literal HTTPS through the
// proxy is rejected (RFC 6066 — IP-literal ClientHellos carry no SNI);
// domain-based HTTPS/HTTP2/gRPC/wss:// keep working with no TLS MITM certs.

// endpointPinInfo captures per-host endpoint port pinning derived from the
// gateway/session-sink/MCP endpoint URLs for the static-mode bootstrap.
type endpointPinInfo struct {
	// connect maps host -> the explicit non-443 HTTPS endpoint ports for
	// that host: static-mode CONNECT routes allow those ports alongside :443
	// (EGR-10a).
	connect map[string]map[int]struct{}
	// plainHosts is the set of hosts that appear as http:// endpoint URLs.
	// The absolute-form plain-HTTP allow route is rendered only for these
	// hosts AND only when the host is external (isInternalHost == false:
	// in-cluster/NO_PROXY http endpoints use direct egress, so docs/SECURITY.md
	// EGR-10a omits their proxy route); every other allowlisted host gets a
	// per-host 403 deny route instead.
	plainHosts map[string]struct{}
	// plainImplicit80 records hosts referenced by an http:// endpoint URL with
	// no explicit port (implicit port 80), where both bare "host" and
	// "host:80" authorities are valid. Hosts that ONLY pin an explicit non-80
	// http:// port (e.g. http://sink.example.com:8080/ingest) do NOT enter
	// plainImplicit80, so port 80 is not silently opened for them. Under the
	// ratified 443-only posture (issue #310) this pin only survives in gated
	// renders — ungated external implicit/explicit-:80 endpoints hard-fail in
	// Render — where the gate's --allowed-ports (an operator can add 80 there)
	// settles reachability, not the NetworkPolicy.
	plainImplicit80 map[string]struct{}
	// plain maps host -> the explicit ports pinned by that host's http://
	// endpoint URLs. For external hosts each is emitted as a host:<port>
	// vhost domain so the authority of http://host:8080/ requests matches
	// the vhost (and the NetworkPolicy port egressDomainsAndPorts opens for
	// it is not dead weight); internal hosts keep only the bare-host/:443
	// domains (their absolute-form requests still hit the per-host 403
	// deny route, and unmatched ones fall through to the deny-all 403).
	plain map[string]map[int]struct{}
}

// endpointPortsByHost maps each endpoint host (gateway, session sink, MCP
// server URLs) to the ports its endpoint URLs explicitly pin, split by
// scheme: connect holds the non-443 HTTPS ports that CONNECT routes must
// allow alongside :443, while plainHosts/plainImplicit80/plain record the
// http:// endpoints (hosts, implicit :80, and explicit ports) that plain-HTTP
// routing covers.
func endpointPortsByHost(dep *v1alpha1.AgenticRunnerDeployment, mcps []resolvedMCPServer, buildCache *v1alpha1.AgenticRunnerBuildCache) endpointPinInfo {
	info := endpointPinInfo{
		connect:         map[string]map[int]struct{}{},
		plainHosts:      map[string]struct{}{},
		plainImplicit80: map[string]struct{}{},
		plain:           map[string]map[int]struct{}{},
	}
	add := func(rawURL string) {
		u, err := url.Parse(strings.TrimSpace(rawURL))
		if err != nil || u.Host == "" {
			return
		}
		host := strings.ToLower(strings.TrimSpace(u.Hostname()))
		isHTTP := u.Scheme == "http"
		if isHTTP {
			info.plainHosts[host] = struct{}{}
		}
		p := u.Port()
		if p == "" {
			if isHTTP {
				info.plainImplicit80[host] = struct{}{}
			}
			return
		}
		port, err := strconv.Atoi(p)
		if err != nil || port <= 0 {
			return
		}
		dst := info.connect
		if isHTTP {
			// An explicit :80 counts too: the "host:80" authority is distinct
			// from the bare-host "host" domain.
			dst = info.plain
		} else if u.Scheme != "https" || port == 443 {
			return
		}
		if _, ok := dst[host]; !ok {
			dst[host] = map[int]struct{}{}
		}
		dst[host][port] = struct{}{}
	}
	add(dep.Spec.Agent.Gateway.Endpoint)
	if dep.Spec.Agent.SessionSink != nil {
		add(dep.Spec.Agent.SessionSink.Endpoint)
	}
	for _, m := range mcps {
		if m.runtime.URL != "" {
			add(m.runtime.URL)
		}
	}
	if rh := remoteHTTPBuildCache(dep, buildCache); rh != nil {
		add(rh.Endpoint)
	}
	return info
}

// buildStaticEnvoyBootstrapYAML renders the static-mode Envoy bootstrap for
// the merged allowlist (cluster defaults + toolchain + deployment + MCP
// egressAllowlists) plus the gateway/session-sink/MCP endpoint hosts.
//
// The YAML itself is rendered by the in-repo pkg/egresswire module's
// RenderStaticBootstrap (vendored from wrossmorrow/agentrunner-envoyegress;
// the single source of truth shared with the sibling consumer repos); this
// function only translates the
// deployment/toolchain/MCP inputs into egresswire.StaticOptions:
//
//   - Domains: the merged allowlist from egressDomainsAndPorts;
//   - EndpointPins: the per-host endpoint port pins from endpointPortsByHost
//     (plain-HTTP pins only for EXTERNAL hosts — in-cluster/NO_PROXY hosts
//     go direct, so egresswire omits their allow route and renders the
//     per-host deny route instead, matching the pre-swap behavior);
//   - ListenerPort: the loopback port hard-coded in the vendored dynamic
//     bootstrap (envoyBootstrapListenerPort);
//   - Gate: the EGR-01 egress-gate wiring. SNIOverride pins the local SNI
//     convention (hard-coded "egress-gate.<ns>.svc" service name) so the
//     rendered cluster keeps matching the gate cert SAN pinned by the local
//     addons/egress-gate chart and the NetworkPolicy egress-gate rule.
func buildStaticEnvoyBootstrapYAML(dep *v1alpha1.AgenticRunnerDeployment, tc *v1alpha1.AgenticRunnerToolchain, mcps []resolvedMCPServer, opts Options) (string, error) {
	domains, _, _ := egressDomainsAndPorts(dep, tc, mcps, opts)
	pins := endpointPortsByHost(dep, mcps, opts.BuildCache)

	sopts := egresswire.StaticOptions{
		ListenerPort: envoyBootstrapListenerPort,
		EndpointPins: egresswire.EndpointPins{
			ConnectHTTPS: map[string][]int{},
			PlainHTTP:    map[string]egresswire.PlainHTTPPortPin{},
		},
	}
	// A trailing-dot FQDN spelling ("gw.ns.svc.cluster.local.") must hard-fail
	// instead of being silently normalized: Go dials the endpoint with the
	// trailing dot intact, so the SNI / CONNECT :authority keep it, while the
	// rendered domains, :authority regexes and server_names would be
	// dot-less — every tunnel would fall into the per-host 403 deny with no
	// render- or apply-time signal (the dot only shows up in envoy access
	// logs). Reject the spelling up front with an actionable message
	// (drop the trailing dot). This also removes the "h" vs "h." pin-key
	// collision (last-writer-wins pin assignment, duplicate vhost domains)
	// and domain duplication, since both spellings can no longer coexist.
	// egresswire renders fail-closed on any other non-clean-DNS-label host
	// (underscores, IP literals) too; its errors propagate through Render.
	if err := rejectTrailingDotHosts(domains); err != nil {
		return "", err
	}
	sopts.Domains = append([]string(nil), domains...)
	for host, ports := range pins.connect {
		if strings.HasSuffix(host, ".") {
			return "", trailingDotHostError(host)
		}
		sopts.EndpointPins.ConnectHTTPS[host] = sortedInts(ports)
	}
	for host := range pins.plainHosts {
		if strings.HasSuffix(host, ".") {
			return "", trailingDotHostError(host)
		}
		// Only external hosts get the plain-HTTP allow route; internal
		// (in-cluster/NO_PROXY) http endpoints use direct egress.
		if isInternalHost(host) {
			continue
		}
		_, implicit80 := pins.plainImplicit80[host]
		sopts.EndpointPins.PlainHTTP[host] = egresswire.PlainHTTPPortPin{
			Implicit80: implicit80,
			Ports:      sortedInts(pins.plain[host]),
		}
	}
	if opts.egressGateEnabled() {
		sopts.Gate = egresswire.GateOptions{
			Address:     opts.EgressGateAddress,
			CAConfigMap: opts.EgressGateCAConfigMap,
			// Pin the local SNI convention: the gate cert SAN is
			// egress-gate.<ns>.svc (addons/egress-gate), while
			// egresswire derives the service name from the Address host.
			SNIOverride: opts.egressGateSNI(),
		}
	}
	return egresswire.RenderStaticBootstrap(sopts)
}

// rejectTrailingDotHosts fails the static render when any host uses a
// trailing-dot FQDN spelling. The rendered bootstrap matches SNI and the
// CONNECT :authority exactly, and Go preserves the trailing dot when
// dialing, so a dot-less normalization would silently render a config the
// agent can never match (per-host 403 denials with no render- or
// apply-time signal).
func rejectTrailingDotHosts(hosts []string) error {
	for _, h := range hosts {
		if strings.HasSuffix(h, ".") {
			return trailingDotHostError(h)
		}
	}
	return nil
}

func trailingDotHostError(host string) error {
	return fmt.Errorf("static envoy bootstrap: host %q uses a trailing-dot FQDN spelling; drop the trailing dot (%s): the rendered :authority/SNI matching is exact, and Go preserves the dot when dialing, so a dot-less rendering would silently deny all egress to this host", host, strings.TrimSuffix(host, "."))
}

func sortedInts(set map[int]struct{}) []int {
	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

// buildStaticEnvoyBootstrapConfigMap renders the generated static-mode Envoy
// bootstrap as the per-deployment envoy-bootstrap ConfigMap (key envoy.yaml,
// remapped to /etc/envoy/bootstrap.yaml by the pod volume mount).
func buildStaticEnvoyBootstrapConfigMap(dep *v1alpha1.AgenticRunnerDeployment, tc *v1alpha1.AgenticRunnerToolchain, mcps []resolvedMCPServer, ns, name string, opts Options, creds []credentialedEndpoint) (K8sObject, error) {
	bootstrapYAML, err := buildStaticEnvoyBootstrapYAML(dep, tc, mcps, opts)
	if err != nil {
		return K8sObject{}, err
	}
	if len(creds) > 0 {
		// EGR-14a: credential-injection reverse proxy on 127.0.0.1:10001.
		// Upstream egresswire.RenderStaticBootstrap stays untouched; the
		// post-render injection happens here.
		bootstrapYAML, err = injectCredentialProxy(bootstrapYAML, creds)
		if err != nil {
			return K8sObject{}, err
		}
	}
	if opts.egressSinkEnabled() {
		// Optional ALS egress sink (future-addons.md §3.4): post-render
		// injection so egresswire.RenderStaticBootstrap keeps ownership of
		// the static-mode shape (shared with sibling repos) and the vendored
		// testdata stays verbatim.
		bootstrapYAML, err = injectEgressSink(bootstrapYAML, ns, dep.Metadata.Name, opts)
		if err != nil {
			return K8sObject{}, err
		}
	}
	data := map[string]string{
		"envoy.yaml": bootstrapYAML,
	}
	if opts.egressGateEnabled() {
		data[egressGateSDSFile] = egressGateSDSDocument()
	}
	if len(creds) > 0 {
		// EGR-14a / issue #347: one ConfigMap key per credentialed endpoint
		// (sds-<slug>.yaml), each a one-resource DiscoveryResponse.
		sdsDocs, serr := credentialSDSDocuments(creds)
		if serr != nil {
			return K8sObject{}, serr
		}
		for filename, doc := range sdsDocs {
			data[filename] = doc
		}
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
