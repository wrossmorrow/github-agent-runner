package render

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/wrossmorrow/github-agent-runner/api/v1alpha1"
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
//     strip_any_host_port: true. The strip is load-bearing: a CONNECT
//     target carries an explicit port (CONNECT api.github.com:443) while
//     the listener port is 10000, so the default strip_matching_host_port
//     would leave :authority as "api.github.com:443" and it would never
//     match domains: ["api.github.com"]. Envoy restores the original
//     CONNECT target port upstream once the tunnel is established.
//   - pairs one virtual_host per allowlisted/endpoint host with a
//     :443-scoped CONNECT route (EGR-10a: allowlisted CONNECT routes match
//     :443 plus any explicit external HTTPS endpoint port; every other
//     CONNECT — allowed hosts on other ports included — falls through to a
//     403 direct_response), and
//   - keeps a final catch-all domains: ["*"] virtual host whose routes
//     return the ratified 403 direct_response (x-agentrunner-egress-reason
//     header + EGRESS_HOST_NOT_ALLOWED body) for everything else.

// denyResponseYAML is the shared direct_response denial action: the
// EGRESS_HOST_NOT_ALLOWED status token travels in both the body and the
// x-agentrunner-egress-reason response header (the same denial convention
// the decision-point ext_proc sidecar renders in dynamic mode; see
// docs/ARCHITECTURE.md "Egress denial convention"). The response
// headers_to_add block is applied by the router filter to local replies,
// so the header rides along with the direct_response body.
const denyResponseYAML = `direct_response:
  status: 403
  body:
    inline_string: "403 egress host not allowed: EGRESS_HOST_NOT_ALLOWED"
response_headers_to_add:
  - header:
      key: x-agentrunner-egress-reason
      value: EGRESS_HOST_NOT_ALLOWED
`

// denyRouteYAML renders one denial route with the given (unique) name.
func denyRouteYAML(name, matchYAML string) string {
	return fmt.Sprintf(
		"- name: %s\n  match: %s\n%s",
		name, matchYAML, indentBlock(denyResponseYAML, 2),
	)
}

// indentBlock indents every non-empty line of block by n spaces.
func indentBlock(block string, n int) string {
	pad := strings.Repeat(" ", n)
	lines := strings.Split(strings.TrimRight(block, "\n"), "\n")
	for i, line := range lines {
		if line != "" {
			lines[i] = pad + line
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

// endpointPortsByHost maps each endpoint host (gateway, session sink, MCP
// server URLs) to the non-443 HTTPS ports it explicitly pins, so static-mode
// CONNECT routes can allow those ports alongside :443 (EGR-10a).
func endpointPortsByHost(dep *v1alpha1.AgenticRunnerDeployment, mcps []resolvedMCPServer) map[string]map[int]struct{} {
	ports := map[string]map[int]struct{}{}
	add := func(rawURL string) {
		u, err := url.Parse(strings.TrimSpace(rawURL))
		if err != nil || u.Host == "" || u.Scheme != "https" {
			return
		}
		host := strings.ToLower(strings.TrimSpace(u.Hostname()))
		p := u.Port()
		if p == "" {
			return
		}
		port, err := strconv.Atoi(p)
		if err != nil || port <= 0 || port == 443 {
			return
		}
		if _, ok := ports[host]; !ok {
			ports[host] = map[int]struct{}{}
		}
		ports[host][port] = struct{}{}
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
	return ports
}

// connectAuthorityRegex builds the :authority constraint for an allowlisted
// host's CONNECT route: the host itself (with "*.example.com" allowlist
// entries expanding to any number of subdomain labels) plus :443 and any
// explicitly pinned HTTPS endpoint ports.
func connectAuthorityRegex(host string, extraPorts []int) string {
	hostPart := regexp.QuoteMeta(host)
	if rest, ok := strings.CutPrefix(host, "*."); ok {
		hostPart = `(?:[A-Za-z0-9-]+\.)*` + regexp.QuoteMeta(rest)
	}
	ports := append([]int{443}, extraPorts...)
	sort.Ints(ports)
	parts := make([]string, 0, len(ports))
	seen := map[int]struct{}{}
	for _, p := range ports {
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		parts = append(parts, ":"+strconv.Itoa(p))
	}
	return "^" + hostPart + "(" + strings.Join(parts, "|") + ")?$"
}

// yamlSingleQuoted renders s as a YAML single-quoted scalar (safe for the
// regex text, which contains backslashes that a double-quoted scalar would
// misinterpret as YAML escapes).
func yamlSingleQuoted(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// buildStaticEnvoyBootstrapYAML renders the static-mode Envoy bootstrap for
// the merged allowlist (cluster defaults + toolchain + deployment + MCP
// egressAllowlists) plus the gateway/session-sink/MCP endpoint hosts.
func buildStaticEnvoyBootstrapYAML(dep *v1alpha1.AgenticRunnerDeployment, tc *v1alpha1.AgenticRunnerToolchain, mcps []resolvedMCPServer, opts Options) string {
	domains, _ := egressDomainsAndPorts(dep, tc, mcps, opts)
	extraPorts := endpointPortsByHost(dep, mcps)

	var b strings.Builder
	b.WriteString(`# Static Envoy egress bootstrap, generated per deployment by agentrunner
# (static egress mode; EGR-00). Unlike the vendored dynamic-mode bootstrap
# (pkg/render/testdata/envoy-bootstrap.yaml, which delegates every host
# decision to the decision-point ext_proc sidecar), this bootstrap
# enforces the merged allowlist in its own route_config: one virtual_host
# per allowlisted/endpoint host, plus a catch-all "*" virtual host returning
# the 403 EGRESS_HOST_NOT_ALLOWED direct_response for everything else. No
# ext_proc filter and no decision-point cluster: static mode needs no
# external proctor, no EgressGrant CRD, and no Kubernetes API access.
static_resources:
  clusters:
    # Upstream cluster for both plain-HTTP and CONNECT traffic. Its
    # dns_cache_config.name MUST equal the name in the
    # envoy.filters.http.dynamic_forward_proxy filter config below:
    # ` + "`envoy --mode validate`" + ` does not catch a cache-name mismatch —
    # the filter and the cluster would silently use two different caches.
    - name: dynamic_forward_proxy_cluster
      # CLUSTER_PROVIDED: the dynamic_forward_proxy cluster type supplies
      # its own load-balancer context.
      lb_policy: CLUSTER_PROVIDED
      cluster_type:
        name: envoy.clusters.dynamic_forward_proxy
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.clusters.dynamic_forward_proxy.v3.ClusterConfig
          dns_cache_config:
            name: egress-dns-cache
            dns_lookup_family: V4_ONLY
  listeners:
    - name: egress
      address:
        socket_address: { address: 127.0.0.1, port_value: ` + strconv.Itoa(envoyBootstrapListenerPort) + ` }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: egress
                # Enable CONNECT so HTTPS clients can tunnel through the
                # explicit proxy (CONNECT <host>:443).
                upgrade_configs:
                  - upgrade_type: "CONNECT"
                # strip_any_host_port: a CONNECT target carries an explicit
                # port (CONNECT api.github.com:443) while the listener port
                # is 10000, so the default strip_matching_host_port would
                # leave :authority as "api.github.com:443" and it would
                # never match domains: ["api.github.com"]. Stripping any
                # port makes the virtual_host domain match; Envoy restores
                # the original CONNECT target port upstream for tunnels.
                strip_any_host_port: true
                http_filters:
                  - name: envoy.filters.http.dynamic_forward_proxy
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.dynamic_forward_proxy.v3.FilterConfig
                      # INVARIANT: this dns_cache_config must match
                      # dynamic_forward_proxy_cluster's dns_cache_config
                      # above (same-name caches are shared and must agree,
                      # including dns_lookup_family: V4_ONLY).
                      dns_cache_config:
                        name: egress-dns-cache
                        dns_lookup_family: V4_ONLY
                  - name: envoy.filters.http.router
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
                route_config:
                  name: egress
                  virtual_hosts:
`)

	for _, host := range domains {
		regex := connectAuthorityRegex(host, sortedInts(extraPorts[host]))
		fmt.Fprintf(&b, "                    # %s: allowlisted host.\n", host)
		fmt.Fprintf(&b, "                    - name: allow-%s\n", host)
		fmt.Fprintf(&b, "                      domains: [%s]\n", yamlSingleQuoted(host))
		fmt.Fprintf(&b, "                      routes:\n")
		// EGR-10a: CONNECT tunnels are scoped to :443 plus any explicit
		// external HTTPS endpoint port for this host; the header constraint
		// also pins the route to the exact virtual_host host. Any CONNECT
		// that falls through to the deny route below is rejected with the
		// ratified 403 convention instead of reaching the proxy.
		fmt.Fprintf(&b, "                        - name: allow-%s-connect\n", host)
		fmt.Fprintf(&b, "                          match:\n")
		fmt.Fprintf(&b, "                            connect_matcher: {}\n")
		fmt.Fprintf(&b, "                            headers:\n")
		fmt.Fprintf(&b, "                              - name: \":authority\"\n")
		fmt.Fprintf(&b, "                                string_match:\n")
		fmt.Fprintf(&b, "                                  safe_regex:\n")
		fmt.Fprintf(&b, "                                    google_re2: {}\n")
		fmt.Fprintf(&b, "                                    regex: %s\n", yamlSingleQuoted(regex))
		fmt.Fprintf(&b, "                          route:\n")
		fmt.Fprintf(&b, "                            cluster: dynamic_forward_proxy_cluster\n")
		fmt.Fprintf(&b, "                            upgrade_configs:\n")
		fmt.Fprintf(&b, "                              - upgrade_type: \"CONNECT\"\n")
		fmt.Fprintf(&b, "                                connect_config: {}\n")
		// Catch-all CONNECT denial for this host (non-allowed target ports
		// and any CONNECT the scoped route above does not match).
		b.WriteString(indentBlock(denyRouteYAML(
			"allow-"+host+"-connect-deny", "{ connect_matcher: {} }"), 24))
		// Plain HTTP: absolute-form request targets are resolved via the
		// same dynamic forward proxy.
		fmt.Fprintf(&b, "                        - name: allow-%s-plain-http\n", host)
		fmt.Fprintf(&b, "                          match: { prefix: \"/\" }\n")
		fmt.Fprintf(&b, "                          route:\n")
		fmt.Fprintf(&b, "                            cluster: dynamic_forward_proxy_cluster\n")
	}

	// Final catch-all: every host that matched no allowlisted virtual_host
	// lands here and gets the ratified 403 direct_response. The CONNECT and
	// plain-HTTP routes both deny so CONNECT targets (which carry no path)
	// and absolute-form requests are both covered.
	b.WriteString("                    - name: deny-all\n")
	b.WriteString("                      domains: [\"*\"]\n")
	b.WriteString("                      routes:\n")
	b.WriteString(indentBlock(denyRouteYAML("deny-all-connect", "{ connect_matcher: {} }"), 24))
	b.WriteString(indentBlock(denyRouteYAML("deny-all-plain-http", "{ prefix: \"/\" }"), 24))

	return b.String()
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
func buildStaticEnvoyBootstrapConfigMap(dep *v1alpha1.AgenticRunnerDeployment, tc *v1alpha1.AgenticRunnerToolchain, mcps []resolvedMCPServer, ns, name string, opts Options) K8sObject {
	return K8sObject{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata": K8sObject{
			"name":      name,
			"namespace": ns,
			"labels":    commonLabels(dep),
		},
		"data": map[string]string{
			"envoy.yaml": buildStaticEnvoyBootstrapYAML(dep, tc, mcps, opts),
		},
	}
}
