package render

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"sigs.k8s.io/yaml"
)

const (
	// DefaultEgressGateNamespace is the default namespace hosting the
	// egress-gate Service (used for UpstreamTlsContext SNI).
	DefaultEgressGateNamespace = "egress-gate"
	// DefaultEgressGateAudience is the default projected ServiceAccount token
	// audience for egress-gate TokenReview auth (matches addons/egress-gate).
	DefaultEgressGateAudience = "agentrunner-egress-gate"

	egressGateTokenDir        = "/var/run/secrets/tokens"
	egressGateTokenFile       = "egress-gate-token"
	egressGateSDSFile         = "sds.yaml"
	egressGateCADir           = "/etc/egress-gate"
	egressGateCAFile          = "ca.crt"
	egressGateSecretName      = "egress-gate-token"
	egressGateClusterName     = "egress_gate"
	egressGateHopListenerName = "egress_gate_hop"
	egressGateHopClusterName  = "egress_gate_hop_cluster"
)

// githubActionsGatedDomains is the GitHub Actions service-domain allowlist
// appended to every rendered allowlist (in-pod Envoy route config in static
// mode, tls-inspect SNI server_names, and the decision-point --allow args in
// dynamic mode) when egress-gate is enabled (EGR-01 1B-Gate). With
// 0.0.0.0/0 replaced by the gate rule, these domains must survive the
// in-pod allowlist or ARC's control plane and job steps break:
//   - github.com / api.github.com: ARC runner registration and the stock
//     runner container's GitHub API traffic (job handshake, polling).
//   - codeload.github.com: the runner downloads `uses:` action repositories
//     as tarballs — the api.github.com /repos/<owner>/<repo>/tarball/<ref>
//     URL 302-redirects to codeload.github.com, and the transfer happens
//     against that host (CONNECT/SNI through the in-pod Envoy), so action
//     downloads break without it.
//   - *.actions.githubusercontent.com (with its results-receiver and
//     pipelines subdomains spelled out for the decision-point's exact-match
//     --allow args): job logs, cache hits, and telemetry endpoints.
//   - *.blob.core.windows.net: GitHub artifact uploads and actions/cache
//     hand the ARC runner process presigned Azure Blob SAS URLs (via the
//     @actions/* libraries); with HTTPS_PROXY now set on the stock runner
//     container under gating, those SAS hosts are dialed through the in-pod
//     Envoy CONNECT tunnel (SNI = <account>.blob.core.windows.net), so the
//     wildcard is required for upload-artifact/cache to survive. Kind
//     smoke test pending (issue #283 Verification) — if a job is observed to
//     dial Blob outside the proxy path, this entry can be narrowed; keeping
//     it only widens the SNI allowlist for GitHub's own artifact storage.
//
// Dynamic-mode caveat (PR #293 review): the decision-point's --allow args
// have historically been treated as exact-match hosts (which is why the
// results-receiver/pipelines subdomains are spelled out above), so under
// gating the wildcard entries here (*.blob.core.windows.net and any
// *.actions.githubusercontent.com subdomain beyond the two explicit ones)
// may not match at the decision point even though static mode handles them
// via Envoy server_names / route-config suffix matching. Consequently,
// actions/upload-artifact and actions/cache — whose SAS URLs target
// <account>.blob.core.windows.net hosts that cannot be enumerated ahead of
// time — can be denied by the decision point in dynamic mode unless the
// decision-point build is confirmed to support suffix/wildcard --allow
// entries or an EgressGrant covering the Blob hosts is required. This is
// documented in docs/ONBOARDING.md's egress-gate rollout section; the kind
// smoke test (issue #283 Verification) must exercise artifact upload in
// dynamic mode to confirm.
var githubActionsGatedDomains = []string{
	"github.com",
	"api.github.com",
	"codeload.github.com",
	"*.actions.githubusercontent.com",
	"results-receiver.actions.githubusercontent.com",
	"pipelines.actions.githubusercontent.com",
	"*.blob.core.windows.net",
}

// egressGateEnabled reports whether 1B-Gate (EGR-01) outer egress-gate
// tunneling is enabled on opts.
func (o Options) egressGateEnabled() bool {
	return strings.TrimSpace(o.EgressGateAddress) != ""
}

// parseEgressGateAddress validates and splits EgressGateAddress into host and
// port, and requires EgressGateCAConfigMap whenever gating is enabled.
func (o Options) parseEgressGateTarget() (host string, port int, err error) {
	addr := strings.TrimSpace(o.EgressGateAddress)
	h, pStr, splitErr := net.SplitHostPort(addr)
	if splitErr != nil || strings.TrimSpace(h) == "" {
		return "", 0, fmt.Errorf("egressGateAddress %q must be host:port", o.EgressGateAddress)
	}
	p, convErr := strconv.Atoi(pStr)
	if convErr != nil || p <= 0 || p > 65535 {
		return "", 0, fmt.Errorf("egressGateAddress %q has invalid port %q", o.EgressGateAddress, pStr)
	}
	if strings.TrimSpace(o.EgressGateCAConfigMap) == "" {
		return "", 0, fmt.Errorf("egressGateCAConfigMap is required when egressGateAddress (%q) is set", o.EgressGateAddress)
	}
	return strings.TrimSpace(h), p, nil
}

// egressGateSelectorNamespace returns the namespace the egress-gate lives in:
// when the EgressGateAddress host is a cluster service DNS name
// (<svc>.<ns>.svc...), its namespace component wins (so an address pointing at
// a gate deployed outside EgressGateNamespace is still reachable), otherwise
// the configured EgressGateNamespace (defaulted to DefaultEgressGateNamespace)
// applies. Both the NetworkPolicy egress-gate rule and the UpstreamTlsContext
// SNI (see egressGateSNI) derive from this single function, so the two can
// never disagree about where the gate lives.
func (o Options) egressGateSelectorNamespace() string {
	if host, _, err := o.parseEgressGateTarget(); err == nil {
		if ns := clusterServiceNamespace(host); ns != "" {
			return ns
		}
	}
	if ns := strings.TrimSpace(o.EgressGateNamespace); ns != "" {
		return ns
	}
	return DefaultEgressGateNamespace
}

// egressGateSNI returns the UpstreamTlsContext SNI for the egress_gate
// cluster. The namespace is derived exactly like the NetworkPolicy egress rule
// (egressGateSelectorNamespace), so a cluster-scoped address such as
// egress-gate.custom-gate.svc:8443 produces SNI egress-gate.custom-gate.svc
// matching the opened netpol namespace instead of a mismatched
// egress-gate.<EgressGateNamespace>.svc that would fail the gate cert's SAN
// check (fail-closed but dead on arrival).
func (o Options) egressGateSNI() string {
	return fmt.Sprintf("egress-gate.%s.svc", o.egressGateSelectorNamespace())
}

// egressGateSDSDocument returns the composed Envoy filesystem-SDS
// DiscoveryResponse document projected alongside the ServiceAccount token in
// /var/run/secrets/tokens/sds.yaml. Envoy's filesystem SDS parses the path as
// a DiscoveryResponse (not a raw JWT), and watched_directory on
// /var/run/secrets/tokens triggers reloads whenever kubelet rotates the
// projected token.
func egressGateSDSDocument() string {
	return fmt.Sprintf(`resources:
  - "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret
    name: %s
    generic_secret:
      secret:
        filename: %s/%s
`, egressGateSecretName, egressGateTokenDir, egressGateTokenFile)
}

// buildEgressGateClustersYAML renders the egress_gate_hop_cluster (internal
// address) and egress_gate (STRICT_DNS, HTTP/2, UpstreamTlsContext) cluster
// YAML entries for the static-mode Envoy bootstrap.
func buildEgressGateClustersYAML(opts Options) string {
	host, port, err := opts.parseEgressGateTarget()
	if err != nil {
		// Callers validate opts.parseEgressGateTarget() before rendering.
		return ""
	}
	return fmt.Sprintf(`    # EGR-01 (1B-Gate): internal cluster carrying SNI-checked tunnels from
    # tls-inspect into the egress_gate_hop credential-injecting HCM.
    - name: %s
      type: STATIC
      connect_timeout: 1s
      load_assignment:
        cluster_name: %s
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    envoy_internal_address:
                      server_listener_name: %s
    # EGR-01 (1B-Gate): outer stateless egress-gate Service (TLS, HTTP/2).
    - name: %s
      type: STRICT_DNS
      dns_lookup_family: V4_ONLY
      connect_timeout: 5s
      typed_extension_protocol_options:
        envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
          "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
          explicit_http_config:
            http2_protocol_options: {}
      transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
          sni: %s
          common_tls_context:
            validation_context:
              trusted_ca:
                filename: %s/%s
      load_assignment:
        cluster_name: %s
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address:
                      address: %s
                      port_value: %d
`,
		egressGateHopClusterName,
		egressGateHopClusterName,
		egressGateHopListenerName,
		egressGateClusterName,
		yamlSingleQuoted(opts.egressGateSNI()),
		egressGateCADir,
		egressGateCAFile,
		egressGateClusterName,
		yamlSingleQuoted(host),
		port,
	)
}

// buildEgressGateHopListenerYAML renders the egress_gate_hop internal HCM
// listener for static mode: injects Proxy-Authorization: Bearer <jwt> from the
// projected ServiceAccount token via credential_injector + filesystem SDS and
// forwards the HTTP/2 CONNECT end-to-end to the egress_gate cluster.
func buildEgressGateHopListenerYAML() string {
	return fmt.Sprintf(`    # EGR-01 (1B-Gate): internal HCM that injects the projected SA JWT as
    # Proxy-Authorization via credential_injector (filesystem SDS + directory
    # watch for kubelet token rotation) and proxies the HTTP/2 CONNECT
    # end-to-end to egress-gate (no connect_config: egress-gate is itself a
    # CONNECT proxy and authenticates the tunnel via Proxy-Authorization).
    - name: %s
      internal_listener: {}
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: %s
                access_log:
                  - name: envoy.access_loggers.stdout
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog
                      log_format:
                        json_format:
                          method: '%%REQ(:METHOD)%%'
                          authority: '%%REQ(:AUTHORITY)%%'
                          response_code: '%%RESPONSE_CODE%%'
                          response_flags: '%%RESPONSE_FLAGS%%'
                          bytes_received: '%%BYTES_RECEIVED%%'
                          bytes_sent: '%%BYTES_SENT%%'
                          duration: '%%DURATION%%'
                          upstream_host: '%%UPSTREAM_HOST%%'
                upgrade_configs:
                  - upgrade_type: "CONNECT"
                http_filters:
                  - name: envoy.filters.http.credential_injector
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.credential_injector.v3.CredentialInjector
                      overwrite: true
                      credential:
                        name: envoy.http.injected_credentials.generic
                        typed_config:
                          "@type": type.googleapis.com/envoy.extensions.http.injected_credentials.generic.v3.Generic
                          header: Proxy-Authorization
                          header_value_prefix: "Bearer "
                          credential:
                            name: %s
                            sds_config:
                              path_config_source:
                                path: %s/%s
                                watched_directory:
                                  path: %s
                  - name: envoy.filters.http.router
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
                route_config:
                  name: %s
                  virtual_hosts:
                    - name: %s
                      domains: ["*"]
                      routes:
                        - match:
                            connect_matcher: {}
                          route:
                            cluster: %s
                            upgrade_configs:
                              - upgrade_type: "CONNECT"
`,
		egressGateHopListenerName,
		egressGateHopListenerName,
		egressGateSecretName,
		egressGateTokenDir,
		egressGateSDSFile,
		egressGateTokenDir,
		egressGateHopListenerName,
		egressGateClusterName,
		egressGateClusterName,
	)
}

// Scope note (intentional, per EGR-01 review): only CONNECT/HTTPS tunnels
// transit the gate. Plain-HTTP absolute-form requests still bypass it —
// dynamic mode keeps the prefix-/ route to dynamic_forward_proxy_cluster and
// static mode routes http://-pinned hosts the same way — so they never see
// the credential_injector hop. The gate is the credential-tunnel choke point,
// not a choke point for every request.
//
// injectEgressGateDynamic mutates the rendered dynamic-mode Envoy bootstrap to
// route SNI-validated CONNECT tunnels from sni_ext_proc through
// egress_gate_hop_cluster -> egress_gate_hop (credential_injector) ->
// egress_gate. The vendored testdata file stays verbatim so
// TestEnvoyBootstrapParity remains unaffected.
func injectEgressGateDynamic(payload string, opts Options) (string, error) {
	host, port, err := opts.parseEgressGateTarget()
	if err != nil {
		return "", err
	}
	var bootstrap map[string]any
	if err := yaml.Unmarshal([]byte(payload), &bootstrap); err != nil {
		return "", fmt.Errorf("unmarshal dynamic envoy bootstrap for egress-gate injection: %w", err)
	}
	// Envoy's GenericSecretSdsApi (used by credential_injector's filesystem
	// SDS) requires node.id and node.cluster in the bootstrap.
	if _, hasNode := bootstrap["node"]; !hasNode {
		bootstrap["node"] = map[string]any{
			"id":      "agentrunner-envoy",
			"cluster": "agentrunner-egress",
		}
	}
	statics, ok := bootstrap["static_resources"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("dynamic envoy bootstrap: static_resources missing or not a mapping")
	}
	clusters, ok := statics["clusters"].([]any)
	if !ok {
		return "", fmt.Errorf("dynamic envoy bootstrap: clusters missing or not a list")
	}
	listeners, ok := statics["listeners"].([]any)
	if !ok {
		return "", fmt.Errorf("dynamic envoy bootstrap: listeners missing or not a list")
	}

	// Append egress_gate_hop_cluster and egress_gate clusters.
	clusters = append(clusters,
		map[string]any{
			"name":            egressGateHopClusterName,
			"type":            "STATIC",
			"connect_timeout": "1s",
			"load_assignment": map[string]any{
				"cluster_name": egressGateHopClusterName,
				"endpoints": []any{
					map[string]any{
						"lb_endpoints": []any{
							map[string]any{
								"endpoint": map[string]any{
									"address": map[string]any{
										"envoy_internal_address": map[string]any{
											"server_listener_name": egressGateHopListenerName,
										},
									},
								},
							},
						},
					},
				},
			},
		},
		map[string]any{
			"name":              egressGateClusterName,
			"type":              "STRICT_DNS",
			"dns_lookup_family": "V4_ONLY",
			"connect_timeout":   "5s",
			"typed_extension_protocol_options": map[string]any{
				"envoy.extensions.upstreams.http.v3.HttpProtocolOptions": map[string]any{
					"@type": "type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions",
					"explicit_http_config": map[string]any{
						"http2_protocol_options": map[string]any{},
					},
				},
			},
			"transport_socket": map[string]any{
				"name": "envoy.transport_sockets.tls",
				"typed_config": map[string]any{
					"@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext",
					"sni":   opts.egressGateSNI(),
					"common_tls_context": map[string]any{
						"validation_context": map[string]any{
							"trusted_ca": map[string]any{
								"filename": egressGateCADir + "/" + egressGateCAFile,
							},
						},
					},
				},
			},
			"load_assignment": map[string]any{
				"cluster_name": egressGateClusterName,
				"endpoints": []any{
					map[string]any{
						"lb_endpoints": []any{
							map[string]any{
								"endpoint": map[string]any{
									"address": map[string]any{
										"socket_address": map[string]any{
											"address":    host,
											"port_value": port,
										},
									},
								},
							},
						},
					},
				},
			},
		},
	)
	statics["clusters"] = clusters

	// Retarget sni_ext_proc's CONNECT route from dynamic_forward_proxy_cluster
	// to egress_gate_hop_cluster (keeping ext_proc intact so the real SNI is
	// still policy-checked before reaching egress_gate_hop, and omitting
	// connect_config so CONNECT rides through to egress_gate_hop).
	retargeted := false
	for _, raw := range listeners {
		l, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if name, _ := l["name"].(string); name != "sni_ext_proc" {
			continue
		}
		if err := retargetSNIExtProcToGateHop(l); err != nil {
			return "", err
		}
		retargeted = true
		break
	}
	if !retargeted {
		return "", fmt.Errorf("dynamic envoy bootstrap: missing sni_ext_proc listener for egress-gate wiring")
	}

	// Append the egress_gate_hop internal listener (with access_log + credential_injector).
	listeners = append(listeners, buildEgressGateHopListenerObject(true))
	statics["listeners"] = listeners

	out, err := yaml.Marshal(bootstrap)
	if err != nil {
		return "", fmt.Errorf("re-marshal dynamic envoy bootstrap after egress-gate injection: %w", err)
	}
	return string(out), nil
}

func retargetSNIExtProcToGateHop(listener map[string]any) error {
	chains, ok := listener["filter_chains"].([]any)
	if !ok || len(chains) != 1 {
		return fmt.Errorf("dynamic envoy bootstrap: sni_ext_proc: expected 1 filter_chain, got %d", len(chains))
	}
	chain, ok := chains[0].(map[string]any)
	if !ok {
		return fmt.Errorf("dynamic envoy bootstrap: sni_ext_proc: filter_chain[0] not a mapping")
	}
	filters, ok := chain["filters"].([]any)
	if !ok || len(filters) == 0 {
		return fmt.Errorf("dynamic envoy bootstrap: sni_ext_proc: no filters")
	}
	hcm, ok := filters[0].(map[string]any)
	if !ok {
		return fmt.Errorf("dynamic envoy bootstrap: sni_ext_proc: filter[0] not a mapping")
	}
	tc, ok := hcm["typed_config"].(map[string]any)
	if !ok {
		return fmt.Errorf("dynamic envoy bootstrap: sni_ext_proc: typed_config not a mapping")
	}
	// Drop dynamic_forward_proxy from sni_ext_proc's http_filters so no
	// in-pod upstream DNS lookup is attempted before egress_gate_hop.
	if httpFilters, ok := tc["http_filters"].([]any); ok {
		kept := make([]any, 0, len(httpFilters))
		for _, f := range httpFilters {
			fm, ok := f.(map[string]any)
			if ok && fm["name"] == "envoy.filters.http.dynamic_forward_proxy" {
				continue
			}
			kept = append(kept, f)
		}
		tc["http_filters"] = kept
	}
	rc, ok := tc["route_config"].(map[string]any)
	if !ok {
		return fmt.Errorf("dynamic envoy bootstrap: sni_ext_proc: route_config not a mapping")
	}
	vhosts, ok := rc["virtual_hosts"].([]any)
	if !ok || len(vhosts) == 0 {
		return fmt.Errorf("dynamic envoy bootstrap: sni_ext_proc: virtual_hosts missing")
	}
	vh, ok := vhosts[0].(map[string]any)
	if !ok {
		return fmt.Errorf("dynamic envoy bootstrap: sni_ext_proc: virtual_hosts[0] not a mapping")
	}
	routes, ok := vh["routes"].([]any)
	if !ok || len(routes) == 0 {
		return fmt.Errorf("dynamic envoy bootstrap: sni_ext_proc: routes missing")
	}
	r0, ok := routes[0].(map[string]any)
	if !ok {
		return fmt.Errorf("dynamic envoy bootstrap: sni_ext_proc: routes[0] not a mapping")
	}
	routeAction, ok := r0["route"].(map[string]any)
	if !ok {
		return fmt.Errorf("dynamic envoy bootstrap: sni_ext_proc: routes[0].route not a mapping")
	}
	routeAction["cluster"] = egressGateHopClusterName
	// End-to-end CONNECT upgrade to egress_gate_hop (no connect_config: {}
	// which would terminate the CONNECT before egress_gate_hop sees it).
	routeAction["upgrade_configs"] = []any{
		map[string]any{
			"upgrade_type": "CONNECT",
		},
	}
	return nil
}

func buildEgressGateHopListenerObject(includeEgressMetadata bool) map[string]any {
	return map[string]any{
		"name":              egressGateHopListenerName,
		"internal_listener": map[string]any{},
		"filter_chains": []any{
			map[string]any{
				"filters": []any{
					map[string]any{
						"name": "envoy.filters.network.http_connection_manager",
						"typed_config": map[string]any{
							"@type":       "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
							"stat_prefix": egressGateHopListenerName,
							"access_log":  []any{envoyStdoutAccessLogEntry(includeEgressMetadata)},
							"upgrade_configs": []any{
								map[string]any{"upgrade_type": "CONNECT"},
							},
							"http_filters": []any{
								map[string]any{
									"name": "envoy.filters.http.credential_injector",
									"typed_config": map[string]any{
										"@type":     "type.googleapis.com/envoy.extensions.filters.http.credential_injector.v3.CredentialInjector",
										"overwrite": true,
										"credential": map[string]any{
											"name": "envoy.http.injected_credentials.generic",
											"typed_config": map[string]any{
												"@type":  "type.googleapis.com/envoy.extensions.http.injected_credentials.generic.v3.Generic",
												"header": "Proxy-Authorization",
												// header_value_prefix: upstream field 3 of Generic (Envoy >= v1.37);
												// the gate requires the "Bearer " scheme — keep (see the static-mode copy).
												"header_value_prefix": "Bearer ",
												"credential": map[string]any{
													"name": egressGateSecretName,
													"sds_config": map[string]any{
														"path_config_source": map[string]any{
															"path": egressGateTokenDir + "/" + egressGateSDSFile,
															"watched_directory": map[string]any{
																"path": egressGateTokenDir,
															},
														},
													},
												},
											},
										},
									},
								},
								map[string]any{
									"name": "envoy.filters.http.router",
									"typed_config": map[string]any{
										"@type": "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router",
									},
								},
							},
							"route_config": map[string]any{
								"name": egressGateHopListenerName,
								"virtual_hosts": []any{
									map[string]any{
										"name":    egressGateClusterName,
										"domains": []any{"*"},
										"routes": []any{
											map[string]any{
												"match": map[string]any{
													"connect_matcher": map[string]any{},
												},
												"route": map[string]any{
													"cluster": egressGateClusterName,
													"upgrade_configs": []any{
														map[string]any{
															"upgrade_type": "CONNECT",
														},
													},
												},
											},
										},
									},
								},
							},
						},
					},
				},
			},
		},
	}
}

// EgressGateDNSLockdown returns the EGR-03 pod-level DNS lockdown rendered
// into every runner pod when egress gating is enabled: dnsPolicy "None" plus
// a dnsConfig that pins the resolver to the operator-supplied cluster DNS
// servers, confines the pod's search domains to the cluster-internal suffixes,
// and pins ndots to the kubelet default (5).
//
// Rationale (issue #284): once gating is on, all L7 egress funnels through
// in-pod Envoy -> egress-gate and the gate dials upstream by name, so the
// runner pod itself no longer needs external recursive DNS resolution — the
// only names it must still resolve are cluster-internal (the gate Service
// FQDN via Envoy STRICT_DNS, and in-cluster NO_PROXY gateway/sessionSink/MCP
// endpoints via kube-dns). The nameservers must be pinned explicitly: with
// dnsPolicy "None" kubelet does NOT fall back to the node's resolver (it
// starts from an empty DNS config and merges only the pod dnsConfig on top),
// so a dnsConfig without nameservers leaves the pod with no resolver at all
// and every in-pod resolution dead. nameservers must therefore list the
// cluster resolver IPs (the kube-dns/CoreDNS Service ClusterIP and/or the GKE
// NodeLocal DNSCache link-local address 169.254.20.10), sourced from the
// --egress-gate-dns-servers flag — exactly the targets the EGR-02 NetworkPolicy
// rule scopes UDP/TCP 53 to, so the pod cannot gain a DNS path the policy does
// not already police. dnsConfig.searches replaces the base search list,
// confining relative-name expansion to cluster scopes; external FQDNs still
// traverse kube-dns's upstream forwarder until the cluster side confines
// forwarding (documented residual risk in the docs/SECURITY.md EGR-03 row —
// the rejected alternative, an in-pod resolver sidecar, would need to bind
// port 53, which requires CAP_NET_BIND_SERVICE that EGR-09 drops and GKE
// Autopilot forbids root containers to regain, plus a whole new image to
// ship).
//
// namespace is the runner pod namespace ("default" when empty); nameservers
// are the cluster DNS IPs from Options.EgressGateDNSServers (validated
// non-empty IP literals by Render's gating validation). doctor uses the same
// helper to verify live AutoscalingRunnerSets, so the render and the check can
// never drift.
func EgressGateDNSLockdown(namespace string, nameservers []string) (dnsPolicy string, dnsConfig K8sObject) {
	if strings.TrimSpace(namespace) == "" {
		namespace = "default"
	}
	servers := make([]any, 0, len(nameservers))
	for _, ns := range nameservers {
		servers = append(servers, ns)
	}
	return "None", K8sObject{
		"nameservers": servers,
		"searches": []any{
			namespace + ".svc.cluster.local",
			"svc.cluster.local",
			"cluster.local",
		},
		"options": []any{
			K8sObject{"name": "ndots", "value": "5"},
		},
	}
}

// buildEgressGateVolumes returns the two pod volumes required when egress-gate
// tunneling is enabled: the projected ServiceAccount token + SDS document
// volume (mounted only into envoy) and the gate CA ConfigMap volume (mounted
// only into envoy).
func buildEgressGateVolumes(envoyBootstrapCMName string, opts Options) []K8sObject {
	return []K8sObject{
		{
			"name": "egress-gate-token",
			"projected": K8sObject{
				"sources": []K8sObject{
					{
						"serviceAccountToken": K8sObject{
							"audience":          opts.EgressGateAudience,
							"expirationSeconds": 3600,
							"path":              egressGateTokenFile,
						},
					},
					{
						"configMap": K8sObject{
							"name": envoyBootstrapCMName,
							"items": []K8sObject{
								{"key": egressGateSDSFile, "path": egressGateSDSFile},
							},
						},
					},
				},
			},
		},
		{
			"name": "egress-gate-ca",
			"configMap": K8sObject{
				"name": opts.EgressGateCAConfigMap,
				"items": []K8sObject{
					{"key": egressGateCAFile, "path": egressGateCAFile},
				},
			},
		},
	}
}
