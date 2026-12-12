package render

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"sigs.k8s.io/yaml"
)

const (
	// DefaultEgressSinkNamespace is the default namespace hosting the
	// egress-sink ALS receiver (used for the NetworkPolicy sink rule when the
	// EgressSinkAddress host is not a <svc>.<ns>.svc... cluster name).
	DefaultEgressSinkNamespace = "egress-sink"

	egressSinkClusterName = "egress_sink"
	egressSinkLogName     = "agentrunner-egress-sink"
)

// egressSinkEnabled reports whether the optional Envoy ALS egress sink
// (docs/notes/future-addons.md §3.4) is enabled on opts.
func (o Options) egressSinkEnabled() bool {
	return strings.TrimSpace(o.EgressSinkAddress) != ""
}

// parseEgressSinkTarget validates and splits EgressSinkAddress into host and
// port (same fail-closed host:port shape as parseEgressGateTarget).
func (o Options) parseEgressSinkTarget() (host string, port int, err error) {
	addr := strings.TrimSpace(o.EgressSinkAddress)
	h, pStr, splitErr := net.SplitHostPort(addr)
	if splitErr != nil || strings.TrimSpace(h) == "" {
		return "", 0, fmt.Errorf("egressSinkAddress %q must be host:port", o.EgressSinkAddress)
	}
	p, convErr := strconv.Atoi(pStr)
	if convErr != nil || p <= 0 || p > 65535 {
		return "", 0, fmt.Errorf("egressSinkAddress %q has invalid port %q", o.EgressSinkAddress, pStr)
	}
	return strings.TrimSpace(h), p, nil
}

// egressSinkSelectorNamespace returns the namespace the egress-sink lives in:
// when the EgressSinkAddress host is a cluster service DNS name
// (<svc>.<ns>.svc...), its namespace component wins (so an address pointing at
// a sink deployed outside EgressSinkNamespace is still reachable), otherwise
// the configured EgressSinkNamespace (defaulted to
// DefaultEgressSinkNamespace) applies. The namespace is derived exactly like
// egressGateSelectorNamespace, so the NetworkPolicy sink rule (and any future
// SNI/identity logic) can never disagree about where the sink lives.
func (o Options) egressSinkSelectorNamespace() string {
	if host, _, err := o.parseEgressSinkTarget(); err == nil {
		if ns := clusterServiceNamespace(host); ns != "" {
			return ns
		}
	}
	if ns := strings.TrimSpace(o.EgressSinkNamespace); ns != "" {
		return ns
	}
	return DefaultEgressSinkNamespace
}

// egressSinkCluster returns the STRICT_DNS egress_sink cluster: h2c
// (explicit_http_config.http2_protocol_options, NO transport_socket) per the
// gRPC ALS contract in docs/notes/future-addons.md §3.4, load-balanced to the
// sink address.
func egressSinkCluster(host string, port int) map[string]any {
	return map[string]any{
		"name":              egressSinkClusterName,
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
		"load_assignment": map[string]any{
			"cluster_name": egressSinkClusterName,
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
	}
}

// egressSinkAccessLogEntry returns the gRPC ALS access_log entry appended
// alongside the stdout JSON entry on every HCM. HttpGrpcAccessLogConfig takes
// no json_format/log_format: Envoy streams structured HTTPAccessLogEntry
// protobufs natively (method, authority, response code/flags, bytes, duration,
// upstream host, and common_properties.metadata for decision-point dynamic
// metadata — the ALS path's carrier for the egress decision-point caller
// identity, superseding the stdout entry's %DYNAMIC_METADATA(egress)% string).
func egressSinkAccessLogEntry() map[string]any {
	return map[string]any{
		"name": "envoy.access_loggers.http_grpc",
		"typed_config": map[string]any{
			"@type": "type.googleapis.com/envoy.extensions.access_loggers.grpc.v3.HttpGrpcAccessLogConfig",
			"common_config": map[string]any{
				"log_name": egressSinkLogName,
				"grpc_service": map[string]any{
					"envoy_grpc": map[string]any{
						"cluster_name": egressSinkClusterName,
					},
				},
			},
		},
	}
}

// enrichEgressSinkNode sets the per-deployment attribution the ALS
// StreamAccessLogs requests carry: node.id = "<ns>.<deployment-name>",
// node.cluster = "agentrunner-egress", node.metadata = {namespace,
// deployment} — preserving whatever SDS-required keys the node block already
// carries (injectEgressGateDynamic synthesizes
// {id: agentrunner-envoy, cluster: agentrunner-egress} for
// GenericSecretSdsApi, which must NOT be treated as a conflict). Fail closed
// only on genuinely conflicting shapes (node or node.metadata not a mapping,
// or a node.cluster that is not the agentrunner-egress cluster).
//
// Attribution limitation: the bootstrap comes from a per-deployment
// ConfigMap, so this is per-deployment attribution, not per-pod —
// tamper-proof per-pod attribution is the egress-gate's job
// (docs/notes/future-addons.md §3.4).
func enrichEgressSinkNode(bootstrap map[string]any, ns, deploymentName string) error {
	nodeRaw, exists := bootstrap["node"]
	if !exists {
		nodeRaw = map[string]any{}
		bootstrap["node"] = nodeRaw
	}
	node, ok := nodeRaw.(map[string]any)
	if !ok {
		return fmt.Errorf("envoy bootstrap: node block is not a mapping; refusing egress-sink node enrichment")
	}
	if cluster, exists := node["cluster"]; exists {
		s, _ := cluster.(string)
		if s != "agentrunner-egress" {
			return fmt.Errorf("envoy bootstrap: conflicting node.cluster %q (want %q) for egress-sink attribution", s, "agentrunner-egress")
		}
	}
	node["id"] = ns + "." + deploymentName
	node["cluster"] = "agentrunner-egress"
	metaRaw, exists := node["metadata"]
	if !exists {
		metaRaw = map[string]any{}
		node["metadata"] = metaRaw
	}
	meta, ok := metaRaw.(map[string]any)
	if !ok {
		return fmt.Errorf("envoy bootstrap: node.metadata is not a mapping; refusing egress-sink node enrichment")
	}
	meta["namespace"] = ns
	meta["deployment"] = deploymentName
	return nil
}

// injectEgressSink mutates the RENDERED Envoy bootstrap payload (the
// generated static-mode bootstrap or the vendored dynamic-mode bootstrap
// after injectEnvoyAccessLog / injectEgressGateDynamic) to wire the optional
// Envoy ALS egress sink (docs/notes/future-addons.md §3.4): it appends the
// egress_sink h2c cluster, appends the gRPC ALS access_log entry ALONGSIDE
// the existing stdout entry (never replacing it) on every HCM — the outer
// egress listener, the sni_ext_proc hop, and the egress_gate_hop internal
// listener in gated renders — and enriches the bootstrap node block with the
// per-deployment attribution ({namespace, deployment} metadata).
//
// Mirrors the established injectEnvoyAccessLog / injectEgressGateDynamic
// pattern: egresswire.RenderStaticBootstrap keeps ownership of the
// static-mode shape (shared with sibling repos) and the vendored testdata
// stays verbatim, so TestEnvoyBootstrapParity is unaffected. Fail-open:
// Envoy drops ALS logs when the sink is unreachable — egress is never blocked
// by sink health.
func injectEgressSink(payload string, ns, deploymentName string, opts Options) (string, error) {
	host, port, err := opts.parseEgressSinkTarget()
	if err != nil {
		return "", err
	}
	var bootstrap map[string]any
	if err := yaml.Unmarshal([]byte(payload), &bootstrap); err != nil {
		return "", fmt.Errorf("unmarshal envoy bootstrap for egress-sink injection: %w", err)
	}
	statics, ok := bootstrap["static_resources"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("envoy bootstrap: static_resources missing or not a mapping")
	}
	clusters, ok := statics["clusters"].([]any)
	if !ok {
		return "", fmt.Errorf("envoy bootstrap: clusters missing or not a list")
	}
	statics["clusters"] = append(clusters, egressSinkCluster(host, port))

	listeners, ok := statics["listeners"].([]any)
	if !ok {
		return "", fmt.Errorf("envoy bootstrap: listeners missing or not a list")
	}
	hcmCount := 0
	for _, raw := range listeners {
		l, ok := raw.(map[string]any)
		if !ok {
			return "", fmt.Errorf("envoy bootstrap: listener entry is not a mapping")
		}
		name, _ := l["name"].(string)
		chains, ok := l["filter_chains"].([]any)
		if !ok {
			continue
		}
		for _, rawChain := range chains {
			chain, ok := rawChain.(map[string]any)
			if !ok {
				return "", fmt.Errorf("envoy bootstrap: %s listener: filter_chain is not a mapping", name)
			}
			filters, ok := chain["filters"].([]any)
			if !ok {
				continue
			}
			for _, rawFilter := range filters {
				f, ok := rawFilter.(map[string]any)
				if !ok {
					return "", fmt.Errorf("envoy bootstrap: %s listener: network filter is not a mapping", name)
				}
				if fn, _ := f["name"].(string); fn != "envoy.filters.network.http_connection_manager" {
					continue
				}
				if err := appendEgressSinkAccessLog(f, name); err != nil {
					return "", err
				}
				hcmCount++
			}
		}
	}
	if hcmCount == 0 {
		return "", fmt.Errorf("envoy bootstrap: no HttpConnectionManager found for egress-sink injection")
	}
	if err := enrichEgressSinkNode(bootstrap, ns, deploymentName); err != nil {
		return "", err
	}
	out, err := yaml.Marshal(bootstrap)
	if err != nil {
		return "", fmt.Errorf("re-marshal envoy bootstrap after egress-sink injection: %w", err)
	}
	return string(out), nil
}

// appendEgressSinkAccessLog appends the gRPC ALS entry to one HCM filter's
// access_log list (creating it when absent), keeping whatever stdout entry
// is already there — the sink entry is appended alongside, never replacing
// it (injectAccessLogIntoHCM's refuse-to-overwrite contract).
func appendEgressSinkAccessLog(hcm map[string]any, listenerName string) error {
	typedConfig, ok := hcm["typed_config"].(map[string]any)
	if !ok {
		return fmt.Errorf("envoy bootstrap: %s listener: HttpConnectionManager typed_config is not a mapping", listenerName)
	}
	entries, exists := typedConfig["access_log"]
	if !exists {
		typedConfig["access_log"] = []any{egressSinkAccessLogEntry()}
		return nil
	}
	list, ok := entries.([]any)
	if !ok {
		return fmt.Errorf("envoy bootstrap: %s listener: access_log is not a list; refusing to overwrite it", listenerName)
	}
	typedConfig["access_log"] = append(list, egressSinkAccessLogEntry())
	return nil
}
