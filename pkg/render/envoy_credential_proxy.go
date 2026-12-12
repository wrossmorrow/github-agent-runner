package render

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/wrossmorrow/github-agent-runner/api/v1alpha1"
	"sigs.k8s.io/yaml"
)

// EGR-14a: Gateway, SessionSink, and MCP bearer tokens (authSecretRef on
// spec.agent.gateway, spec.agent.sessionSink, or any AgenticRunnerMCPServer)
// move out of the `agent` container and into the in-pod Envoy sidecar.
//
// Before this change the tokens were projected into `agent` as env vars
// (AGENT_GATEWAY_TOKEN, SESSION_SINK_TOKEN, AGENTRUNNER_MCP_TOKEN_*), where
// any `pi` shell command could read them from /proc/1/environ or the
// /tmp/agentrunner-pi-*/{models,mcp}.json config written by pkg/review.
// Instead, the render now:
//
//   - mounts each Secret only into `envoy` (uid 101) through one projected
//     volume (egress-creds) whose token file and sds.yaml DiscoveryResponse
//     share one directory (/var/run/secrets/egress-creds), mirroring the
//     EGR-01 egress-gate-token volume: kubelet rotates both symlinks in the
//     same directory, and Envoy's watched_directory SDS reload picks up the
//     swap without a pod restart;
//   - renders a loopback reverse-proxy listener (credential_proxy on
//     127.0.0.1:10001) routing each credentialed endpoint prefix to a tiny
//     per-endpoint internal-listener hop that runs
//     envoy.filters.http.credential_injector (filesystem SDS, overwrite:
//     true, Authorization: Bearer <token>) before its router;
//   - rewrites config.json (gatewayEndpoint, sessionSinkEndpoint, and each
//     credentialed MCP URL) to http://127.0.0.1:10001/<prefix><basePath>,
//     preserving the original base path exactly, and drops the token env
//     vars from the agent container.
//
// Endpoints WITHOUT authSecretRef keep their original URLs untouched: the
// injection is a strict no-op (byte-identical bootstrap and config) whenever
// no endpoint carries a token.
//
// Design choice (issue #328 Gotcha 1): per-endpoint envoy_internal_address
// hop listeners instead of one shared :10001 listener whose routes carry
// typed_per_filter_config credential_injector configs. Envoy applies
// per-route filter config only when the filter is on the listener HCM and
// route-level typed_per_filter_config is honored per filter — the hop
// pattern gives every endpoint its own credential_injector (and SDS
// credential name) without depending on per-route HCM filter semantics, and
// it mirrors the ratified egress_gate_hop pattern from EGR-01.
const (
	credentialProxyListenerName = "credential_proxy"
	// credentialProxyPort is the loopback reverse-proxy listener port,
	// deliberately distinct from the :10000 forward-proxy listener (EGR-00)
	// whose port-stripping and CONNECT invariants stay untouched.
	credentialProxyPort = 10001
	// credentialProxyBaseURL is what config.json endpoints are rewritten to.
	// 127.0.0.1 already sits in the agent NO_PROXY set, so clients dial the
	// proxy directly instead of riding :10000.
	credentialProxyBaseURL = "http://127.0.0.1:10001"

	credentialVolumeName      = "egress-creds"
	credentialSDSDir          = "/var/run/secrets/egress-creds"
	credentialSDSFile         = "sds.yaml"
	credentialSDSConfigMapKey = "credential-sds.yaml"
	credentialSDSSecretPrefix = "agentrunner-cred-"

	// Gotcha 2 (issue #328): every :10001 route must carry timeout: 0s and a
	// generous idle_timeout — Envoy's default 15s route timeout would abort
	// long LLM turns and SSE streams.
	credentialRouteTimeout     = "0s"
	credentialRouteIdleTimeout = "300s"

	// credentialUpstreamCAFile is the system CA bundle inside the pinned
	// envoy image (DefaultEnvoyImage = envoyproxy/envoy, which ships
	// ca-certificates at this path). Envoy has NO default trust for
	// upstream verification — every credentialed https:// transport_socket
	// must point at a CA file explicitly or the injected bearer token
	// rides an unverified channel.
	credentialUpstreamCAFile = "/etc/ssl/certs/ca-certificates.crt"
)

// credentialedEndpoint is one gateway/session-sink/MCP endpoint whose
// authSecretRef routes its bearer token through the credential proxy.
type credentialedEndpoint struct {
	// slug identifies the endpoint for Envoy names, token file names, and
	// secret names: "gateway", "session-sink", or "mcp-<name>".
	slug       string
	prefix     string
	endpoint   string
	secretName string
	secretKey  string

	// hostHeader is the endpoint's original u.Host spelling (host or
	// host:port) and becomes the inner routes' host_rewrite_literal
	// (:authority) for the upstream dial (Gotcha 3).
	hostHeader string
	// address is the endpoint's bare hostname (u.Hostname()) dialed by the
	// upstream cluster; port is the resolved u.Port() (scheme default when
	// unspecified); useTLS records https://.
	address string
	port    int
	useTLS  bool
	// basePath is the endpoint URL's path (u.Path) with a bare "/"
	// normalized to "" — the credential proxy prefix is inserted BEFORE it
	// and it must be preserved exactly (Gotcha 3: no dropped /v1, no
	// double-slash).
	basePath string
}

// credentialedEndpointTokenFile is the projected filename the Secret key
// lands at inside the shared egress-creds volume; sds.yaml references it by
// the same name in the same directory (same-directory rotation invariant).
func credentialedEndpointTokenFile(ep credentialedEndpoint) string {
	return ep.slug + "-token"
}

// redactEndpoint returns endpoint in a form safe to interpolate into render
// error messages (which surface in AgenticRunnerDeployment status conditions
// and controller logs): when the URL parses, query strings and fragments are
// stripped (they frequently carry API keys such as ?subscription-key=...) and
// userinfo is masked via u.Redacted() (password replaced with "xxxxx"). When
// the URL is unparseable, the raw value is dropped entirely rather than risk
// echoing configured credentials.
func redactEndpoint(endpoint string) string {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || u == nil {
		return "<unparseable endpoint URL>"
	}
	u.RawQuery = ""
	u.Fragment = ""
	u.RawFragment = ""
	return u.Redacted()
}

// RedactEndpoint exports redactEndpoint for pkg/doctor so the
// k8s.egress_gate.credentialed_external_endpoint FAIL message can never leak
// a URL-embedded credential (userinfo password, ?subscription-key=... query):
// doctor runs against live cluster state where such endpoints can exist even
// though the render would reject them, and its output is often pasted into
// issues (same sharing precedent as CredentialProxyGatedReachable).
func RedactEndpoint(endpoint string) string {
	return redactEndpoint(endpoint)
}

// resolveCredentialedEndpoints collects every endpoint carrying an
// authSecretRef (gateway, session sink, resolved MCP servers) and parses its
// URL into upstream dial targets. A credential-bearing endpoint with an
// empty or unparseable endpoint URL fails loudly: the token would otherwise
// be silently dropped from the render (neither env nor proxy). Query strings
// and fragments are likewise rejected: the credential-proxy rewrite
// reconstructs the endpoint from scheme-agnostic prefix + path only, so a
// configured query (e.g. Azure-style ?api-version=...) would be silently
// dropped and the upstream would 400 with no render-time signal.
func resolveCredentialedEndpoints(dep *v1alpha1.AgenticRunnerDeployment, mcps []resolvedMCPServer) ([]credentialedEndpoint, error) {
	var out []credentialedEndpoint
	seenSlug := map[string]struct{}{}
	add := func(slug, prefix, endpoint string, ref *v1alpha1.SecretRef) error {
		if _, dup := seenSlug[slug]; dup {
			return fmt.Errorf("credentialed endpoint %q is declared twice", slug)
		}
		u, err := url.Parse(strings.TrimSpace(endpoint))
		// Hostname() (not Host) so a host like ":8080" — Host set, hostname
		// empty — also fails loudly instead of rendering an upstream cluster
		// with an empty socket_address that Envoy rejects at bootstrap load.
		if err != nil || u.Hostname() == "" {
			return fmt.Errorf("credentialed endpoint %q (%s): endpoint URL is empty or unparseable; authSecretRef requires a usable http(s):// endpoint", slug, redactEndpoint(endpoint))
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return fmt.Errorf("credentialed endpoint %q (%s): unsupported scheme %q (want http or https)", slug, redactEndpoint(endpoint), u.Scheme)
		}
		if u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("credentialed endpoint %q (%s): query strings and fragments are unsupported on credentialed endpoints (the credential-proxy rewrite preserves only scheme, host, port, and path; a configured query like ?api-version=... would be silently dropped and the upstream would fail): move the query into the path or drop it", slug, redactEndpoint(endpoint))
		}
		// Userinfo is rejected alongside query/fragment: u.Host/u.Hostname()
		// exclude it, so a configured user:password would be silently dropped
		// (the proxy sends only the authSecretRef bearer). Rejecting early —
		// with the endpoint interpolated redacted (redactEndpoint, never raw) —
		// keeps credentials out of controller logs and CR status messages.
		if u.User != nil {
			return fmt.Errorf("credentialed endpoint %q (%s): userinfo in endpoint URLs is unsupported (the credential proxy sends the authSecretRef bearer token; any user:password would be silently dropped)", slug, redactEndpoint(endpoint))
		}
		port := 80
		if u.Scheme == "https" {
			port = 443
		}
		if p := u.Port(); p != "" {
			n, cerr := strconv.Atoi(p)
			if cerr != nil || n <= 0 || n > 65535 {
				return fmt.Errorf("credentialed endpoint %q (%s): invalid port %q", slug, redactEndpoint(endpoint), p)
			}
			port = n
		}
		base := u.Path
		if base == "/" {
			base = ""
		}
		seenSlug[slug] = struct{}{}
		out = append(out, credentialedEndpoint{
			slug:       slug,
			prefix:     prefix,
			endpoint:   strings.TrimSpace(endpoint),
			secretName: ref.Name,
			secretKey:  secretRefKeyOrDefault(ref),
			hostHeader: u.Host,
			address:    u.Hostname(),
			port:       port,
			useTLS:     u.Scheme == "https",
			basePath:   base,
		})
		return nil
	}
	if ref := dep.Spec.Agent.Gateway.AuthSecretRef; ref != nil {
		if err := add("gateway", "/gateway", dep.Spec.Agent.Gateway.Endpoint, ref); err != nil {
			return nil, err
		}
	}
	if ss := dep.Spec.Agent.SessionSink; ss != nil && ss.AuthSecretRef != nil {
		if err := add("session-sink", "/session-sink", ss.Endpoint, ss.AuthSecretRef); err != nil {
			return nil, err
		}
	}
	for _, m := range mcps {
		if m.authSecretRef == nil {
			continue
		}
		slug := "mcp-" + m.runtime.Name
		if err := add(slug, "/mcp/"+m.runtime.Name, m.runtime.URL, m.authSecretRef); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func secretRefKeyOrDefault(ref *v1alpha1.SecretRef) string {
	if ref == nil {
		return "token"
	}
	if key := strings.TrimSpace(ref.Key); key != "" {
		return key
	}
	return "token"
}

func credentialedEndpointBySlug(creds []credentialedEndpoint, slug string) (credentialedEndpoint, bool) {
	for _, ep := range creds {
		if ep.slug == slug {
			return ep, true
		}
	}
	return credentialedEndpoint{}, false
}

// credentialProxyRewriteURL rewrites a credentialed endpoint URL to its
// loopback credential-proxy URL: http://127.0.0.1:10001/<prefix><basePath>.
// The original base path is preserved verbatim (Gotcha 3):
// http://agent-router.ai-gateway.svc:8080/v1 ->
// http://127.0.0.1:10001/gateway/v1, so client-suffixed paths like
// /chat/completions keep the /v1 segment and never double-slash.
// Query strings/fragments never reach here: resolveCredentialedEndpoints
// rejects them at render time, since this rewrite would otherwise drop them
// (scheme-agnostic prefix + path only).
func credentialProxyRewriteURL(ep credentialedEndpoint) string {
	return credentialProxyBaseURL + ep.prefix + ep.basePath
}

func credentialUpstreamClusterName(ep credentialedEndpoint) string { return "cred_up_" + ep.slug }
func credentialHopClusterName(ep credentialedEndpoint) string      { return "cred_hop_" + ep.slug }
func credentialHopListenerName(ep credentialedEndpoint) string     { return "cred_hop_" + ep.slug }

func credentialSDSSecretName(ep credentialedEndpoint) string {
	return credentialSDSSecretPrefix + ep.slug
}

// injectCredentialProxy mutates a rendered Envoy bootstrap (dynamic or
// static) to add the EGR-14a credential-injection reverse proxy: one
// upstream cluster + one internal-listener hop (credential_injector over
// filesystem SDS) per credentialed endpoint, plus the loopback
// 127.0.0.1:10001 credential_proxy listener routing each prefix into its
// hop. With no credentialed endpoints the payload is returned byte-identical
// (strict no-op guarantee). The top-level node block (required by Envoy's
// GenericSecretSdsApi) is added idempotently and never clobbers what
// injectEgressGateDynamic or egresswire.RenderStaticBootstrap emitted
// (Gotcha 5).
func injectCredentialProxy(payload string, creds []credentialedEndpoint) (string, error) {
	if len(creds) == 0 {
		return payload, nil
	}
	var bootstrap map[string]any
	if err := yaml.Unmarshal([]byte(payload), &bootstrap); err != nil {
		return "", fmt.Errorf("unmarshal envoy bootstrap for credential-proxy injection: %w", err)
	}
	// Envoy's GenericSecretSdsApi (used by credential_injector's filesystem
	// SDS) requires node.id and node.cluster in the bootstrap. Same values as
	// injectEgressGateDynamic so the two injections can never disagree.
	if _, hasNode := bootstrap["node"]; !hasNode {
		bootstrap["node"] = map[string]any{
			"id":      "agentrunner-envoy",
			"cluster": "agentrunner-egress",
		}
	}
	statics, ok := bootstrap["static_resources"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("envoy bootstrap: static_resources missing or not a mapping")
	}
	clusters, ok := statics["clusters"].([]any)
	if !ok {
		return "", fmt.Errorf("envoy bootstrap: clusters missing or not a list")
	}
	listeners, ok := statics["listeners"].([]any)
	if !ok {
		return "", fmt.Errorf("envoy bootstrap: listeners missing or not a list")
	}
	for _, ep := range creds {
		clusters = append(clusters, credentialUpstreamCluster(ep), credentialHopCluster(ep))
		listeners = append(listeners, credentialHopListener(ep))
	}
	listeners = append(listeners, credentialProxyListener(creds))
	statics["clusters"] = clusters
	statics["listeners"] = listeners
	out, err := yaml.Marshal(bootstrap)
	if err != nil {
		return "", fmt.Errorf("marshal envoy bootstrap for credential-proxy injection: %w", err)
	}
	return string(out), nil
}

func credentialUpstreamCluster(ep credentialedEndpoint) map[string]any {
	cluster := map[string]any{
		"name":              credentialUpstreamClusterName(ep),
		"type":              "STRICT_DNS",
		"dns_lookup_family": "V4_ONLY",
		"connect_timeout":   "5s",
		"load_assignment": map[string]any{
			"cluster_name": credentialUpstreamClusterName(ep),
			"endpoints": []any{
				map[string]any{
					"lb_endpoints": []any{
						map[string]any{
							"endpoint": map[string]any{
								"address": map[string]any{
									"socket_address": map[string]any{
										"address":    ep.address,
										"port_value": ep.port,
									},
								},
							},
						},
					},
				},
			},
		},
	}
	if ep.useTLS {
		// Originate TLS from envoy (EGR-14a). Envoy's UpstreamTlsContext
		// verifies NOTHING and sends NO SNI by default (per the vendored
		// extensions/transport_sockets/tls/v3 proto: "Server certificate
		// verification is not enabled by default. To enable verification,
		// configure trusted_ca"), so both must be set explicitly or the
		// injected bearer token rides an unauthenticated channel to SNI-less
		// handshakes (SNI-routed frontends fail or serve the wrong cert):
		//
		//   - sni is the endpoint's bare hostname (u.Hostname(), port
		//     stripped; NOT hostHeader, which may carry the port, and NOT
		//     the rewritten :authority). IP-literal endpoints omit sni
		//     (RFC 6066 forbids IP SNIs and Envoy rejects them); their
		//     verification still applies via trusted_ca, requiring the
		//     server cert to carry an IP SAN — fail-closed otherwise.
		//   - trusted_ca pins the pinned envoy image's system CA bundle
		//     (envoyproxy/envoy ships ca-certificates at this path), the
		//     same posture the agent's own HTTP client had pre-EGR-14a.
		tlsCtx := map[string]any{
			"@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext",
			"common_tls_context": map[string]any{
				"validation_context": map[string]any{
					"trusted_ca": map[string]any{
						"filename": credentialUpstreamCAFile,
					},
				},
			},
		}
		if net.ParseIP(ep.address) == nil {
			tlsCtx["sni"] = ep.address
		}
		cluster["transport_socket"] = map[string]any{
			"name":         "envoy.transport_sockets.tls",
			"typed_config": tlsCtx,
		}
	}
	return cluster
}

func credentialHopCluster(ep credentialedEndpoint) map[string]any {
	name := credentialHopClusterName(ep)
	return map[string]any{
		"name":            name,
		"type":            "STATIC",
		"connect_timeout": "1s",
		"load_assignment": map[string]any{
			"cluster_name": name,
			"endpoints": []any{
				map[string]any{
					"lb_endpoints": []any{
						map[string]any{
							"endpoint": map[string]any{
								"address": map[string]any{
									"envoy_internal_address": map[string]any{
										"server_listener_name": credentialHopListenerName(ep),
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

// credentialInjectorFilter returns the per-endpoint credential_injector HTTP
// filter: overwrite: true so an endpoint's own Authorization header (if any)
// is replaced, Bearer-prefixed value sourced from the endpoint's Secret via
// filesystem SDS (path + watched_directory both under the shared
// /var/run/secrets/egress-creds directory, EGR-01 rotation invariant).
func credentialInjectorFilter(ep credentialedEndpoint) map[string]any {
	return map[string]any{
		"name": "envoy.filters.http.credential_injector",
		"typed_config": map[string]any{
			"@type":     "type.googleapis.com/envoy.extensions.filters.http.credential_injector.v3.CredentialInjector",
			"overwrite": true,
			"credential": map[string]any{
				"name": "envoy.http.injected_credentials.generic",
				"typed_config": map[string]any{
					"@type":               "type.googleapis.com/envoy.extensions.http.injected_credentials.generic.v3.Generic",
					"header":              "Authorization",
					"header_value_prefix": "Bearer ",
					"credential": map[string]any{
						"name": credentialSDSSecretName(ep),
						"sds_config": map[string]any{
							"path_config_source": map[string]any{
								"path": credentialSDSDir + "/" + credentialSDSFile,
								"watched_directory": map[string]any{
									"path": credentialSDSDir,
								},
							},
						},
					},
				},
			},
		},
	}
}

// credentialRoute builds one inner-hop route. Both the exact-prefix and the
// prefix+"/" routes carry timeout: 0s and idle_timeout: 300s (Gotcha 2) and
// host_rewrite_literal of the endpoint's original Host (Gotcha 3).
func credentialRoute(ep credentialedEndpoint, match map[string]any, prefixRewrite string) map[string]any {
	return map[string]any{
		"match": match,
		"route": map[string]any{
			"cluster":              credentialUpstreamClusterName(ep),
			"timeout":              credentialRouteTimeout,
			"idle_timeout":         credentialRouteIdleTimeout,
			"host_rewrite_literal": ep.hostHeader,
			"prefix_rewrite":       prefixRewrite,
		},
	}
}

// credentialHopListener renders the tiny per-endpoint internal listener:
// credential_injector -> router, two routes so the endpoint's full URL space
// is covered — the exact prefix ("/gateway", matching a client that hits the
// rewritten base URL with no suffix, rewritten to the endpoint's own base
// path) and the prefix+"/" ("/gateway/", stripping the proxy prefix so the
// original base path and suffix arrive byte-identical, Gotcha 3).
func credentialHopListener(ep credentialedEndpoint) map[string]any {
	name := credentialHopListenerName(ep)
	baseRewrite := ep.basePath
	if baseRewrite == "" {
		baseRewrite = "/"
	}
	return map[string]any{
		"name":              name,
		"internal_listener": map[string]any{},
		"filter_chains": []any{
			map[string]any{
				"filters": []any{
					map[string]any{
						"name": "envoy.filters.network.http_connection_manager",
						"typed_config": map[string]any{
							"@type":       "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
							"stat_prefix": name,
							"access_log":  []any{envoyStdoutAccessLogEntry(false)},
							"http_filters": []any{
								credentialInjectorFilter(ep),
								map[string]any{
									"name": "envoy.filters.http.router",
									"typed_config": map[string]any{
										"@type": "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router",
									},
								},
							},
							"route_config": map[string]any{
								"name": name,
								"virtual_hosts": []any{
									map[string]any{
										"name":    name,
										"domains": []any{"*"},
										"routes": []any{
											credentialRoute(ep, map[string]any{"path": ep.prefix}, baseRewrite),
											credentialRoute(ep, map[string]any{"prefix": ep.prefix + "/"}, "/"),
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

// credentialProxyListener renders the loopback 127.0.0.1:10001 reverse-proxy
// listener: two routes per credentialed endpoint (exact prefix +
// prefix+"/", mirroring the hop listener's dual-route shape) each dispatched
// to the endpoint's credential_injector hop over an envoy_internal_address
// cluster (no per-route filter config needed — Gotcha 1). The dual routes
// make route order irrelevant: a bare `prefix: /mcp/docs` would otherwise
// swallow `/mcp/docs-internal/...` requests and 404 them at the wrong hop
// (whose own /mcp/docs and /mcp/docs/ routes do not match). Routes carry
// timeout: 0s / idle_timeout: 300s like the hop routes (Gotcha 2).
func credentialProxyListener(creds []credentialedEndpoint) map[string]any {
	routes := make([]any, 0, 2*len(creds))
	for _, ep := range creds {
		route := map[string]any{
			"cluster":      credentialHopClusterName(ep),
			"timeout":      credentialRouteTimeout,
			"idle_timeout": credentialRouteIdleTimeout,
		}
		routes = append(routes,
			map[string]any{
				"match": map[string]any{"path": ep.prefix},
				"route": route,
			},
			map[string]any{
				"match": map[string]any{"prefix": ep.prefix + "/"},
				"route": route,
			},
		)
	}
	return map[string]any{
		"name": credentialProxyListenerName,
		"address": map[string]any{
			"socket_address": map[string]any{
				"address":    "127.0.0.1",
				"port_value": credentialProxyPort,
			},
		},
		"filter_chains": []any{
			map[string]any{
				"filters": []any{
					map[string]any{
						"name": "envoy.filters.network.http_connection_manager",
						"typed_config": map[string]any{
							"@type":       "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
							"stat_prefix": credentialProxyListenerName,
							"access_log":  []any{envoyStdoutAccessLogEntry(false)},
							"http_filters": []any{
								map[string]any{
									"name": "envoy.filters.http.router",
									"typed_config": map[string]any{
										"@type": "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router",
									},
								},
							},
							"route_config": map[string]any{
								"name": credentialProxyListenerName,
								"virtual_hosts": []any{
									map[string]any{
										"name":    credentialProxyListenerName,
										"domains": []any{"*"},
										"routes":  routes,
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

// credentialSDSDocument renders the composed Envoy filesystem-SDS
// DiscoveryResponse projected as credential-sds.yaml in the shared
// egress-creds ConfigMap. Every entry's token filename lives in the same
// directory as this sds.yaml (same-directory rotation invariant, EGR-01):
// the projected Secret file and this DiscoveryResponse are rotated together
// by kubelet, and Envoy's watched_directory on the shared directory picks up
// the swap without a pod restart.
func credentialSDSDocument(creds []credentialedEndpoint) string {
	var b strings.Builder
	b.WriteString("resources:\n")
	for _, ep := range creds {
		fmt.Fprintf(&b, `  - "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret
    name: %s
    generic_secret:
      secret:
        filename: %s/%s
`, credentialSDSSecretName(ep), credentialSDSDir, credentialedEndpointTokenFile(ep))
	}
	return b.String()
}

// credentialProxyVolume renders the one projected volume every credentialed
// endpoint's bearer token rides into `envoy` (uid 101, never into agent,
// runner, github-auth, or decision-point): one SecretProjection per endpoint
// (key -> <slug>-token) plus the ConfigMapProjection of the SDS
// DiscoveryResponse (sds.yaml), all in one directory so kubelet's symlink
// swap and Envoy's watched_directory reload stay in lockstep.
func credentialProxyVolume(bootstrapCMName string, creds []credentialedEndpoint) K8sObject {
	sources := make([]K8sObject, 0, len(creds)+1)
	for _, ep := range creds {
		sources = append(sources, K8sObject{
			"secret": K8sObject{
				"name": ep.secretName,
				"items": []K8sObject{
					{"key": ep.secretKey, "path": credentialedEndpointTokenFile(ep)},
				},
				// 0444: envoy runs as uid 101, which is neither the file
				// owner's UID nor the pod fsGroup — world-readable is the
				// only permission every reader can share (readOnlyRootFilesystem
				// containers cannot chmod).
				"defaultMode": 0o444,
			},
		})
	}
	sources = append(sources, K8sObject{
		"configMap": K8sObject{
			"name": bootstrapCMName,
			"items": []K8sObject{
				{"key": credentialSDSConfigMapKey, "path": credentialSDSFile},
			},
		},
	})
	return K8sObject{
		"name": credentialVolumeName,
		"projected": K8sObject{
			"sources": sources,
		},
	}
}

// credentialProxyVolumeMount is the read-only envoy-only mount of the
// projected egress-creds volume.
func credentialProxyVolumeMount() K8sObject {
	return K8sObject{
		"name":      credentialVolumeName,
		"mountPath": credentialSDSDir,
		"readOnly":  true,
	}
}
