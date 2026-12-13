package egresswire

import (
	"fmt"
	"net"
	"strings"

	"sigs.k8s.io/yaml"
)

// EGR-14a (issue #328): gateway/session-sink/MCP bearer tokens move out of
// the agent container and into the in-pod Envoy sidecar. This file owns the
// reusable, egresswire-shaped half of that contract: the bootstrap
// injection that adds the credential-injection reverse proxy (loopback
// 127.0.0.1:10001 listener + per-endpoint credential_injector hops over
// filesystem SDS) and the per-credential one-resource SDS DiscoveryResponse
// builder, shaped as a typed options builder consistent with
// GateOptions/SidecarOptions.
//
// Consumer-specific composition stays with the caller (render policy per
// this package's contract): CRD/API endpoint resolution, config.json URL
// rewrites, gating-reachability guards, and Secret-volume mounting. This
// package must not import the parent module or api/v1alpha1.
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
	// CredentialProxyListenerName is the loopback reverse-proxy listener
	// name injected into the bootstrap.
	CredentialProxyListenerName = "credential_proxy"
	// CredentialProxyPort is the loopback reverse-proxy listener port,
	// deliberately distinct from the :10000 forward-proxy listener (EGR-00,
	// DefaultEgressProxyPort) whose port-stripping and CONNECT invariants
	// stay untouched.
	CredentialProxyPort = 10001
	// CredentialProxyBaseURL is what consumers rewrite credentialed
	// config.json endpoints to. 127.0.0.1 typically already sits in the
	// agent NO_PROXY set, so clients dial the proxy directly instead of
	// riding :10000.
	CredentialProxyBaseURL = "http://127.0.0.1:10001"

	// DefaultCredentialSDSDir is the directory consumers project both the
	// per-endpoint token files and the per-credential CredentialSDSDocuments
	// DiscoveryResponses into (same-directory rotation invariant, EGR-01):
	// kubelet rotates every symlink in the same directory, and Envoy's
	// watched_directory SDS reload picks up the swap without a pod restart.
	DefaultCredentialSDSDir = "/var/run/secrets/egress-creds"
	// CredentialSDSFilePrefix is the prefix of every per-credential SDS
	// DiscoveryResponse filename (CredentialSDSFileForSlug): each credential
	// gets its OWN file (sds-<slug>.yaml) holding exactly one resource, and
	// each hop's credential_injector watches only its own file. Issue #347:
	// the pre-v0.5.0 single shared multi-resource sds.yaml made per-hop
	// secret lookup unreliable in the live pod (401s on later endpoints).
	CredentialSDSFilePrefix = "sds-"
	// DefaultCredentialSDSSecretPrefix is the default per-endpoint SDS
	// Secret name prefix (DefaultCredentialSDSSecretPrefix + endpoint slug)
	// used when CredentialProxyEndpoint.SecretName is empty.
	DefaultCredentialSDSSecretPrefix = "agentrunner-cred-"
	// DefaultCredentialUpstreamCAFile is the system CA bundle inside the
	// pinned envoy image (DefaultEnvoyImage = envoyproxy/envoy, which ships
	// ca-certificates at this path). Envoy has NO default trust for
	// upstream verification — every credentialed https:// transport_socket
	// must point at a CA file explicitly or the injected bearer token
	// rides an unverified channel.
	DefaultCredentialUpstreamCAFile = "/etc/ssl/certs/ca-certificates.crt"

	// Gotcha 2 (issue #328): every :10001 route must carry timeout: 0s and a
	// generous idle_timeout — Envoy's default 15s route timeout would abort
	// long LLM turns and SSE streams.
	credentialRouteTimeout     = "0s"
	credentialRouteIdleTimeout = "300s"
)

// CredentialProxyEndpoint is one credentialed upstream: a gateway, session
// sink, or MCP endpoint whose bearer token rides the credential proxy.
// Inputs are plain values — consumers resolve them from their own CRD/API
// layer; this package knows nothing about AgenticRunnerDeployment.
type CredentialProxyEndpoint struct {
	// Slug identifies the endpoint for Envoy names: "gateway",
	// "session-sink", or "mcp-<name>". It scopes the upstream/hop cluster
	// and listener names.
	Slug string
	// Prefix is the loopback listener route prefix routing to this
	// endpoint's hop (e.g. "/gateway", "/mcp/<name>").
	Prefix string
	// BasePath is the endpoint URL's path with a bare "/" normalized to "" —
	// the proxy Prefix is inserted BEFORE it and it must be preserved
	// exactly (Gotcha 3: no dropped /v1, no double-slash).
	BasePath string
	// HostRewrite is the upstream dial's :authority (host_rewrite_literal):
	// the endpoint's original Host spelling (host or host:port), restored
	// byte-identically after the proxy prefix is stripped (Gotcha 3).
	HostRewrite string
	// TokenFile is the projected filename the endpoint's Secret key lands
	// at inside SDSDir; the SDS DiscoveryResponse references it by the same
	// name in the same directory (same-directory rotation invariant).
	TokenFile string
	// SecretName is the SDS Secret name; when empty it defaults to
	// DefaultCredentialSDSSecretPrefix + Slug.
	SecretName string

	// Address is the endpoint's bare hostname dialed by the upstream
	// cluster; Port is the resolved port (scheme default when unspecified);
	// UseTLS records https://.
	Address string
	Port    int
	UseTLS  bool
	// SNI optionally overrides the UpstreamTlsContext SNI for the upstream
	// TLS dial. When empty it is derived from Address (the bare hostname,
	// port stripped); IP-literal Address values omit sni entirely (RFC 6066
	// forbids IP SNIs and Envoy rejects them) while verification still
	// applies via the CA bundle.
	SNI string
	// AuthScheme controls the Authorization header_value_prefix injected by
	// credential_injector: "" or "bearer" -> "Bearer " (default), "basic" ->
	// "Basic " (e.g. bazel-remote --htpasswd_file), "raw" -> omit prefix.
	AuthScheme string
}

// headerValuePrefix resolves AuthScheme into the Envoy credential_injector
// header_value_prefix value (and whether to emit the field at all).
func (e CredentialProxyEndpoint) headerValuePrefix() (string, bool, error) {
	switch strings.ToLower(strings.TrimSpace(e.AuthScheme)) {
	case "", "bearer":
		return "Bearer ", true, nil
	case "basic":
		return "Basic ", true, nil
	case "raw":
		return "", false, nil
	default:
		return "", false, fmt.Errorf("credential proxy endpoint %q: unsupported authScheme %q (want bearer, basic, or raw)", e.Slug, e.AuthScheme)
	}
}

// upstreamClusterName returns the upstream cluster name for the endpoint.
func (e CredentialProxyEndpoint) upstreamClusterName() string { return "cred_up_" + e.Slug }

// hopClusterName returns the envoy_internal_address hop cluster name for
// the endpoint (same spelling as the hop listener name).
func (e CredentialProxyEndpoint) hopClusterName() string { return "cred_hop_" + e.Slug }

// hopListenerName returns the per-endpoint internal-listener hop name.
func (e CredentialProxyEndpoint) hopListenerName() string { return "cred_hop_" + e.Slug }

// sdsSecretName returns the SDS Secret name: SecretName when set, otherwise
// DefaultCredentialSDSSecretPrefix + Slug.
func (e CredentialProxyEndpoint) sdsSecretName() string {
	if name := strings.TrimSpace(e.SecretName); name != "" {
		return name
	}
	return DefaultCredentialSDSSecretPrefix + e.Slug
}

// CredentialSDSFileForSlug returns the per-credential SDS DiscoveryResponse
// filename derived from the endpoint slug: "sds-<slug>.yaml" (e.g.
// "sds-gateway.yaml", "sds-session-sink.yaml", "sds-mcp-<name>.yaml").
// Consumers store each document under this filename in the bootstrap
// ConfigMap and project it into SDSDir under the same name; slug
// characters are validated by CredentialSDSDocuments before any document
// is composed.
func CredentialSDSFileForSlug(slug string) string {
	return CredentialSDSFilePrefix + slug + ".yaml"
}

// sdsFile returns the endpoint's per-credential SDS DiscoveryResponse
// filename (CredentialSDSFileForSlug).
func (e CredentialProxyEndpoint) sdsFile() string { return CredentialSDSFileForSlug(e.Slug) }

// sni returns the UpstreamTlsContext SNI: the explicit SNI when set,
// otherwise the bare Address for hostname endpoints and "" for IP literals
// (RFC 6066 forbids IP SNIs and Envoy rejects them).
func (e CredentialProxyEndpoint) sni() string {
	if s := strings.TrimSpace(e.SNI); s != "" {
		return s
	}
	if net.ParseIP(e.Address) == nil {
		return e.Address
	}
	return ""
}

// CredentialProxyOptions configures the EGR-14a credential-injection
// reverse proxy injected into a rendered Envoy bootstrap (static or
// dynamic): one upstream cluster + one internal-listener hop
// (credential_injector over filesystem SDS) per endpoint, plus the loopback
// 127.0.0.1:10001 credential_proxy listener routing each prefix into its
// hop.
type CredentialProxyOptions struct {
	// Endpoints lists every credentialed endpoint. An empty list is a
	// strict no-op: InjectCredentialProxy returns the payload
	// byte-identical and CredentialSDSDocuments returns an empty map
	// consumers should not project.
	Endpoints []CredentialProxyEndpoint
	// SDSDir is the directory holding both the projected per-endpoint token
	// files and the per-credential SDS DiscoveryResponses (same-directory
	// rotation invariant, EGR-01). Defaults to DefaultCredentialSDSDir.
	SDSDir string
	// UpstreamCAFile pins the trusted_ca filename every https:// upstream
	// transport_socket verifies against. Defaults to
	// DefaultCredentialUpstreamCAFile (the pinned envoy image's system CA
	// bundle).
	UpstreamCAFile string
}

// Enabled reports whether credential-proxy injection (EGR-14a) is
// configured: at least one credentialed endpoint.
func (o CredentialProxyOptions) Enabled() bool { return len(o.Endpoints) > 0 }

func (o CredentialProxyOptions) sdsDir() string {
	if d := strings.TrimSpace(o.SDSDir); d != "" {
		return d
	}
	return DefaultCredentialSDSDir
}

func (o CredentialProxyOptions) upstreamCAFile() string {
	if f := strings.TrimSpace(o.UpstreamCAFile); f != "" {
		return f
	}
	return DefaultCredentialUpstreamCAFile
}

// InjectCredentialProxy mutates a rendered Envoy bootstrap (dynamic or
// static) to add the EGR-14a credential-injection reverse proxy: one
// upstream cluster + one internal-listener hop (credential_injector over
// filesystem SDS) per credentialed endpoint, plus the loopback
// 127.0.0.1:10001 credential_proxy listener routing each prefix into its
// hop. With no endpoints the payload is returned byte-identical (strict
// no-op guarantee). The top-level node block (required by Envoy's
// GenericSecretSdsApi) is added idempotently and never clobbers what
// RenderStaticBootstrap or injectEgressGateDynamic emitted (Gotcha 5).
func InjectCredentialProxy(payload string, o CredentialProxyOptions) (string, error) {
	if !o.Enabled() {
		return payload, nil
	}
	for _, ep := range o.Endpoints {
		if _, _, err := ep.headerValuePrefix(); err != nil {
			return "", err
		}
	}
	var bootstrap map[string]any
	if err := yaml.Unmarshal([]byte(payload), &bootstrap); err != nil {
		return "", fmt.Errorf("unmarshal envoy bootstrap for credential-proxy injection: %w", err)
	}
	// Envoy's GenericSecretSdsApi (used by credential_injector's filesystem
	// SDS) requires node.id and node.cluster in the bootstrap. Same values
	// as injectEgressGateDynamic so the two injections can never disagree.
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
	for _, ep := range o.Endpoints {
		clusters = append(clusters, o.credentialUpstreamCluster(ep), o.credentialHopCluster(ep))
		listeners = append(listeners, o.credentialHopListener(ep))
	}
	listeners = append(listeners, o.credentialProxyListener())
	statics["clusters"] = clusters
	statics["listeners"] = listeners
	out, err := yaml.Marshal(bootstrap)
	if err != nil {
		return "", fmt.Errorf("marshal envoy bootstrap for credential-proxy injection: %w", err)
	}
	return string(out), nil
}

func (o CredentialProxyOptions) credentialUpstreamCluster(ep CredentialProxyEndpoint) map[string]any {
	cluster := map[string]any{
		"name":              ep.upstreamClusterName(),
		"type":              "STRICT_DNS",
		"dns_lookup_family": "V4_ONLY",
		"connect_timeout":   "5s",
		"load_assignment": map[string]any{
			"cluster_name": ep.upstreamClusterName(),
			"endpoints": []any{
				map[string]any{
					"lb_endpoints": []any{
						map[string]any{
							"endpoint": map[string]any{
								"address": map[string]any{
									"socket_address": map[string]any{
										"address":    ep.Address,
										"port_value": ep.Port,
									},
								},
							},
						},
					},
				},
			},
		},
	}
	if ep.UseTLS {
		// Originate TLS from envoy (EGR-14a). Envoy's UpstreamTlsContext
		// verifies NOTHING and sends NO SNI by default (per the vendored
		// extensions/transport_sockets/tls/v3 proto: "Server certificate
		// verification is not enabled by default. To enable verification,
		// configure trusted_ca"), so both must be set explicitly or the
		// injected bearer token rides an unauthenticated channel to SNI-less
		// handshakes (SNI-routed frontends fail or serve the wrong cert):
		//
		//   - sni is the endpoint's bare hostname for hostname endpoints
		//     (IP-literal endpoints omit sni — RFC 6066 forbids IP SNIs and
		//     Envoy rejects them — while verification still applies via
		//     trusted_ca, requiring the server cert to carry an IP SAN —
		//     fail-closed otherwise); see CredentialProxyEndpoint.sni.
		//   - trusted_ca pins the CA bundle (UpstreamCAFile, defaulting to
		//     the pinned envoy image's system bundle), the same posture the
		//     agent's own HTTP client had pre-EGR-14a.
		tlsCtx := map[string]any{
			"@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext",
			"common_tls_context": map[string]any{
				"validation_context": map[string]any{
					"trusted_ca": map[string]any{
						"filename": o.upstreamCAFile(),
					},
				},
			},
		}
		if sni := ep.sni(); sni != "" {
			tlsCtx["sni"] = sni
		}
		cluster["transport_socket"] = map[string]any{
			"name":         "envoy.transport_sockets.tls",
			"typed_config": tlsCtx,
		}
	}
	return cluster
}

func (o CredentialProxyOptions) credentialHopCluster(ep CredentialProxyEndpoint) map[string]any {
	name := ep.hopClusterName()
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
										"server_listener_name": ep.hopListenerName(),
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
// filesystem SDS. The path points at the endpoint's OWN one-resource SDS
// file (sds-<slug>.yaml, issue #347) — never a shared multi-resource file —
// while watched_directory stays on the shared SDS directory so kubelet's
// same-directory symlink swap still triggers the reload (EGR-01 rotation
// invariant).
func (o CredentialProxyOptions) credentialInjectorFilter(ep CredentialProxyEndpoint) map[string]any {
	generic := map[string]any{
		"@type":  "type.googleapis.com/envoy.extensions.http.injected_credentials.generic.v3.Generic",
		"header": "Authorization",
		"credential": map[string]any{
			"name": ep.sdsSecretName(),
			"sds_config": map[string]any{
				"path_config_source": map[string]any{
					"path": o.sdsDir() + "/" + ep.sdsFile(),
					"watched_directory": map[string]any{
						"path": o.sdsDir(),
					},
				},
			},
		},
	}
	if prefix, ok, _ := ep.headerValuePrefix(); ok {
		generic["header_value_prefix"] = prefix
	}
	return map[string]any{
		"name": "envoy.filters.http.credential_injector",
		"typed_config": map[string]any{
			"@type":     "type.googleapis.com/envoy.extensions.filters.http.credential_injector.v3.CredentialInjector",
			"overwrite": true,
			"credential": map[string]any{
				"name":         "envoy.http.injected_credentials.generic",
				"typed_config": generic,
			},
		},
	}
}

// credentialRoute builds one inner-hop route. Both the exact-prefix and the
// prefix+"/" routes carry timeout: 0s and idle_timeout: 300s (Gotcha 2) and
// host_rewrite_literal of the endpoint's original Host (Gotcha 3).
func (o CredentialProxyOptions) credentialRoute(ep CredentialProxyEndpoint, match map[string]any, prefixRewrite string) map[string]any {
	return map[string]any{
		"match": match,
		"route": map[string]any{
			"cluster":              ep.upstreamClusterName(),
			"timeout":              credentialRouteTimeout,
			"idle_timeout":         credentialRouteIdleTimeout,
			"host_rewrite_literal": ep.HostRewrite,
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
func (o CredentialProxyOptions) credentialHopListener(ep CredentialProxyEndpoint) map[string]any {
	name := ep.hopListenerName()
	baseRewrite := ep.BasePath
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
							"access_log":  []any{stdoutAccessLogEntry(false)},
							"http_filters": []any{
								o.credentialInjectorFilter(ep),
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
											o.credentialRoute(ep, map[string]any{"path": ep.Prefix}, baseRewrite),
											o.credentialRoute(ep, map[string]any{"prefix": ep.Prefix + "/"}, "/"),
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

// credentialProxyListener renders the loopback 127.0.0.1:10001
// reverse-proxy listener: two routes per credentialed endpoint (exact prefix
// + prefix+"/", mirroring the hop listener's dual-route shape) each
// dispatched to the endpoint's credential_injector hop over an
// envoy_internal_address cluster (no per-route filter config needed —
// Gotcha 1). The dual routes make route order irrelevant: a bare
// `prefix: /mcp/docs` would otherwise swallow `/mcp/docs-internal/...`
// requests and 404 them at the wrong hop (whose own /mcp/docs and /mcp/docs/
// routes do not match). Routes carry timeout: 0s / idle_timeout: 300s like
// the hop routes (Gotcha 2).
func (o CredentialProxyOptions) credentialProxyListener() map[string]any {
	routes := make([]any, 0, 2*len(o.Endpoints))
	for _, ep := range o.Endpoints {
		route := map[string]any{
			"cluster":      ep.hopClusterName(),
			"timeout":      credentialRouteTimeout,
			"idle_timeout": credentialRouteIdleTimeout,
		}
		routes = append(routes,
			map[string]any{
				"match": map[string]any{"path": ep.Prefix},
				"route": route,
			},
			map[string]any{
				"match": map[string]any{"prefix": ep.Prefix + "/"},
				"route": route,
			},
		)
	}
	return map[string]any{
		"name": CredentialProxyListenerName,
		"address": map[string]any{
			"socket_address": map[string]any{
				"address":    "127.0.0.1",
				"port_value": CredentialProxyPort,
			},
		},
		"filter_chains": []any{
			map[string]any{
				"filters": []any{
					map[string]any{
						"name": "envoy.filters.network.http_connection_manager",
						"typed_config": map[string]any{
							"@type":       "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
							"stat_prefix": CredentialProxyListenerName,
							"access_log":  []any{stdoutAccessLogEntry(false)},
							"http_filters": []any{
								map[string]any{
									"name": "envoy.filters.http.router",
									"typed_config": map[string]any{
										"@type": "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router",
									},
								},
							},
							"route_config": map[string]any{
								"name": CredentialProxyListenerName,
								"virtual_hosts": []any{
									map[string]any{
										"name":    CredentialProxyListenerName,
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

// CredentialSDSDocuments returns one filesystem-SDS DiscoveryResponse per
// credentialed endpoint, keyed by the per-credential filename
// CredentialSDSFileForSlug ("sds-<slug>.yaml"): EVERY document holds
// exactly one tls.v3.Secret resource for its own endpoint (issue #347 —
// the pre-fix layout composed a single shared multi-resource file whose
// per-hop secret lookup was unreliable in the live pod, 401ing later
// endpoints). Consumers store each document in the bootstrap ConfigMap
// under its filename and project it into SDSDir; every document's token
// filename lives in the same directory as the document itself
// (same-directory rotation invariant, EGR-01): the projected Secret file
// and the DiscoveryResponse are rotated together by kubelet, and Envoy's
// watched_directory on the shared directory picks up the swap without a pod
// restart. Consumers project only when CredentialProxyOptions.Enabled();
// an empty endpoint list yields an empty map (the no-op shape — do not
// project anything).
//
// The documents are composed by hand (not YAML-marshalled) to keep the
// golden fixtures byte-stable, so every interpolated value (SDS directory,
// slug-derived filename, Secret name, token filename) must be a plain YAML
// scalar: values containing metacharacters (newline, ': ', '#', quotes,
// commas, ...) or control characters would corrupt the DiscoveryResponse
// rather than render, so CredentialSDSDocuments rejects anything outside
// [A-Za-z0-9._/-] instead of emitting a broken document.
func CredentialSDSDocuments(o CredentialProxyOptions) (map[string]string, error) {
	dir := o.sdsDir()
	if err := checkPlainYAMLScalar("SDSDir", dir); err != nil {
		return nil, err
	}
	docs := make(map[string]string, len(o.Endpoints))
	seenSlug := map[string]struct{}{}
	for _, ep := range o.Endpoints {
		if err := checkPlainYAMLScalar("CredentialProxyEndpoint.Slug", ep.Slug); err != nil {
			return nil, err
		}
		if _, dup := seenSlug[ep.Slug]; dup {
			return nil, fmt.Errorf("credential SDS endpoint slug %q is declared twice", ep.Slug)
		}
		seenSlug[ep.Slug] = struct{}{}
		if err := checkPlainYAMLScalar("CredentialProxyEndpoint.TokenFile", ep.TokenFile); err != nil {
			return nil, err
		}
		if err := checkPlainYAMLScalar("CredentialProxyEndpoint.SecretName", ep.sdsSecretName()); err != nil {
			return nil, err
		}
		filename := ep.sdsFile()
		if err := checkPlainYAMLScalar("credential SDS filename", filename); err != nil {
			return nil, err
		}
		var b strings.Builder
		b.WriteString("resources:\n")
		fmt.Fprintf(&b, `  - "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret
    name: %s
    generic_secret:
      secret:
        filename: %s/%s
`, ep.sdsSecretName(), dir, ep.TokenFile)
		docs[filename] = b.String()
	}
	return docs, nil
}

// checkPlainYAMLScalar validates a value that CredentialSDSDocuments
// interpolates into an SDS DiscoveryResponse (or its slug-derived filename)
// as a plain YAML scalar.
// Only letters, digits, and the path/name-safe characters . _ / - + are
// accepted: anything else (newlines, ': ', '#', quotes, control characters,
// …) would silently corrupt the document or rewrite its entries.
func checkPlainYAMLScalar(label, v string) error {
	if v == "" {
		return fmt.Errorf("credential SDS %s must be non-empty", label)
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.' || c == '_' || c == '/' || c == '-' || c == '+':
		default:
			return fmt.Errorf("credential SDS %s %q: only plain YAML scalars are allowed ([A-Za-z0-9._/-]); a newline, ': ', '#', or quote would corrupt the SDS DiscoveryResponse", label, v)
		}
	}
	return nil
}
