package render

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/wrossmorrow/github-agent-runner/api/v1alpha1"
	"github.com/wrossmorrow/github-agent-runner/pkg/egresswire"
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
//     volume (egress-creds) whose per-credential sds-<slug>.yaml SDS
//     DiscoveryResponses and token files share one directory
//     (/var/run/secrets/egress-creds), mirroring the
//     EGR-01 egress-gate-token volume: kubelet rotates the symlinks in the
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
// Since issue #335 the reusable bootstrap-construction half of this contract
// (the :10001 listener + per-endpoint credential_injector hops and the
// per-credential one-resource SDS DiscoveryResponses) lives in
// pkg/egresswire as a typed options builder (egresswire.CredentialProxyOptions /
// InjectCredentialProxy / CredentialSDSDocuments), mirroring the GateOptions
// egress-gate pattern.
// What stays here is render policy per egresswire's package contract (cf.
// the local gate/cluster-endpoint/proctor rule composition in render.go):
// CRD/API endpoint resolution (resolveCredentialedEndpoints), the
// config.json URL rewrites (credentialProxyRewriteURL), the
// gating-reachability fail-fast guard (credentialProxyGatedReachable), and
// the Secret-volume mounting.
//
// Design choice (issue #328 Gotcha 1): per-endpoint envoy_internal_address
// hop listeners instead of one shared :10001 listener whose routes carry
// typed_per_filter_config credential_injector configs — see the design note
// in pkg/egresswire/credentialproxy.go.
const (
	credentialProxyListenerName = egresswire.CredentialProxyListenerName
	credentialProxyBaseURL      = egresswire.CredentialProxyBaseURL

	credentialVolumeName = "egress-creds"

	credentialSDSDir = egresswire.DefaultCredentialSDSDir
)

// credentialedEndpoint is one gateway/session-sink/MCP endpoint whose
// authSecretRef routes its bearer token through the credential proxy.
type credentialedEndpoint struct {
	// slug identifies the endpoint for Envoy names, token file names, and
	// secret names: "gateway", "session-sink", or "mcp-<name>".
	// secretName/secretKey name the Secret source when this endpoint rides a
	// static Secret; both are empty for projectedToken endpoints (issue #381).
	slug           string
	prefix         string
	endpoint       string
	secretName     string
	secretKey      string
	authScheme     string
	projectedToken *v1alpha1.ProjectedTokenSpec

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

// defaultProjectedTokenExpirationSeconds is the token lifetime rendered when
// ProjectedTokenSpec.ExpirationSeconds is 0 (issue #381): the kubelet
// ServiceAccountTokenRequest default shape.
const defaultProjectedTokenExpirationSeconds int32 = 3600

// projectedTokenExpirationSeconds resolves the rendered expirationSeconds for
// a projected-token endpoint: 0 defaults to 3600 (issue #381).
func projectedTokenExpirationSeconds(pt *v1alpha1.ProjectedTokenSpec) int32 {
	if pt == nil || pt.ExpirationSeconds == 0 {
		return defaultProjectedTokenExpirationSeconds
	}
	return pt.ExpirationSeconds
}

// credentialedEndpointTokenFile is the projected filename the Secret key (or
// the kubelet-projected ServiceAccount token for projectedToken endpoints,
// issue #381) lands at inside the shared egress-creds volume; the endpoint's
// sds-<slug>.yaml DiscoveryResponse references it by the same name in the
// same directory (same-directory rotation invariant).
func credentialedEndpointTokenFile(ep credentialedEndpoint) string {
	return ep.slug + "-token"
}

// credentialedEndpointSDSFile is the per-credential SDS DiscoveryResponse
// filename (key in the bootstrap ConfigMap and projected path in the
// egress-creds volume): "sds-<slug>.yaml", one file holding exactly one
// tls.v3.Secret resource per endpoint (issue #347 — no shared multi-resource
// sds.yaml).
func credentialedEndpointSDSFile(ep credentialedEndpoint) string {
	return egresswire.CredentialSDSFileForSlug(ep.slug)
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
func resolveCredentialedEndpoints(dep *v1alpha1.AgenticRunnerDeployment, mcps []resolvedMCPServer, buildCache *v1alpha1.AgenticRunnerBuildCache) ([]credentialedEndpoint, error) {
	var out []credentialedEndpoint
	seenSlug := map[string]struct{}{}
	add := func(slug, prefix, endpoint string, ref *v1alpha1.SecretRef, pt *v1alpha1.ProjectedTokenSpec, authScheme string) error {
		if _, dup := seenSlug[slug]; dup {
			return fmt.Errorf("credentialed endpoint %q is declared twice", slug)
		}
		u, err := url.Parse(strings.TrimSpace(endpoint))
		// Hostname() (not Host) so a host like ":8080" — Host set, hostname
		// empty — also fails loudly instead of rendering an upstream cluster
		// with an empty socket_address that Envoy rejects at bootstrap load.
		if err != nil || u.Hostname() == "" {
			return fmt.Errorf("credentialed endpoint %q (%s): endpoint URL is empty or unparseable; authSecretRef/projectedToken requires a usable http(s):// endpoint", slug, redactEndpoint(endpoint))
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
			slug:           slug,
			prefix:         prefix,
			endpoint:       strings.TrimSpace(endpoint),
			secretName:     refName(ref),
			secretKey:      secretRefKeyOrDefault(ref),
			authScheme:     authScheme,
			projectedToken: pt,
			hostHeader:     u.Host,
			address:        u.Hostname(),
			port:           port,
			useTLS:         u.Scheme == "https",
			basePath:       base,
		})
		return nil
	}
	if ref := dep.Spec.Agent.Gateway.AuthSecretRef; ref != nil {
		if err := add("gateway", "/gateway", dep.Spec.Agent.Gateway.Endpoint, ref, nil, ""); err != nil {
			return nil, err
		}
	} else if pt := dep.Spec.Agent.Gateway.ProjectedToken; pt != nil {
		if err := add("gateway", "/gateway", dep.Spec.Agent.Gateway.Endpoint, nil, pt, ""); err != nil {
			return nil, err
		}
	}
	if ss := dep.Spec.Agent.SessionSink; ss != nil && ss.AuthSecretRef != nil {
		if err := add("session-sink", "/session-sink", ss.Endpoint, ss.AuthSecretRef, nil, ""); err != nil {
			return nil, err
		}
	} else if ss := dep.Spec.Agent.SessionSink; ss != nil && ss.ProjectedToken != nil {
		if err := add("session-sink", "/session-sink", ss.Endpoint, nil, ss.ProjectedToken, ""); err != nil {
			return nil, err
		}
	}
	for _, m := range mcps {
		if m.authSecretRef == nil && m.projectedToken == nil {
			continue
		}
		slug := "mcp-" + m.runtime.Name
		if err := add(slug, "/mcp/"+m.runtime.Name, m.runtime.URL, m.authSecretRef, m.projectedToken, ""); err != nil {
			return nil, err
		}
	}
	// Opt-in remote HTTP build cache (AgenticRunnerBuildCache.spec.remote.http):
	// mount authSecretRef into Envoy only on read-write deployments; on
	// read-only deployments (spec.readOnly or spec.buildCacheRef.readOnly),
	// omit the write credential completely so reviewers never hold write access.
	if dep.Spec.BuildCacheRef != nil && buildCache != nil && buildCache.Spec.Remote != nil && buildCache.Spec.Remote.HTTP != nil {
		rh := buildCache.Spec.Remote.HTTP
		if rh.AuthSecretRef != nil && !effectiveBuildCacheReadOnly(dep, buildCache) {
			if err := add("build-cache", "/build-cache", rh.Endpoint, rh.AuthSecretRef, nil, rh.AuthScheme); err != nil {
				return nil, err
			}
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

// refName returns the Secret name for a possibly-nil SecretRef (projected
// token endpoints carry no Secret at all).
func refName(ref *v1alpha1.SecretRef) string {
	if ref == nil {
		return ""
	}
	return ref.Name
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

// credentialProxyOptions adapts the render-resolved credentialed endpoints
// into the egresswire typed builder inputs. This is the consumer-side
// composition seam: everything CRD/API-specific (endpoint resolution,
// Secret names, token filenames) stops here and the egresswire builder
// receives plain values only (issue #335).
func credentialProxyOptions(creds []credentialedEndpoint) egresswire.CredentialProxyOptions {
	endpoints := make([]egresswire.CredentialProxyEndpoint, 0, len(creds))
	for _, ep := range creds {
		endpoints = append(endpoints, egresswire.CredentialProxyEndpoint{
			Slug:        ep.slug,
			Prefix:      ep.prefix,
			BasePath:    ep.basePath,
			HostRewrite: ep.hostHeader,
			TokenFile:   credentialedEndpointTokenFile(ep),
			Address:     ep.address,
			Port:        ep.port,
			UseTLS:      ep.useTLS,
			AuthScheme:  ep.authScheme,
		})
	}
	return egresswire.CredentialProxyOptions{Endpoints: endpoints}
}

// injectCredentialProxy mutates a rendered Envoy bootstrap (dynamic or
// static) via the egresswire credential-proxy builder (issue #335). With no
// credentialed endpoints the payload is returned byte-identical (strict
// no-op guarantee).
func injectCredentialProxy(payload string, creds []credentialedEndpoint) (string, error) {
	return egresswire.InjectCredentialProxy(payload, credentialProxyOptions(creds))
}

// credentialSDSDocuments renders the per-credential Envoy filesystem-SDS
// DiscoveryResponses — one sds-<slug>.yaml document per endpoint, each
// holding exactly one tls.v3.Secret resource (issue #347) — projected as
// separate keys of the shared egress-creds ConfigMap via the egresswire
// builder.
func credentialSDSDocuments(creds []credentialedEndpoint) (map[string]string, error) {
	return egresswire.CredentialSDSDocuments(credentialProxyOptions(creds))
}

// credentialProxyVolume renders the one projected volume every credentialed
// endpoint's bearer token rides into `envoy` (uid 101, never into agent,
// runner, github-auth, or decision-point): one SecretProjection per
// authSecretRef endpoint (key -> <slug>-token) or one serviceAccountToken
// projected source per projectedToken endpoint (issue #381: kubelet writes
// the audience-bound SA token to the same shared directory), plus the
// ConfigMapProjection listing one item per per-credential
// sds-<slug>.yaml SDS DiscoveryResponse (issue #347), all in one directory
// so kubelet's symlink swap and Envoy's watched_directory reload stay in
// lockstep.
func credentialProxyVolume(bootstrapCMName string, creds []credentialedEndpoint) K8sObject {
	sources := make([]K8sObject, 0, len(creds)+1)
	for _, ep := range creds {
		if ep.projectedToken != nil {
			// Issue #381: kubelet projects the ServiceAccount token at the
			// same per-endpoint filename the SDS DiscoveryResponse
			// references, inside the same directory as the Secret-token and
			// sds-<slug>.yaml files (same-directory rotation invariant).
			// 0444: envoy runs as uid 101, which is neither the token file
			// owner's UID nor the pod fsGroup — world-readable is the only
			// permission every reader can share.
			sources = append(sources, K8sObject{
				"serviceAccountToken": K8sObject{
					"audience":          ep.projectedToken.Audience,
					"expirationSeconds": projectedTokenExpirationSeconds(ep.projectedToken),
					"path":              credentialedEndpointTokenFile(ep),
					"defaultMode":       0o444,
				},
			})
			continue
		}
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
	// One ConfigMapProjection item per per-credential SDS document
	// (sds-<slug>.yaml, issue #347), ordered with the resolved endpoints so
	// the rendered manifest is deterministic.
	cmItems := make([]K8sObject, 0, len(creds))
	for _, ep := range creds {
		filename := credentialedEndpointSDSFile(ep)
		cmItems = append(cmItems, K8sObject{"key": filename, "path": filename})
	}
	sources = append(sources, K8sObject{
		"configMap": K8sObject{
			"name":  bootstrapCMName,
			"items": cmItems,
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
