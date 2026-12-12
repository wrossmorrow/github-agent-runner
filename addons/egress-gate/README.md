# `egress-gate` Reference Add-on

Stateless, policy-free **TLS CONNECT egress gatekeeper** for `agentrunner` runner pods (the outer half of the `1B-Gate` architecture in [`docs/SECURITY.md`](../../docs/SECURITY.md)). It:

- accepts TLS **HTTP/2 `CONNECT`** tunnels on `:8443` from in-pod Envoy sidecars,
- verifies the caller's projected Kubernetes ServiceAccount JWT (`audience: agentrunner-egress-gate`) via a cached **`TokenReview`** REST call (the pod's only cluster permission is the built-in `system:auth-delegator` role — it has **no** read access to Secrets or any other cluster state),
- strips `Proxy-Authorization` before dialing upstream,
- tunnels raw TCP bytes to **public IPv4 ports only** (`443` by default) — RFC1918 / CGNAT / link-local dialing is blocked at the application layer *and* by the reference `NetworkPolicy`,
- emits structured JSON audit logs to stdout and Prometheus metrics on `:9090/metrics`.

All host/SNI/allowlist policy stays **in the per-pod Envoy sidecar** (`127.0.0.1:10000`, `EGR-00`/`1B-Gate`); `egress-gate` watches zero CRDs and holds zero host policy, so it never reloads on deployment/allowlist edits and supports `minRunners: 0`.

It lives in its own standard-library-only Go module (`addons/egress-gate/go.mod`), built into a `gcr.io/distroless/static-debian12:nonroot` image running as UID/GID `65532`.

---

## Configuration

Every flag has an `EGRESS_GATE_*` environment fallback; explicit flags win.

### Server flags

| Flag | Env | Default | Description |
| :--- | :--- | :--- | :--- |
| `--listen-addr` | `EGRESS_GATE_LISTEN_ADDR` | `:8443` | TLS CONNECT listen address |
| `--health-addr` | `EGRESS_GATE_HEALTH_ADDR` | `:9090` | Health/metrics address (`/healthz`, `/metrics`) |
| `--tls-cert` | `EGRESS_GATE_TLS_CERT` | *(required)* | TLS certificate PEM path |
| `--tls-key` | `EGRESS_GATE_TLS_KEY` | *(required)* | TLS private key PEM path |
| `--audience` | `EGRESS_GATE_AUDIENCE` | `agentrunner-egress-gate` | Expected projected-token audience |
| `--allowed-ports` | `EGRESS_GATE_ALLOWED_PORTS` | `443` | Comma-separated allowed target ports |
| `--allowed-namespaces` | `EGRESS_GATE_ALLOWED_NAMESPACES` | *(empty = any)* | Comma-separated TokenReview identity namespaces to accept |
| `--cache-ttl` | `EGRESS_GATE_CACHE_TTL` | `60s` | TokenReview result cache TTL |
| `--max-tunnels` | `EGRESS_GATE_MAX_TUNNELS` | `1024` | Maximum concurrent tunnels |
| `--dial-timeout` | `EGRESS_GATE_DIAL_TIMEOUT` | `10s` | Upstream dial timeout |
| `--idle-timeout` | `EGRESS_GATE_IDLE_TIMEOUT` | `5m` | Tunnel idle timeout |
| `--gen-cert` | — | `false` | Mint a self-signed CA + server cert and exit (same as the `gen-cert` subcommand) |

### `gen-cert` subcommand flags

`egress-gate gen-cert [flags]` (also available as the whole-binary `gen-cert` argv form) writes `ca.crt`, `tls.crt`, `tls.key` into `--out-dir`.

| Flag | Env | Default | Description |
| :--- | :--- | :--- | :--- |
| `--out-dir` | `EGRESS_GATE_CERT_DIR` | `.` | Output directory for `ca.crt`, `tls.crt`, `tls.key` |
| `--san` | `EGRESS_GATE_SAN` | `egress-gate.egress-gate.svc` | Comma-separated DNS SANs |
| `--ip` | — | `127.0.0.1` | Comma-separated IP SANs (empty to omit) |
| `--days` | — | `365` | Certificate validity in days |

In-cluster auth uses the pod's projected ServiceAccount token and CA (`automountServiceAccountToken: true` is required); the `TokenReview` endpoint defaults from `KUBERNETES_SERVICE_HOST`/`KUBERNETES_SERVICE_PORT`.

---

## Deploy (reference manifests)

Deploy order matters — the Deployment mounts the cert Secret and the NetworkPolicy gates everything:

1. `deploy/serviceaccount.yaml` — `ServiceAccount` (no permissions on its own)
2. `deploy/clusterrolebinding.yaml` — binds it to built-in `system:auth-delegator` (TokenReview only)
3. **cert Secret** — mint + create below (or via cert-manager if you have it)
4. `deploy/deployment.yaml` — hardened nonroot/distroless pod
5. `deploy/service.yaml` — ClusterIP `egress-gate.egress-gate.svc:8443`
6. `deploy/networkpolicy.yaml` — `:8443` ingress from `agentrunner` pods only; `:443`-public-only egress

```sh
kubectl create namespace egress-gate
kubectl apply -f deploy/serviceaccount.yaml
kubectl apply -f deploy/clusterrolebinding.yaml
# ... cert Secret (see below) ...
kubectl apply -f deploy/deployment.yaml
kubectl apply -f deploy/service.yaml
kubectl apply -f deploy/networkpolicy.yaml
```

Build the image with `just containerize-egress-gate tag=<tag>` (CI/operator side; mirrors `containerize-usage-sink`).

> ⚠️ `deploy/networkpolicy.yaml` contains a **placeholder control-plane CIDR** (`192.0.2.1/32`) for the Kubernetes API egress rule. Fill it in with your cluster's kube-apiserver endpoint(s) (`kubectl get endpoints kubernetes -o wide`) — the `TokenReview` client dials the API over the Service CIDR, which the private-CIDR `except` list otherwise blocks. Leaving the placeholder in place blackholes every gated CONNECT tunnel (cluster-wide egress outage); `agentrunner-doctor` catches it before cutover with the `k8s.egress_gate.netpol.api_cidr` FAIL when the gate flags are set.
>
> ⚠️ The NetworkPolicy ingress rule matches pods labeled `app.kubernetes.io/managed-by: agentrunner` **only in namespaces labeled** `agentrunner.io/egress-gate-peers: "true"` (a `podSelector` + `namespaceSelector` pair, since a bare `podSelector` would only match pods in the `egress-gate` namespace itself). Label every namespace that runs AgenticRunnerDeployment runners:
>
> ```sh
> kubectl label namespace <runner-namespace> agentrunner.io/egress-gate-peers=true
> ```

---

## Bootstrap without cert-manager (`gen-cert`)

For clusters without cert-manager, mint a self-signed CA + server cert with the built-in `gen-cert` subcommand and load it into the `egress-gate-tls` Secret:

```sh
# 1. Mint (locally from the module, or via the image):
cd addons/egress-gate
go run ./cmd/egress-gate gen-cert \
    --out-dir certs \
    --san egress-gate.egress-gate.svc \
    --days 365
# Image form:
#   docker run --rm -v "$PWD/certs:/certs" \
#     ghcr.io/wrossmorrow/agentrunner-egress-gate:latest \
#     gen-cert --out-dir /certs

# 2. Load into the Secret the Deployment mounts at /etc/egress-gate/certs:
kubectl create namespace egress-gate
kubectl -n egress-gate create secret generic egress-gate-tls \
    --from-file=ca.crt=certs/ca.crt \
    --from-file=tls.crt=certs/tls.crt \
    --from-file=tls.key=certs/tls.key
```

Rotation: egress-gate serves its TLS certificate through `tls.Config.GetCertificate` backed by the mounted Secret files, re-reading `tls.crt`/`tls.key` whenever they change on disk. A cert-manager `Certificate` writing to the `egress-gate-tls` Secret therefore rotates without a pod restart — kubelet syncs the new material into the volume and the next handshake picks it up (torn mid-rotation reads keep serving the last-good pair). The `gen-cert` bootstrap path still requires a restart: its 365-day self-signed cert has no in-cluster renewer, so re-run `gen-cert`, recreate the Secret, and `kubectl -n egress-gate rollout restart deploy/egress-gate` before expiry. The CA bundle (`ca.crt`) is what in-pod Envoy trusts when dialing `egress-gate`.

---

## Downstream integration: in-pod Envoy tunneling (`1B-Gate`)

The runner pod's Envoy sidecar (`127.0.0.1:10000`, `EGR-00`) owns all host/allowlist policy and forwards every allowed `CONNECT` upstream through `egress-gate` as an HTTP/2 tunnel, attaching the runner pod's projected SA token as `Proxy-Authorization` via Envoy's `credential_injector` filter. The token must be mounted **only into the `envoy` container** (unreadable by `agent`/`runner` via filesystem or `/proc`) with `audience: agentrunner-egress-gate`.

The ratified composition is a **three-hop chain inside the in-pod Envoy** (see the `EGR-01` / `EGR-11` mechanics in [`docs/SECURITY.md`](../../docs/SECURITY.md)):

1. **Outer listener** (`127.0.0.1:10000`, HCM): enforces the merged allowlist + the `EGR-10a` port check (+ the `ext_proc` filter in dynamic mode). Its `CONNECT` routes target the `tls_inspect_cluster` internal-address cluster — not `dynamic_forward_proxy_cluster`, and not `egress-gate` directly.
2. **`tls_inspect` internal listener** (`tls_inspector` listener filter + `server_names` filter-chain match with `transport_protocol: "tls"`): enforces the tunnel's TLS SNI against the same allowlist. Its `tcp_proxy` targets the second internal HCM listener (`egress_gate_hop`) — *not* `sni_dynamic_forward_proxy` / `dynamic_forward_proxy_cluster` (that is the static-mode direct-egress path).
3. **`egress_gate_hop` internal listener** (HCM): runs the `credential_injector` filter (step 3 below) and forwards the HTTP/2 `CONNECT` to the `egress_gate` cluster (`http2_protocol_options` + an `UpstreamTlsContext` trusting the egress-gate CA). `egress-gate` then verifies the JWT via `TokenReview`, enforces port `443` + public IPv4 targets, strips `Proxy-Authorization`, and dials the real SNI host on `:443`.

### 1. Projected token volume (envoy container only)

```yaml
# runner pod spec (envoy container)
volumeMounts:
  - name: egress-gate-token
    mountPath: /var/run/secrets/tokens
    readOnly: true
volumes:
  - name: egress-gate-token
    projected:
      sources:
        - serviceAccountToken:
            audience: agentrunner-egress-gate
            expirationSeconds: 3600
            path: egress-gate-token
        # The composed filesystem-SDS document (step 3) that carries the
        # Secret resource. Envoy's filesystem SDS parses the file it
        # loads as a DiscoveryResponse, so the raw projected JWT cannot
        # be the SDS resource itself — this tiny document references the
        # token by filename instead. kubelet refreshes projected configMap
        # sources the same way as projected token sources.
        - configMap:
            name: egress-gate-sds
            items:
              - key: sds.yaml
                path: sds.yaml
```

### 2. Envoy: three-hop chain (bootstrap excerpt)

```yaml
# Required for the internal listeners (EGR-11).
bootstrap_extensions:
  - name: envoy.bootstrap.internal_listener
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.bootstrap.internal_listener.v3.InternalListener

static_resources:
  clusters:
    # Hop 1 -> 2: allowed CONNECT tunnels land on the SNI-inspect listener.
    - name: tls_inspect_cluster
      type: STATIC
      load_assignment:
        cluster_name: tls_inspect_cluster
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    envoy_internal_address:
                      server_listener_name: tls_inspect
    # Hop 2 -> 3: SNI-checked tunnels land on the credential-injecting HCM.
    - name: egress_gate_hop_cluster
      type: STATIC
      load_assignment:
        cluster_name: egress_gate_hop_cluster
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    envoy_internal_address:
                      server_listener_name: egress_gate_hop
    # Hop 3: the outer egress gate itself (TLS, HTTP/2).
    - name: egress_gate
      type: STRICT_DNS
      typed_extension_protocol_options:
        envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
          "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
          explicit_http_config:
            http2_protocol_options: {} # egress-gate tunnel hop is HTTP/2
      transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
          sni: egress-gate.egress-gate.svc
          common_tls_context:
            validation_context:
              trusted_ca:
                filename: /etc/egress-gate/ca.crt # gen-cert ca.crt (mounted read-only)

  listeners:
    # Hop 1: the outer 127.0.0.1:10000 listener rendered by pkg/render
    # (allowlisted virtual_hosts + EGR-10a port-scoped CONNECT routes; +
    # ext_proc in dynamic mode). Each per-host CONNECT route targets
    # tls_inspect_cluster:
    #
    #   routes:
    #     - match:
    #         connect_matcher: {}
    #         headers: # EGR-10a: :authority host + allowed port regex
    #           - name: ":authority"
    #             string_match:
    #               safe_regex:
    #                 regex: "..."
    #       route:
    #         cluster: tls_inspect_cluster
    #         upgrade_configs:
    #           - upgrade_type: CONNECT
    #             connect_config: {}
    # ... plus the catch-all domains: ["*"] -> 403 EGRESS_HOST_NOT_ALLOWED
    # direct_response fallback.

    # Hop 2: internal listener that enforces the tunnel's TLS SNI (EGR-11).
    # Chains that match nothing (SNI mismatch, missing SNI, raw non-TLS bytes)
    # are closed fail-closed before any upstream connection is opened.
    - name: tls_inspect
      internal_listener: {}
      listener_filters:
        - name: envoy.filters.listener.tls_inspector
          typed_config:
            "@type": type.googleapis.com/envoy.extensions.filters.listener.tls_inspector.v3.TlsInspector
      filter_chains:
        - filter_chain_match:
            transport_protocol: "tls"
            server_names: ["api.github.com", "*.github.com"] # merged allowlist
          filters:
            - name: envoy.filters.network.tcp_proxy
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy
                stat_prefix: egress-gate-hop
                cluster: egress_gate_hop_cluster
                # Re-presents the sniffed SNI as the HTTP/2 CONNECT
                # :authority toward egress_gate_hop (same pattern as the
                # tls_inspect -> sni_ext_proc hop in the rendered static-mode
                # bootstrap). FAIL-CLOSED: with no client SNI,
                # %REQUESTED_SERVER_NAME% expands to "-" (Envoy's unset
                # substitution), so the authority becomes "-:443", which
                # egress-gate rejects — consistent with the EGR-11 posture.
                # Do not add a fallback hostname here.
                tunneling_config:
                  hostname: "%REQUESTED_SERVER_NAME%:443"

    # Hop 3: internal HCM that injects the projected SA token and forwards
    # the HTTP/2 CONNECT to egress-gate.
    - name: egress_gate_hop
      internal_listener: {}
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: egress_gate_hop
                # egress-gate is itself an HTTP CONNECT proxy: the hop-2
                # tunneling_config CONNECT must reach it end-to-end (the
                # credential_injector's Proxy-Authorization rides on the
                # CONNECT request), so CONNECT upgrades are enabled at the
                # HCM level, mirroring the rendered sni_ext_proc listener.
                upgrade_configs:
                  - upgrade_type: CONNECT
                http_filters:
                  - name: envoy.filters.http.credential_injector
                    typed_config: # see step 3 below
                      "@type": type.googleapis.com/envoy.extensions.filters.http.credential_injector.v3.CredentialInjector
                      credential:
                        name: envoy.http.injected_credentials.generic
                        typed_config:
                          "@type": type.googleapis.com/envoy.extensions.http.injected_credentials.generic.v3.Generic
                          header: Proxy-Authorization
                          header_value_prefix: "Bearer "
                          credential:
                            name: egress-gate-token
                            sds_config:
                              # path is the file actually loaded (the composed
                              # sds.yaml, a valid DiscoveryResponse);
                              # watched_directory only triggers reloads when
                              # the projected directory changes (kubelet's
                              # symlink swap refreshes the token).
                              path_config_source:
                                path: /var/run/secrets/tokens/sds.yaml
                                watched_directory:
                                  path: /var/run/secrets/tokens
                  - name: envoy.filters.http.router
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
                route_config:
                  name: egress_gate_hop
                  virtual_hosts:
                    - name: egress_gate
                      domains: ["*"]
                      routes:
                        - match:
                            connect_matcher: {}
                          route:
                            cluster: egress_gate
                            # Proxy the hop-2 CONNECT to egress-gate as an
                            # ordinary (end-to-end) upgrade — egress-gate is
                            # itself a CONNECT proxy and authenticates the
                            # tunnel via the injected Proxy-Authorization
                            # header, so NO connect_config here (it would
                            # terminate the CONNECT at this hop and strip the
                            # request headers). egress-gate dials the original
                            # CONNECT target (host:443) after the TokenReview
                            # succeeds.
                            upgrade_configs:
                              - upgrade_type: CONNECT
```

### 3. `credential_injector` + `generic_secret` (projected SA token → `Proxy-Authorization`)

The `credential_injector` filter on the `egress_gate_hop` HCM adds `Proxy-Authorization: Bearer <jwt>` to the CONNECT request toward `egress-gate` from the SDS-managed generic secret named `egress-gate-token`. Two constraints dictate the wiring:

1. **The raw projected token cannot be the SDS resource.** Envoy's filesystem SDS subscription (v1.40: `FilesystemSubscriptionImpl::refreshInternal`) parses the file it loads — `PathConfigSource.path` — as an `envoy.service.discovery.v3.DiscoveryResponse` whose resources carry the Secret; `watched_directory` is only the reload trigger, never a scan-and-parse-everything input. A bare JWT is not a `DiscoveryResponse` and never resolves, so pointing `path_config_source.path` at `/var/run/secrets/tokens/egress-gate-token` delivers nothing and `credential_injector` (default `allow_request_without_credential: false`) fails every CONNECT with 401 — dead on arrival, and `envoy --mode validate` will not catch it.
2. **kubelet does not rotate the token in place.** It swaps the symlink/files in the projected directory, so the delivery mechanism must watch (or poll) the *directory*, not just read the token file once at startup.

The workable recipe: a small **composed SDS document** (still stock Envoy primitives — no custom file-descriptor field, no credentials-file format) that wraps the token via a `generic_secret` `filename` DataSource, projected into the same directory as the token (step 1) and loaded through `sds_config.path_config_source` from step 2 (`path` points at the document, `watched_directory` on the projection directory only triggers reloads). The directory watch/poll re-reads `sds.yaml` whenever kubelet swaps the token, and the generic secret re-reads the filename each time the document is delivered:

```yaml
# The composed SDS document (runner namespace: projected configMap sources
# must live in the pod's own namespace). Create once per runner namespace:
apiVersion: v1
kind: ConfigMap
metadata:
  name: egress-gate-sds
  namespace: <runner-namespace>
data:
  sds.yaml: |
    resources:
      - "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret
        name: egress-gate-token
        generic_secret:
          secret:
            filename: /var/run/secrets/tokens/egress-gate-token
---
# No static_resources.secrets entry is declared: an SDS secret whose
# SdsSecretConfig omits sds_config resolves through the static provider
# (one-shot read of generic_secret.secret.filename, no file watch), while
# the watch-driven form below resolves through the filesystem provider.
# The credential_injector filter on the egress_gate_hop HCM
# (shown inline in the step 2 excerpt):
- name: envoy.filters.http.credential_injector
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.credential_injector.v3.CredentialInjector
    credential:
      name: envoy.http.injected_credentials.generic
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.http.injected_credentials.generic.v3.Generic
        header: Proxy-Authorization
        header_value_prefix: "Bearer "
        credential: # SdsSecretConfig, resolved from the directory watch
          name: egress-gate-token
          sds_config:
            # path is the file actually loaded (the composed sds.yaml, a
            # valid DiscoveryResponse); watched_directory is only the
            # reload trigger for kubelet's symlink swap. Add poll_interval
            # on path_config_source if inotify is unavailable.
            path_config_source:
              path: /var/run/secrets/tokens/sds.yaml
              watched_directory:
                path: /var/run/secrets/tokens
```

`egress-gate` consumes the header as a bearer token (`Proxy-Authorization: Bearer <jwt>`), verifies it via `TokenReview`, then strips it before dialing upstream — nothing downstream ever sees it.

### Port visibility: the `EGR-00` invariant (no port stripping)

The outer `127.0.0.1:10000` `HttpConnectionManager` must **not** set `strip_matching_host_port` or `strip_any_host_port` (the `EGR-00` critical invariant in [`docs/SECURITY.md`](../../docs/SECURITY.md)). Envoy removes the `:authority` host/authority port *before* HTTP filters and routing see the request, so enabling either option makes the `EGR-10a` port-scoped `CONNECT` check unreachable and would silently allow `CONNECT` to allowlisted hosts on **any** port. Keeping the port visible in `:authority` is what makes `EGR-10a` enforceable: each allowlisted `virtual_host` lists `host` plus `host:<allowed port>` domains, the allow route anchors on `:443` (or pinned endpoint ports), and everything else — any other port and any port-less `CONNECT` — falls through to the catch-all `domains: ["*"]` → `403 EGRESS_HOST_NOT_ALLOWED` `direct_response` fallback. The **original** `CONNECT host:443` target still rides inside the tunnel to `egress-gate` over HTTP/2, where `egress-gate` (not the sidecar listener port) defines the tunnel endpoint.

### Validating the bootstrap

Validate the documented config against the Envoy image the controller actually renders — `envoyproxy/envoy:v1.40-latest` (`DefaultEnvoyImage` in [`pkg/render/render.go`](../../pkg/render/render.go)) — before shipping it:

```sh
docker run --rm -v "$PWD/envoy.yaml:/etc/envoy/bootstrap.yaml:ro" \
  envoyproxy/envoy:v1.40-latest \
  envoy --mode validate -c /etc/envoy/bootstrap.yaml
```

Note what validation cannot catch: `--mode validate` never reads the SDS files, so a mis-wired secret delivery (e.g. pointing filesystem SDS at the raw JWT instead of the composed `sds.yaml` document) validates cleanly and then 401s every CONNECT at runtime. Exercise one allowed `CONNECT` after deploying and confirm the tunnel opens before rolling out to all runners.

**`header_value_prefix` requires Envoy ≥ v1.37.** The field is `field 3` of `envoy.extensions.http.injected_credentials.generic.v3.Generic` and exists in the upstream API from tag `v1.37.0` through `v1.40.x` and `main` (checked against `api/envoy/extensions/http/injected_credentials/generic/v3/generic.proto` at each tag), so the pinned `envoyproxy/envoy:v1.40-latest` image accepts it. Envoys older than v1.37 — including the pre-#290 config-validator image bake, which pinned the EOL v1.32.2 binary — report it as `no such field: 'header_value_prefix'`; if a validator sandbox rejects the field on every version, check that the sandbox image actually contains the pinned Envoy binaries (`envoy --version`) rather than a stale bake. Do not drop the field to silence a stale validator: `egress-gate` auth requires the `Bearer ` scheme (`addons/egress-gate/internal/auth` `ExtractBearer`), so an unprefixed header fails every tunnel.

---

## Verification

```sh
just check-egress-gate   # fmt + vet + build + race tests, incl. deploy/ manifest contract tests
```

The contract tests in `internal/manifests/` parse every `deploy/*.yaml` (and the `Dockerfile`) and pin the security invariants: distroless nonroot final stage + `USER 65532:65532`, ClusterRoleBinding grants exactly `system:auth-delegator` (no broader cluster permissions anywhere under `deploy/`), `NetworkPolicy` admits `:8443` only from `app.kubernetes.io/managed-by: agentrunner` pods and default-denies `:9090`, egress except-CIDRs cover all RFC1918 + CGNAT + link-local ranges, DNS is scoped to `kube-system`, and the Deployment hardening fields are present.