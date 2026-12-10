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

> ⚠️ `deploy/networkpolicy.yaml` contains a **placeholder control-plane CIDR** (`192.0.2.1/32`) for the Kubernetes API egress rule. Fill it in with your cluster's kube-apiserver endpoint(s) (`kubectl get endpoints kubernetes -o wide`) — the `TokenReview` client dials the API over the Service CIDR, which the private-CIDR `except` list otherwise blocks.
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

Rotation: the default validity is 365 days; re-run `gen-cert`, recreate the Secret, and `kubectl -n egress-gate rollout restart deploy/egress-gate` before expiry (or swap in a cert-manager `Certificate` that writes to the same Secret name). The CA bundle (`ca.crt`) is what in-pod Envoy trusts when dialing `egress-gate`.

---

## Downstream integration: in-pod Envoy tunneling (`1B-Gate`)

The runner pod's Envoy sidecar (`127.0.0.1:10000`, `EGR-00` static mode) owns all host/allowlist policy and forwards every allowed `CONNECT` upstream through `egress-gate` as an HTTP/2 tunnel, attaching the runner pod's projected SA token as `Proxy-Authorization`. The token must be mounted **only into the `envoy` container** (unreadable by `agent`/`runner` via filesystem or `/proc`) with `audience: agentrunner-egress-gate`.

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
```

### 2. Envoy: `egress_gate` cluster + `CONNECT` route with `tunneling_config`

```yaml
static_resources:
  clusters:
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

  # HTTP connection manager for the sidecar listener on 127.0.0.1:10000
  # (EGR-00 invariant: strip_any_host_port: true -- see note below)
  #
  # http_filters:
  #   - name: envoy.filters.http.credential_injector
  #     typed_config:
  #       "@type": type.googleapis.com/envoy.extensions.filters.http.credential_injector.v3.CredentialInjector
  #       # File-backed credential injection: re-reads the projected token on
  #       # rotation and adds Proxy-Authorization: Bearer <jwt> to the
  #       # CONNECT request toward egress-gate.
  #       file_descriptor: /etc/egress-gate/credentials/egress-gate.yaml
  routes:
    - match:
        connect_matcher: {}
      route:
        cluster: egress_gate
        # Establish an HTTP/2 CONNECT tunnel to egress-gate; the original
        # CONNECT target (host:443) rides inside the tunnel and egress-gate
        # dials it after TokenReview succeeds.
        tunneling_config:
          hostname: egress-gate.egress-gate.svc:8443
          upgrade_configs:
            - upgrade_type: CONNECT
```

### 3. File-backed `credential_injector` (projected SA token → `Proxy-Authorization`)

Keep the bearer credential out of the bootstrap config: a small credentials file consumed by Envoy's file-backed secret provider adds `Proxy-Authorization: Bearer <jwt>` to the CONNECT request:

```yaml
# /etc/egress-gate/credentials/egress-gate.yaml (file-backed secret; Envoy
# reloads it when the projected token rotates). The value is the projected
# serviceAccountToken content (audience: agentrunner-egress-gate) prefixed
# with "Bearer "; wire the token file in via your config-management layer or
# an init step that composes it from
# /var/run/secrets/tokens/egress-gate-token.
headers:
  Proxy-Authorization: "Bearer eyJhbGciOi..." # <-- projected token, file-backed
```

`egress-gate` consumes the header as a bearer token (`Proxy-Authorization: Bearer <jwt>`), verifies it via `TokenReview`, then strips it before dialing upstream — nothing downstream ever sees it.

### `strip_any_host_port` interplay (`EGR-00` invariant)

The sidecar's `HttpConnectionManager` **must** keep `strip_any_host_port: true` while `tunneling_config` routes are in play: on `CONNECT api.github.com:443` the `:authority` carries `:443` even though the sidecar listener is on `10000`, so `strip_matching_host_port` will not match allowlisted virtual hosts (see `EGR-00` in [`docs/SECURITY.md`](../../docs/SECURITY.md)). With `strip_any_host_port: true`, pair allowlisted `virtual_hosts` with an explicit `:443`/allowed-port check (`EGR-10a`) and keep the catch-all `domains: ["*"]` → `403 EGRESS_HOST_NOT_ALLOWED` fallback. The `tunneling_config` hop then carries the **original** `CONNECT host:443` target to `egress-gate` over HTTP/2, where `egress-gate` (not the sidecar listener port) defines the tunnel endpoint.

---

## Verification

```sh
just check-egress-gate   # fmt + vet + build + race tests, incl. deploy/ manifest contract tests
```

The contract tests in `internal/manifests/` parse every `deploy/*.yaml` (and the `Dockerfile`) and pin the security invariants: distroless nonroot final stage + `USER 65532:65532`, ClusterRoleBinding grants exactly `system:auth-delegator` (no broader cluster permissions anywhere under `deploy/`), `NetworkPolicy` admits `:8443` only from `app.kubernetes.io/managed-by: agentrunner` pods and default-denies `:9090`, egress except-CIDRs cover all RFC1918 + CGNAT + link-local ranges, DNS is scoped to `kube-system`, and the Deployment hardening fields are present.