# agentrunner-mcp-gateway Helm chart

Installs the in-cluster MCP gateway (`addons/mcp-gateway/cmd/mcp-gateway`):
all runner MCP traffic routes through the gateway, which authenticates
callers via projected ServiceAccount tokens (TokenReview, audience
`agentrunner-mcp-gateway`) and enforces per-tool ACLs plus dynamic
ToolGrant escalation (`agentrunner.wrossmorrow.org/v1alpha1`).

Mirrors the deployment conventions of `charts/agentrunner-egress-proctor`
(issue #386): `image.tag` falls back to `Chart.AppVersion`, non-root 65532
with `readOnlyRootFilesystem` and all capabilities dropped,
`automountServiceAccountToken: false` + `enableServiceLinks: false` with a
projected kube-api-token trio, and a fail-closed NetworkPolicy (no
default-allow ingress or egress).

## Fail-closed defaults you must set before install

- **`apiServerCidr`** defaults to the unroutable placeholder
  `192.0.2.1/32` (RFC 5737 TEST-NET-1): applied unedited, the gateway
  cannot reach the Kubernetes API at all. Set it to your cluster's actual
  control-plane/API load-balancer CIDR.
- **`configMap.upstreams`** defaults to an inert `.invalid` placeholder
  (the gateway config loader requires at least one upstream) and
  `configMap.acl` defaults to empty (no caller can be granted tools).
  Replace both with your real upstream servers and ACL rules — or point
  `existingConfigMap` at an out-of-band ConfigMap carrying key
  `config.yaml`. An empty inline upstream list fails the render.
- **`mcpIngress`** ships no ingress rule at all when no peers are
  configured (deny-all ingress). Set `mcpIngress.namespaces` (and/or
  `namespaceSelector`, `podSelector`, `ipBlockCidrs`) to your caller
  namespaces/pods. Wildcard CIDRs (`0.0.0.0/0`, `::/0`, …) fail the render.
- **`upstreamEgress`** ships no upstream egress rule unless
  `upstreamEgress.cidrs` / `upstreamEgress.namespaces` are configured.

## TLS on the :8443 listener

The gateway serves plaintext HTTP on `:8443` unless `tls.secretName` is
set, and every caller authenticates with a projected ServiceAccount bearer
token that would cross the wire in the clear (replayable until expiry).
**Production installs should set `tls.secretName`** (e.g. a
`kubectl create secret tls` Secret); the chart then mounts it read-only at
`/etc/mcp-gateway/tls` and passes `--tls-cert`/`--tls-key` (keys normalized
to `tls.crt`/`tls.key`, configurable via `tls.certKey`/`tls.keyKey`). The
alternative is a service-mesh sidecar or terminating proxy that ends TLS
in-cluster — NetworkPolicy scopes who may CONNECT, not who can observe the
wire. The plaintext default exists for in-cluster development and meshed
topologies where the operator owns the transport-security model.

## Configuration changes and rollout

The gateway loads `config.yaml` once at startup. With the inline
`configMap`, the Deployment carries a `checksum/config` pod annotation
(sha256 of the rendered ConfigMap), so `helm upgrade` with config changes
rolls the pods automatically. With `existingConfigMap` the contents are
out-of-band and cannot be hashed: after changing them, run
`kubectl rollout restart deployment/<gateway>` manually.

## Upstream credentials

Upstream authFiles live in Secrets listed under `upstreamSecretsMounts`;
each Secret is mounted read-only under `/etc/mcp-gateway/secrets/<name>`
and referenced from the config as `authFile: /etc/mcp-gateway/secrets/<name>/key`.
The gateway re-reads each authFile on every use, so rotated projections
apply without pod restarts. Each entry must be a DNS label
(`[a-z0-9]([-a-z0-9]*[a-z0-9])?`, no dots) because it is used verbatim in a
Kubernetes volume name; entries violating this fail the render.

## Optional approver role

`serviceAccount.approver: true` renders an additional **unbound**
ClusterRole (`get/list/update/patch` on `toolgrants` — the verbs that flip
a pending grant's state). The chart never binds it; bind it to approver
identities explicitly.

## CRDs

`crds/toolgrants.yaml` is a byte-identical copy of `config/crd/toolgrants.yaml`
(keep in sync via `just sync-chart-crds`; the structural test fails on
drift). Upgrade CRDs across minor versions with:

```bash
helm show crds agentrunner-mcp-gateway | kubectl apply --server-side -f -
```

## Tests

```bash
go test ./... -count=1   # structural tests; helm render tests skip when helm is off PATH
```