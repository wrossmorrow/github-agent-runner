# egress-gate

Helm chart for the `egress-gate` add-on ([`addons/egress-gate/`](../../addons/egress-gate/)):
the stateless, policy-free TLS **HTTP/2 CONNECT egress gatekeeper** for
agentrunner runner pods (the outer half of the `1B-Gate` architecture in
[`docs/SECURITY.md`](../../docs/SECURITY.md)).

This chart **mirrors** the reference manifests under
[`addons/egress-gate/deploy/`](../../addons/egress-gate/deploy/) and
follows the pattern settled by the sibling
`wrossmorrow/agentrunner-envoyegress` `envoyegress-proctor` chart:
cert-manager PKI chain (`pki.enabled`), hook-job CA distribution into
`tlsDistributionNamespaces`, and a fail-closed `apiServerCidr`
placeholder. `deploy/` remains the operational source of truth until this
chart has proven successful usage (same decision as envoyegress-proctor
#45).

## Prerequisites

1. **cert-manager** installed in the cluster when `pki.enabled=true` (the
   default). The chart then bootstraps the full chain:
   `Issuer/egress-gate-selfsigned` → `Certificate/egress-gate-ca` (CA,
   10y, `rotationPolicy: Never`) → `Issuer/egress-gate-ca-issuer` →
   `Certificate/egress-gate-tls` (serving leaf for `Secret/egress-gate-tls`,
   SANs `<svc>.<ns>.svc` + `.svc.cluster.local`, 90d, renewed at 75d —
   rotated in place via `tls.Config.GetCertificate`, no pod restarts).
   Set `pki.enabled=false` and provide `Secret/egress-gate-tls` out of band
   for cert-manager-free clusters — see the `gen-cert` fallback below.

2. **API server CIDR** — `apiServerCidr` defaults to an unroutable
   placeholder (`192.0.2.1/32`, RFC 5737 TEST-NET-1) that **fails closed**:
   applied unedited the gate cannot reach the Kubernetes API and every
   `TokenReview` fails (deny by absence). Set it to your cluster's
   control-plane/API load-balancer CIDR:

   ```sh
   kubectl get endpoints kubernetes -o wide        # e.g. 10.0.0.4/32, 10.0.0.5/32
   kubectl get svc kubernetes -o jsonpath='{.spec.clusterIP}'
   ```

## Install

```sh
helm install egress-gate ./charts/egress-gate \
  --namespace egress-gate --create-namespace \
  --set image.tag=<pinned-sha-or-release> \
  --set apiServerCidr=<your-api-server-cidr>/32 \
  --set 'tlsDistributionNamespaces={runner-ns-1,runner-ns-2}'
```

With a default install (release name `egress-gate`, namespace
`egress-gate`) the Service is reachable at `egress-gate.egress-gate.svc:8443`.

For each namespace that runs AgenticRunnerDeployment runners, label it as a
gate peer — the NetworkPolicy ingress rule only admits tunnel traffic from
pods in such namespaces:

```sh
kubectl label namespace <runner-namespace> agentrunner.io/egress-gate-peers=true
```

The peer label is configurable via `peerNamespaceLabelKey` /
`peerNamespaceLabelValue` (both required; the render fails when either is
empty, so an unfiltered namespaceSelector can never slip in).

Namespaces listed in `tlsDistributionNamespaces` receive the gate CA as
`ConfigMap/egress-gate-ca` (key `ca.crt`) via a post-install/post-upgrade
hook job (image pinned by `@sha256` digest — the job holds a token that can
read the CA secret and write into runner namespaces). The job requires
`pki.enabled` (it reads `Secret/egress-gate-ca`); with `pki.enabled=false`,
distribute the CA by hand.

## Values

| Key | Default | Description |
| --- | --- | --- |
| `nameOverride` | `egress-gate` | Base resource name (mirrors deploy/ manifests). |
| `image.repository` | `ghcr.io/wrossmorrow/agentrunner-egress-gate` | Gate image. |
| `image.tag` | `latest` | **Pin before production** (versioned tag or digest; `just containerize-egress-gate tag=<tag>`). |
| `image.pullPolicy` | `IfNotPresent` | |
| `replicas` | `2` | |
| `resources` | 50m/64Mi → 500m/128Mi | Container resource bounds. |
| `audience` | `agentrunner-egress-gate` | `--audience`: expected projected-token audience for TokenReview auth. `""` omits the flag (binary default). |
| `allowedPorts` | `443` | `--allowed-ports`: comma-separated allowed target ports. `""` omits the flag. |
| `listenAddr` | `:8443` | `--listen-addr`: TLS CONNECT listen address. `""` omits the flag. |
| `healthAddr` | `:9090` | `--health-addr`: health/metrics address. `""` omits the flag. |
| `allowedNamespaces` | `""` | `--allowed-namespaces`: comma-separated namespaces whose tokens the gate admits for TokenReview auth. `""` = any namespace (binary default); omits the flag. |
| `peerNamespaceLabelKey` | `agentrunner.io/egress-gate-peers` | Namespace label key admitting :8443 peers. Required — the render fails when empty. |
| `peerNamespaceLabelValue` | `"true"` | Namespace label value paired with `peerNamespaceLabelKey`. Required. |
| `extraIngressPeers` | `[]` | Additional `from:` peers on the same :8443 rule for shared non-ARC consumers (see "Sharing the gate" below). Each entry needs `podSelector` + `namespaceSelector` label maps, both non-empty (the render fails closed otherwise). |
| `dnsAllowCidrs` | `[169.254.20.10/32]` | Cluster DNS CIDRs allowed on UDP+TCP 53 alongside the kube-system namespaceSelector. Default covers GKE NodeLocal DNSCache (matches `gkeNodeLocalDNSCacheCIDR` in `pkg/render`); empty = kube-system pods only. |
| `apiServerCidr` | `192.0.2.1/32` | **Set this** — fail-closed placeholder until edited (see prerequisites). |
| `apiServerPorts` | `[6443, 443]` | kube-apiserver ports for the egress rule (the gate's TokenReview client may hit either). |
| `tlsDistributionNamespaces` | `[]` | Namespaces receiving the CA ConfigMap via the post-install hook job. Empty = distribute manually. |
| `caConfigMapName` | `egress-gate-ca` | Name of the CA ConfigMap (key `ca.crt`) consumed by the controller's `egressGateCAConfigMap` / `--egress-gate-ca-configmap`. |
| `podAnnotations` / `nodeSelector` / `tolerations` | `{}` / `{}` / `[]` | Pod template passthroughs. |
| `pki.enabled` | `true` | cert-manager bootstrap chain (requires cert-manager cluster-side). `false` = provide `Secret/egress-gate-tls` yourself. |
| `caDistribution.image` | `dtzar/helm-kubectl:3.17` + pinned digest | Image for the CA-distribution hook job. Pinned **by @sha256 digest** (the job holds a CA-key-read token); the digest is required — the render fails without it. |
| `caDistribution.readyRetries` | `60` | Retries (5s apart) waiting for `Secret/egress-gate-ca` to be issued (hook Job has `backoffLimit: 0`; the in-container loop owns the wait budget). |

## Integration with the controller

Point the `agentrunner-controller` chart at the gate (five values, matching
the flags in [`docs/ONBOARDING.md`](../../docs/ONBOARDING.md) §6b):

```yaml
controller:
  egressGateAddress: egress-gate.egress-gate.svc:8443
  egressGateNamespace: egress-gate
  egressGateCAConfigMap: egress-gate-ca   # == caConfigMapName above
  egressGateAudience: agentrunner-egress-gate
  egressGateDnsServers:
    - 169.254.20.10   # cluster DNS IPs pinned as dnsConfig.nameservers
    - 10.96.0.10      # on gated pods (required — dnsPolicy: None)
```

## Sharing the gate with non-ARC consumers

The `:8443` ingress rule defaults to ARC runner pods only
(`app.kubernetes.io/managed-by: agentrunner` in namespaces labeled
`agentrunner.io/egress-gate-peers=true`). To share the gate with other
consumers — e.g. interactive-sessions sandboxes
(`app.kubernetes.io/component: sandbox`) — admit them via values instead of
out-of-band NetworkPolicy patches:

```yaml
# values.yaml
extraIngressPeers:
  - podSelector:
      app.kubernetes.io/component: sandbox
    namespaceSelector:
      kubernetes.io/metadata.name: interactive-sessions
allowedNamespaces: interactive-sessions,arc-runners
```

- `extraIngressPeers` entries render as additional `from:` peers on the
  same single `:8443` ingress rule (each needs both a `podSelector` and a
  `namespaceSelector` label map, both non-empty — an empty map would match
  all pods/all namespaces, so the render fails closed).
- `allowedNamespaces` wires the binary's `--allowed-namespaces` /
  `EGRESS_GATE_ALLOWED_NAMESPACES` flag: app-level TokenReview namespace
  gating, independent of the NetworkPolicy. `""` (default) admits any
  namespace.

## `gen-cert` fallback (`pki.enabled: false`)

For clusters without cert-manager, mint a self-signed CA + server cert with
the built-in subcommand and create the Secret the Deployment mounts at
`/etc/egress-gate/certs` (see the
[add-on README](../../addons/egress-gate/README.md) for the full flow):

```sh
cd addons/egress-gate
go run ./cmd/egress-gate gen-cert \
    --out-dir certs \
    --san egress-gate.egress-gate.svc \
    --days 365
kubectl -n egress-gate create secret generic egress-gate-tls \
    --from-file=ca.crt=certs/ca.crt \
    --from-file=tls.crt=certs/tls.crt \
    --from-file=tls.key=certs/tls.key
```

CA distribution must then be manual: publish `certs/ca.crt` as key `ca.crt`
in a ConfigMap (`egress-gate-ca` by default) in every runner namespace
(`docs/ONBOARDING.md` §6b), and re-run `gen-cert` + recreate the Secret +
`kubectl -n egress-gate rollout restart deploy/egress-gate` before the
365-day cert expires (the `gen-cert` path has no in-cluster renewer).

## Verifying locally

```sh
helm lint charts/egress-gate
helm template egress-gate charts/egress-gate --namespace egress-gate
```