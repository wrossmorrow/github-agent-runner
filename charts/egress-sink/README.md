# egress-sink

Helm chart for the optional `egress-sink` add-on
([`addons/egress-sink/`](../../addons/egress-sink/)): the **Envoy ALS
egress audit collector** that receives
`envoy.service.accesslog.v3.AccessLogService` (`StreamAccessLogs`) batches
from the in-pod egress Envoy sidecars wired by `pkg/render` (issue #324)
and emits one structured JSON record per outbound CONNECT/HTTP entry on
**stdout JSONL**, with Prometheus metrics on `:9090/metrics`.

Like the sibling `usage-sink` chart there is **no
`addons/egress-sink/deploy/`** directory — this chart is the first real
packaging of the add-on, so the defaults codify the wiring documented in
the [add-on README](../../addons/egress-sink/README.md). The chart ships:

- a hardened **Deployment** (nonroot, `readOnlyRootFilesystem: true`, ALL
  capabilities dropped, `RuntimeDefault` seccomp) with **no writable
  volume at all** — the pure-Go stdout JSONL v1 receiver needs none,
- a **Service** exposing the `grpc-als` port (`:50051`) with
  `appProtocol: kubernetes.io/h2c` (Envoy dials h2c, no TLS) plus an
  advertised `metrics` port (`:9090`),
- an **Ingress-only NetworkPolicy** admitting agentrunner runner pods
  (`app.kubernetes.io/managed-by: agentrunner`) from the configured runner
  namespace, and
- **zero standing RBAC**: no ServiceAccount/Role/RoleBinding of any kind,
  `automountServiceAccountToken: false`. The receiver never touches the
  Kubernetes API.

Two wire-contract details make ALS work and are guarded in `chart_test.go`:

1. **`appProtocol: kubernetes.io/h2c`** on the Service gRPC port — the
   rendered `egress_sink` cluster is h2c with no transport socket.
2. **`app.kubernetes.io/name: egress-sink`** on the pod template — the
   core render's runner-pod NetworkPolicy sink egress rule `podSelector`
   matches this exact label (see `pkg/render`); drop it and Envoy's h2c
   dials to the ClusterIP fail closed, silencing the audit trail.

## Prerequisites

1. **Image** — `ghcr.io/wrossmorrow/agentrunner-egress-sink`. Build it
   locally with `just containerize-egress-sink tag=<tag>` (the
   `images-addons.yml` CI image-build wiring is maintainer follow-up —
   see the add-on README). Pin `image.tag` to a versioned tag or digest
   before production use.

2. **Runner wiring** — renders stream ALS records only when the controller
   is configured with `controller.egressSinkAddress` (`--egress-sink-address`);
   install the sink in its own namespace (samples here assume `egress-sink`)
   and set the controller:

   ```sh
   helm install egress-sink ./charts/egress-sink --namespace egress-sink --create-namespace
   ```

## Install

```sh
helm install egress-sink ./charts/egress-sink \
  --namespace egress-sink --create-namespace \
  --set image.tag=<version-or-digest>
```

Then point the controller at it (full walkthrough in
[docs/ONBOARDING.md](../../docs/ONBOARDING.md)):

```sh
helm upgrade agentrunner-controller \
  oci://ghcr.io/wrossmorrow/charts/agentrunner-controller \
  --namespace agentrunner-system \
  --set controller.egressSinkAddress=egress-sink.egress-sink.svc:50051
```

Verify records: run any job, then
`kubectl -n egress-sink logs deploy/egress-sink` — one JSON line per
outbound CONNECT/HTTP entry (kind smoke-test recipe in
[docs/KIND_TESTING.md](../../docs/KIND_TESTING.md)).

## Values

| Key | Default | Description |
| --- | --- | --- |
| `nameOverride` | `egress-sink` | Base resource name. A non-default name also requires re-pointing the core render's netpol `podSelector` (`app.kubernetes.io/name: egress-sink`). |
| `image.repository` | `ghcr.io/wrossmorrow/agentrunner-egress-sink` | Sink image. |
| `image.tag` | `latest` | **Pin before production** (versioned tag or digest; `just containerize-egress-sink tag=<tag>`). |
| `image.pullPolicy` | `IfNotPresent` | |
| `replicas` | `1` | |
| `resources` | 50m/64Mi → 500m/256Mi | Container resource bounds. |
| `alsPort` | `50051` | gRPC h2c ALS listen port (`EGRESS_SINK_GRPC_ADDR`, binary default `:50051`). |
| `healthPort` | `9090` | `/healthz` + `/metrics` port (`EGRESS_SINK_HTTP_ADDR`, binary default `:9090`). |
| `runner.namespace` | `actions-runners` | Namespace running the agentrunner runner pods; the NetworkPolicy admits their in-pod Envoy sidecars (`app.kubernetes.io/managed-by: agentrunner`) on `:50051`. |
| `podAnnotations` / `nodeSelector` / `tolerations` | `{}` / `{}` / `[]` | Pod template passthroughs. |

## NetworkPolicy posture (decided, guarded in tests)

- **Ingress**: `:50051` only, from runner pods in `runner.namespace`.
  `:9090` stays default-denied (node-local kubelet probes are exempted by
  standard CNIs); Prometheus outside the runner namespace needs its own
  ingress rule to scrape the advertised metrics port.
- **Egress**: deliberately **unrestricted** (`policyTypes: [Ingress]`
  only, mirroring the `usage-sink` chart). The v1 receiver sends nothing
  outbound; clusters that require default-deny egress can add an
  `egress: []` override alongside this policy.

## Verifying locally

```sh
helm lint charts/egress-sink
helm template egress-sink charts/egress-sink --namespace egress-sink
go test -count=1 ./charts/egress-sink/
```