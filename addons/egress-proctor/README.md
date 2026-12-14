# Egress Proctor & Decision Point (`addons/egress-proctor`)

Optional dynamic egress policy enforcement add-on for `github-agent-runner` (`spec.agent.egress.mode: dynamic`).

This standalone Go module ships two binaries plus a public Go client:

- **`cmd/proctor`** (`ghcr.io/wrossmorrow/agentrunner-egress-proctor`): Central TLS gRPC (`:8443`, mandatory TokenReview auth) control plane that receives escalation requests, creates/manages `EgressGrant` (`agentrunner.wrossmorrow.org/v1alpha1`) CRs, and serves approval/denial RPCs.
- **`cmd/decision-point`** (`ghcr.io/wrossmorrow/agentrunner-egress-decision-point`): Per-runner Envoy `ext_proc` sidecar over a pod-private Unix domain socket (`/var/run/decision-point/extproc.sock`) that evaluates static allowlists + live `EgressGrant` CRs and returns structured `x-agentrunner-egress-*` denial guidance.
- **`pkg/proctorclient`**: Public Go client for management UIs and CLI callers, lockstep-tagged as `addons/egress-proctor/vX.Y.Z` on release.

## Deployment

Install via the Helm chart in [`charts/agentrunner-egress-proctor`](../../charts/agentrunner-egress-proctor):

```bash
helm upgrade --install agentrunner-egress-proctor \
  oci://ghcr.io/wrossmorrow/charts/agentrunner-egress-proctor \
  --namespace agentrunner-egress \
  --create-namespace \
  --set apiServerCidr=<YOUR_API_SERVER_CIDR> \
  --set 'tlsDistributionNamespaces={actions-runners}'
```

## Development

```bash
just check-egress-proctor
just containerize-egress-proctor
just containerize-egress-decision-point
```
