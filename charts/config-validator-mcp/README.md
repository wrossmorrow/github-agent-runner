# config-validator-mcp

Helm chart for the `config-validator-mcp` add-on
([`addons/config-validator-mcp/`](../../addons/config-validator-mcp/)): the
stateless, **air-gapped** Streamable HTTP MCP server that exposes config
validators (`envoy --mode validate`, kubeconform, `helm lint`/`helm
template`, actionlint) to agentrunner runner pods. Validator binaries and
schemas are baked into the image, and the pod runs with zero privileges
(no ServiceAccount token, zero egress, read-only root filesystem).

This chart **mirrors** the reference manifests under
[`addons/config-validator-mcp/deploy/`](../../addons/config-validator-mcp/deploy/)
following the `egress-gate` chart pattern (issue #301): `deploy/` remains
the operational source of truth until this chart has proven successful
usage (same decision as envoyegress-proctor #45).

**Scope: workload only.** The `AgenticRunnerMCPServer` wiring CR
([`deploy/mcpserver.yaml`](../../addons/config-validator-mcp/deploy/mcpserver.yaml))
is deliberately NOT part of this chart — it is per-runner-namespace wiring
consumed by `spec.agent.mcpServerRefs`, so apply it separately in each
runner namespace (see below). There is no cert-manager PKI: `/mcp` is plain
HTTP in-cluster today, matching the deploy manifests and the
`AgenticRunnerMCPServer` example (`http://...:8080/mcp`).

## Install

```sh
helm install config-validator-mcp ./charts/config-validator-mcp \
  --namespace config-validator-mcp --create-namespace \
  --set image.tag=<pinned-sha-or-release>
```

With a default install (release name `config-validator-mcp`, namespace
`config-validator-mcp`) the MCP endpoint is reachable at
`config-validator-mcp.config-validator-mcp.svc:8080/mcp`.

Then label each namespace that runs AgenticRunnerDeployment runners as a
peer — the NetworkPolicy ingress rule only admits traffic from agentrunner-
managed pods in such namespaces:

```sh
kubectl label namespace <runner-namespace> agentrunner.io/config-validator-peers=true
```

(Peer-namespace label key/value are configurable via
`peerNamespaceLabelKey`/`peerNamespaceLabelValue`.)

Finally, wire runners to the service in each runner namespace from
[`deploy/mcpserver.yaml`](../../addons/config-validator-mcp/deploy/mcpserver.yaml)
(edit the URL's namespace component if you installed elsewhere):

```sh
kubectl apply -f addons/config-validator-mcp/deploy/mcpserver.yaml
```

## Values

| Key | Default | Description |
| --- | --- | --- |
| `nameOverride` | `config-validator-mcp` | Base resource name (mirrors deploy/ manifests). |
| `image.repository` | `ghcr.io/wrossmorrow/agentrunner-config-validator-mcp` | Server image. |
| `image.tag` | `latest` | **Pin before production** (versioned tag or digest; `just containerize-config-validator tag=<tag>`). |
| `image.pullPolicy` | `IfNotPresent` | |
| `replicas` | `1` | |
| `resources` | 50m/64Mi → 1/512Mi | Container resource bounds. |
| `listenAddr` | `:8080` | `--listen-addr`: Streamable HTTP MCP listener. `""` omits the flag (binary default applies). The container port, Service `targetPort`, and NetworkPolicy ingress port are **derived from this value** (its `:<port>` suffix), so overriding it keeps the wiring in sync; the Service keeps exposing client-facing `:8080`. A value not ending in `:<port>` fails the render. |
| `healthAddr` | `:9090` | `--health-addr`: `/healthz` + `/metrics` listener (default-denied by the NetworkPolicy; kubelet probes are node-local). `""` omits the flag. The health container port is derived from this value; the probes use the named `health` port, so they follow automatically. |
| `maxConcurrent` | `8` | `--max-concurrent`: subprocess semaphore. `""` omits the flag. |
| `validateTimeout` | `5s` | `--validate-timeout`: per-invocation validator timeout. `""` omits the flag. |
| `envoyBinDir` | `/usr/local/bin` | `CONFIG_VALIDATOR_ENVOY_BIN_DIR`: directory of baked versioned envoy binaries. |
| `envoyBin` | `""` | Optional `ENVOY_BIN` override forcing every envoy validation onto one binary. |
| `peerNamespaceLabelKey` | `agentrunner.io/config-validator-peers` | Namespace label admitting runner pods (NetworkPolicy ingress `namespaceSelector`). Required unless `gatewayIngress` selects the gateway-exclusive shape. |
| `peerNamespaceLabelValue` | `"true"` | Namespace label value. Required unless `gatewayIngress` selects the gateway-exclusive shape. |
| `gatewayIngress.namespaceSelector` | `{}` | Optional: namespace label selector of the mcp-gateway namespace (e.g. `kubernetes.io/metadata.name: mcp-gateway`). With `gatewayIngress.podSelector` both non-empty, :8080 ingress is restricted EXCLUSIVELY to those gateway pods (the default runner-pod peer rule is replaced). Setting only one of the two fails the render; unset (default) = unchanged behavior. |
| `gatewayIngress.podSelector` | `{}` | Optional: pod label selector of the mcp-gateway pods (e.g. `app.kubernetes.io/name: mcp-gateway`). See `gatewayIngress.namespaceSelector`. |
| `authToken.existingSecret` | `""` | **Existing** Secret holding the bearer token for `/mcp` (mounted at `/etc/config-validator-mcp/auth/token`, wired to `--auth-token-file`). The kubelet writes Secret files root:root; the pod's `fsGroup: 65532` plus `defaultMode: 0440` makes the token group-readable by the nonroot container user. Never inline the token in values. `""` = no auth (default). |
| `authToken.key` | `token` | Secret key holding the token (matches `AgenticRunnerMCPServer.spec.authSecretRef` semantics). |
| `podAnnotations` / `nodeSelector` / `tolerations` | `{}` / `{}` / `[]` | Pod template passthroughs. |

## Security posture (hard-coded, guarded by `chart_test.go`)

- `automountServiceAccountToken: false` — no ServiceAccount/Role/RoleBinding
  is rendered at all (the chart ships zero RBAC).
- Nonroot `65532:65532` with `fsGroup: 65532`, `RuntimeDefault` seccomp,
  read-only root filesystem, `capabilities.drop: [ALL]`, no privilege
  escalation. The `fsGroup` pairs with the optional auth-token Secret's
  `defaultMode: 0440`: without it the kubelet-written root-owned 0400 file
  would be unreadable (EACCES) and the binary fails closed.
- `/tmp` is a size-limited (64Mi) `emptyDir` — the only writable path.
- NetworkPolicy: ingress TCP `:8080` only, pairing
  `app.kubernetes.io/managed-by: agentrunner` podSelector with the
  peer-namespace `namespaceSelector`; `egress: []` — strictly zero egress
  (not parameterized; the workload never needs DNS, the API, or the
  internet). With `gatewayIngress` set (both selectors), the ingress rule
  instead admits exclusively the mcp-gateway pods and replaces the default
  runner-pod rule (issue #387); `egress: []` is unchanged either way.

## Verifying locally

```sh
helm lint charts/config-validator-mcp
helm template test-release charts/config-validator-mcp --namespace config-validator-mcp
```