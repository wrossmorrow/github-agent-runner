# usage-sink

Helm chart for the optional `usage-sink` add-on
([`addons/usage-sink/`](../../addons/usage-sink/)): the out-of-band **Envoy
ALS telemetry collector** that receives Envoy gRPC
`envoy.service.accesslog.v3.AccessLogService` (`StreamAccessLogs`) batches,
parses token usage, latencies, and `agentrunner` session/GitHub attribution
headers, and emits structured records to stdout JSONL and/or local DuckDB
with optional periodic flush to **MotherDuck**.

Unlike the sibling `egress-gate` chart, there is **no
`addons/usage-sink/deploy/`** directory — this chart is the first real
packaging of the add-on, so the defaults codify the wiring documented in the
[add-on README](../../addons/usage-sink/README.md). The chart ships:

- a hardened **Deployment** (nonroot, `readOnlyRootFilesystem: true`, ALL
  capabilities dropped, `RuntimeDefault` seccomp, `emptyDir` on `/tmp`
  backing `USAGE_SINK_DUCKDB_PATH`),
- a **Service** exposing only the `grpc-als` port (`:50051`) with
  `appProtocol: kubernetes.io/h2c` (required for Envoy Gateway ALS
  `backendRefs`),
- an **Ingress-only NetworkPolicy** admitting Envoy proxy pods from the
  configured gateway namespace, and
- **zero standing RBAC**: no ServiceAccount/Role/RoleBinding of any kind,
  `automountServiceAccountToken: false`. The sink talks to MotherDuck
  directly, never the Kubernetes API.

## Prerequisites

1. **Envoy Gateway + Envoy AI Gateway** running in the namespace set by
   `gateway.namespace` (default `ai-gateway`, matching the add-on README
   samples). Install the sink in that same namespace so ALS `backendRefs`
   resolve in-namespace:

   ```sh
   helm install usage-sink ./charts/usage-sink --namespace ai-gateway
   ```

2. **MotherDuck (optional)** — for MotherDuck flush, create the token
   Secret out of band and reference it (the token is never rendered inline
   in values):

   ```sh
   kubectl -n ai-gateway create secret generic md-token \
       --from-literal=token=<motherduck-service-token>
   ```

   then set `motherduck.existingSecret=md-token`,
   `motherduck.database=<db-name>` (`[A-Za-z0-9_-]+`, validated at render
   time), and `mode=duckdb` or `mode=both` (with `mode=stdout` the render
   fails: the token and database would be silently ignored). `database`
   and `existingSecret` are paired: setting one without the other also
   fails the render, since the token alone never enables MotherDuck.

## Install

```sh
helm install usage-sink ./charts/usage-sink \
  --namespace ai-gateway \
  --set mode=duckdb \
  --set motherduck.database=<db-name> \
  --set motherduck.existingSecret=md-token
```

Default render (no MotherDuck): stdout JSONL posture, DuckDB buffer path
`/tmp/usage.duckdb` on the emptyDir, no `MOTHERDUCK_*` env at all.

## Values

| Key | Default | Description |
| --- | --- | --- |
| `nameOverride` | `usage-sink` | Base resource name. |
| `image.repository` | `ghcr.io/wrossmorrow/agentrunner-usage-sink` | Sink image. |
| `image.tag` | `latest` | **Pin before production** (versioned tag or digest; `just containerize-usage-sink tag=<tag>`). |
| `image.pullPolicy` | `IfNotPresent` | |
| `replicas` | `1` | |
| `resources` | 50m/64Mi → 500m/256Mi | Container resource bounds. |
| `alsPort` | `50051` | gRPC h2c ALS listen port (`USAGE_SINK_GRPC_ADDR`, binary default `:50051`). |
| `healthPort` | `9090` | `/healthz` + `/metrics` port (`USAGE_SINK_HTTP_ADDR`, binary default `:9090`). |
| `mode` | `stdout` | `stdout` \| `duckdb` \| `both` (`USAGE_SINK_MODE`); validated at render time. Set `duckdb`/`both` to enable MotherDuck flush. |
| `duckdbPath` | `/tmp/usage.duckdb` | DuckDB buffer path (`USAGE_SINK_DUCKDB_PATH`); lives on the `/tmp` emptyDir. |
| `flushInterval` | `60s` | MotherDuck flush interval (`USAGE_SINK_FLUSH_INTERVAL`). |
| `onlyAIGateway` | `true` | Drop logs lacking `io.envoy.ai_gateway` metadata (`USAGE_SINK_ONLY_AI_GATEWAY`). |
| `tmpSizeLimit` | `1Gi` | `sizeLimit` for the `/tmp` emptyDir (size for your DuckDB buffer between flushes). `""` omits it. |
| `motherduck.database` | `""` | MotherDuck database name (`MOTHERDUCK_DATABASE`); must match `[A-Za-z0-9_-]+` (render fails otherwise). `""` omits the env. |
| `motherduck.existingSecret` | `""` | Existing Secret holding the service token (`MOTHERDUCK_TOKEN` via `secretKeyRef`). **Never inline the token.** `""` omits the env. |
| `motherduck.existingSecretKey` | `token` | Key within `motherduck.existingSecret`. |
| `gateway.namespace` | `ai-gateway` | Namespace running the Envoy Gateway; the NetworkPolicy admits its proxy pods (label `gateway.envoyproxy.io/owning-gateway-namespace`) on `:50051`. |
| `podAnnotations` / `nodeSelector` / `tolerations` | `{}` / `{}` / `[]` | Pod template passthroughs. |

## Envoy Gateway wiring (integration contract)

### 1. `EnvoyProxy` access-log sink (ALS)

Point the `EnvoyProxy` telemetry at the chart's Service. Ensure
`http.requestHeaders` carries the full `agentrunner` attribution list so
Envoy forwards the headers on `HTTPAccessLogEntry` (snippet from the add-on
README):

```yaml
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: EnvoyProxy
metadata:
  name: agent-router-proxy
  namespace: ai-gateway
spec:
  telemetry:
    accessLog:
      settings:
        - sinks:
            - type: ALS
              als:
                backendRefs:
                  - name: usage-sink
                    port: 50051
                type: HTTP
                http:
                  requestHeaders:
                    - x-session-id
                    - x-session-kind
                    - x-session-name
                    - x-github-repo
                    - x-github-pr
                    - x-github-run-id
                    - x-client-id
                    - x-ai-eg-model
```

The Service port must carry `appProtocol: kubernetes.io/h2c` (this chart
sets it) — Envoy Gateway requires it for h2c ALS backends.

### 2. `AIGatewayRoute` dynamic metadata (`llmRequestCosts`)

Token usage is only parsed when the route maps the LLM token metadata keys
(snippet from the add-on README):

```yaml
spec:
  llmRequestCosts:
    - metadataKey: llm_input_token
      type: InputToken
    - metadataKey: llm_cached_input_token
      type: CachedInputToken
    - metadataKey: llm_cache_creation_input_token
      type: CacheCreationInputToken
    - metadataKey: llm_output_token
      type: OutputToken
    - metadataKey: llm_reasoning_token
      type: ReasoningToken
    - metadataKey: llm_total_token
      type: TotalToken
```

### 3. Runner-namespace prerequisite

The Envoy Gateway must live in the namespace set by `gateway.namespace`
(default `ai-gateway`) — the NetworkPolicy only admits proxy pods bearing
`gateway.envoyproxy.io/owning-gateway-namespace: <gateway.namespace>` (plus
a matching `namespaceSelector` so the rule holds cross-namespace). Runner
namespaces need no opt-in label: attribution flows through the
`agentrunner` HTTP headers on AI Gateway traffic, not the NetworkPolicy.

## NetworkPolicy posture (decided, guarded in tests)

- **Ingress**: `:50051` only, from Envoy proxy pods in `gateway.namespace`.
  `:9090` stays default-denied and is not advertised on the Service (scrape
  `/metrics` via port-forward, or add the port to the Service/policy if
  your Prometheus setup needs it).
- **Egress**: deliberately **unrestricted** (`policyTypes: [Ingress]`
  only, per the add-on README sample) — MotherDuck flush needs egress to
  `api.motherduck.com`, and the policy is not coupled to that endpoint.
  Clusters that require default-deny egress should add their own egress
  rules alongside this policy.

## Verifying locally

```sh
helm lint charts/usage-sink
helm template usage-sink charts/usage-sink --namespace ai-gateway
helm template usage-sink charts/usage-sink --namespace ai-gateway \
    --set motherduck.existingSecret=md-token --set motherduck.database=mydb --set mode=duckdb
go test -count=1 ./charts/usage-sink/
```