# `egress-sink` Reference Add-on

Optional reference **Envoy ALS egress audit collector** for the in-pod egress Envoy sidecars wired by [`pkg/render`](../../pkg/render) (issue #324, `docs/notes/future-addons.md` §3.4). Receives Envoy gRPC `envoy.service.accesslog.v3.AccessLogService` (`StreamAccessLogs`) batches on `:50051` (h2c) and lands one structured JSON record per outbound CONNECT/HTTP log entry on stdout JSONL — authority, response code/flags, byte counts, duration, upstream host, the decision-point `egress` metadata namespace, and per-deployment attribution from the stream's `node.id`/`node.metadata` — for security auditing and allowlist tuning. Prometheus counters (per record type, stream open/close, skipped/malformed entries) on `:9090/metrics`.

**Deploy manifests:** unlike `egress-gate`, this add-on ships no `deploy/` manifest set — like `usage-sink`, the operator-facing packaging is the [`charts/egress-sink/`](../../charts/egress-sink/) Helm chart (hardened Deployment, h2c Service, Ingress-only NetworkPolicy). The `Service` example above — with `appProtocol: kubernetes.io/h2c` — is the whole wire contract; the chart renders it. The `images-addons.yml` CI image-build job for this image is in place (added in PR #341) and publishes multi-arch builds to GHCR; build locally with `just containerize-egress-sink tag=<tag>` for development.

It lives in its own Go module (`addons/egress-sink/go.mod`) so Envoy protobuf dependencies never touch the core pure-Go `agentrunner` module — and, unlike [`addons/usage-sink`](../usage-sink/README.md), it is **CGO-free** (`CGO_ENABLED=0`/pure-Go, modeled on `addons/egress-gate`): the v1 sink is stdout JSONL only, so it builds into a trivial `gcr.io/distroless/static-debian12:nonroot` image.

---

## Configuration

Every flag has an `EGRESS_SINK_*` environment fallback; explicit flags win.

| Variable | Default | Description |
| :--- | :--- | :--- |
| `EGRESS_SINK_GRPC_ADDR` | `:50051` | gRPC h2c listen address for Envoy ALS (`StreamAccessLogs`) |
| `EGRESS_SINK_HTTP_ADDR` | `:9090` | HTTP listen address serving `/healthz` and Prometheus `/metrics` |

### Metrics

| Metric | Type | Labels | Meaning |
| :--- | :--- | :--- | :--- |
| `egress_sink_records_total` | counter | `record_type` (`http`) | Audit records landed |
| `egress_sink_records_skipped_total` | counter | `reason` (`malformed`) | Log entries counted and skipped |
| `egress_sink_streams_opened_total` | counter | — | `StreamAccessLogs` streams opened |
| `egress_sink_streams_closed_total` | counter | — | `StreamAccessLogs` streams closed |
| `egress_sink_write_errors_total` | counter | — | Errors writing records to the sink |

---

## Envoy-side contract

The controller renders the Envoy side when `Options.EgressSinkAddress` (`--egress-sink-address`, Helm `controller.egressSinkAddress`) is set — see `injectEgressSink` in [`pkg/render/envoy_egress_sink.go`](../../pkg/render/envoy_egress_sink.go). The contract this receiver implements:

1. **h2c gRPC on `:50051`.** The rendered `egress_sink` cluster is `STRICT_DNS` with `explicit_http_config.http2_protocol_options` and **no** transport socket. A Kubernetes `Service` fronting the sink must therefore declare the gRPC port with `appProtocol: kubernetes.io/h2c`:

   ```yaml
   apiVersion: v1
   kind: Service
   metadata:
     name: egress-sink
     namespace: egress-sink
   spec:
     selector:
       app: egress-sink
     ports:
       - name: grpc-als
         port: 50051
         targetPort: 50051
         appProtocol: kubernetes.io/h2c
       - name: metrics
         port: 9090
         targetPort: 9090
   ```

2. **`HttpGrpcAccessLogConfig` (structured protobufs, not JSON).** Each HCM in the rendered bootstrap gets an `envoy.access_loggers.http_grpc` access_log entry (log name `agentrunner-egress-sink`, cluster `egress_sink`) *alongside* the stdout JSON entry. Envoy therefore streams `HTTPAccessLogEntry` protobufs; this receiver parses `common_properties` (timestamp, response flags, duration, upstream host, `metadata`), request fields (method, authority, `:path`, request id, body bytes), and response fields (code, body bytes) natively — no `json_format` is configured or needed. CONNECT tunnels arrive with method `CONNECT` and an **empty `:path`** (the authority carries the CONNECT target); those are ordinary records.

3. **`egress` decision metadata.** In dynamic mode the decision point's caller-identity metadata arrives in `common_properties.metadata.filter_metadata["egress"]` (the ALS-path carrier for `%DYNAMIC_METADATA(egress)%`) and is surfaced verbatim on the record's `egress` field. The namespace is optional (static mode never runs the decision point): entries missing it parse cleanly with `egress` absent.

4. **Message-typed flags.** The bool-only response-flag reflection also surfaces the message-typed `unauthorized_details` flag explicitly: reason `EXTERNAL_SERVICE` (set by ext_authz on the dynamic-mode egress denial path) serializes as `unauthorized_external_service`, any other reason as `unauthorized_details`.

5. **Per-deployment attribution.** The rendered bootstrap node carries `node.id = "<ns>.<deployment-name>"`, `node.cluster = "agentrunner-egress"`, and `node.metadata = {namespace, deployment}`; Envoy sends it on the first `StreamAccessLogs` message and this receiver stamps it (`node_id`, `node_cluster`, `node_metadata`) on **every** record. **Limitation:** because the bootstrap comes from a per-deployment ConfigMap, this is *per-deployment* attribution, not per-pod — tamper-proof per-pod attribution is the [`egress-gate`](../egress-gate/README.md)'s job.

6. **Fail-open.** Envoy drops ALS logs when the sink is unreachable — egress is never blocked by sink health. Restrict ingress to Envoy pods and keep the receiver stateless (`readOnlyRootFilesystem: true` needs no exception: the v1 sink writes only to stdout).

---

## Future work

Local DuckDB / MotherDuck flush is deliberately deferred (the [`usage-sink`](../usage-sink/README.md) escape hatch pattern): wiring `go-duckdb` back in would reintroduce CGO into this otherwise pure-Go add-on. The `internal/sink.Sink` interface is the seam — a DuckDB sink implementation lands there without touching the ALS receiver. TCP egress (`TCPAccessLogEntry` batches) and joining egress events with `usage-sink` token records / `session-hub` sessions by `{github_repo, pod, timestamp}` remain future work too.

---

## Local Development & Image Build

```bash
just check-egress-sink              # gofmt, go vet, go build, go test -race -shuffle=on
just containerize-egress-sink dev   # build ghcr.io/wrossmorrow/agentrunner-egress-sink:dev

docker run --rm --read-only -p 9090:9090 -p 50051:50051 \
  ghcr.io/wrossmorrow/agentrunner-egress-sink:dev
curl -fsS http://127.0.0.1:9090/healthz
```