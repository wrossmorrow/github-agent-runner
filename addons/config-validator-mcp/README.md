# config-validator-mcp

Stateless Streamable HTTP MCP server that exposes config validators
(`envoy --mode validate`, kubeconform, `helm lint`/`helm template`, and
actionlint) as MCP tools. Validator binaries and schemas are baked into the
image so language toolchain containers never need them, and runner pods never
need cluster RBAC.

This is an isolated Go module following the same pattern as
`addons/usage-sink/`: own `go.mod`, `cmd/`, and `internal/` trees. Dependencies
are limited to the standard library plus `sigs.k8s.io/yaml`.

## Tools

| Tool | Arguments | Notes |
| --- | --- | --- |
| `validate_envoy_bootstrap` | `{ yaml }` | Parses YAML, jails `filename:` references to `/etc/ssl/certs`, runs `envoy --mode validate` in an isolated temp dir. |
| `validate_k8s_manifests` | `{ yaml, kubernetes_version?, strict? }` | Multi-document YAML checked with kubeconform against baked core + CRD schemas in `/schemas`. |
| `validate_helm_chart` | `{ files, values_yaml?, kube_version? }` | Strict path validation, then `helm lint` + `helm template --dry-run=client` (never server-side, no dependency updates or post-renderers). |
| `validate_github_workflow` | `{ yaml, filename? }` | Runs actionlint and returns structured line/column findings. |

Validation failures are returned as structured JSON text inside `tools/call`
results (`isError: false`), e.g. `{"valid": false, "errors": [...]}`. Missing
validator binaries report `{"valid": false, "unavailable": true, "error": ...}`.

## MCP transport

- `POST /mcp` — JSON-RPC 2.0 (`initialize` for protocol versions `2025-03-26`
  and `2024-11-05`, `notifications/initialized` → `202 Accepted`, `ping`,
  `tools/list`, `tools/call`).
- `GET /mcp` and `DELETE /mcp` → `405 Method Not Allowed` (stateless spec).
- Optional bearer-token auth on `/mcp` via `CONFIG_VALIDATOR_AUTH_TOKEN` or
  `--auth-token-file` (compatible with `AgenticRunnerMCPServer.spec.authSecretRef`
  semantics used by `pkg/render`).
- Unauthenticated `/healthz` and `/metrics` on `--health-addr` (default `:9090`);
  main listener `--listen-addr` (default `:8080`).

## Guardrails

- 2 MiB request body cap (`http.MaxBytesReader`), `ReadHeaderTimeout: 10s`.
- Subprocess semaphore (`--max-concurrent`, default 8) with busy error on
  acquire timeout.
- Per-invocation timeout (`--validate-timeout`, default 5s).
- Scrubbed subprocess environment: `PATH` and `HOME=<request-tmpdir>` only.

## CRD schemas

`cmd/crd2jsonschema` extracts `spec.versions[].schema.openAPIV3Schema` from
CRD YAML files and writes kubeconform-compatible JSONSchema files named
`{{ .ResourceKind }}_{{ .Group }}_{{ .ResourceAPIVersion }}.json` under
`/schemas` at Docker build time.

## Checks

```sh
just check-config-validator
```

Tests that require `helm` or `actionlint` skip cleanly when the binaries are
absent.