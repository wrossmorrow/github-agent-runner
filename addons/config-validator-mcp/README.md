# config-validator-mcp

Stateless Streamable HTTP MCP server that exposes config validators
(`envoy --mode validate`, kubeconform, `helm lint`/`helm template`, and
actionlint) as MCP tools. Validator binaries and schemas are baked into the
image so language toolchain containers never need them, and runner pods never
need cluster RBAC.

This is an isolated Go module following the same pattern as
`addons/usage-sink/`: own `go.mod`, `cmd/`, and `internal/` trees. Dependencies
are limited to the standard library plus `sigs.k8s.io/yaml` and
`gopkg.in/yaml.v3`.

## Tools

| Tool | Arguments | Notes |
| --- | --- | --- |
| `validate_envoy_bootstrap` | `{ yaml, version? }` | Parses YAML, jails `filename:` references (filename-only; other path-typed bootstrap keys are not constrained) to `/etc/ssl/certs`, runs `envoy --mode validate` in an isolated temp dir. The optional `version` (e.g. `"1.38"`) selects a baked versioned binary (`envoy-<version>` in the envoy bin dir); without it, the default (newest) binary is used. An unknown version returns a structured error listing the available versions. |
| `validate_k8s_manifests` | `{ yaml, kubernetes_version?, strict? }` | Multi-document YAML checked with kubeconform against baked core + CRD schemas in `/schemas`. |
| `validate_helm_chart` | `{ files, values_yaml?, kube_version? }` | Strict path validation, then `helm lint` + `helm template --dry-run=client` (never server-side, no dependency updates or post-renderers). |
| `validate_github_workflow` | `{ yaml, filename? }` | Runs actionlint and returns structured line/column findings. |

Validation failures are returned as structured JSON text inside `tools/call`
results (`isError: false`), e.g. `{"valid": false, "errors": [...]}`. When a
validator binary is missing, every tool reports `"unavailable": true`
alongside its result (`validate_k8s_manifests`/`validate_envoy_bootstrap`
via `error`, `validate_helm_chart` via per-stage `lint.error` /
`render.error`, `validate_github_workflow` via `errors`), so a missing
binary is always distinguishable from a genuine validation failure.

### Multiple baked Envoy versions

The image bakes several pinned Envoy binaries covering the actively-supported
window (e.g. `envoy-1.40`, `envoy-1.38`, `envoy-1.37`; `/usr/local/bin/envoy`
is the default = newest) so teams on an older-but-supported line can validate
against the semantics their runtime actually has. Each extra binary costs
roughly **~100 MB of image size**, so prune the oldest line as it approaches
EOL (bump the pins in the `Dockerfile`). The lookup dir is configurable via
`CONFIG_VALIDATOR_ENVOY_BIN_DIR` (default `/usr/local/bin`); setting the
`ENVOY_BIN` override forces every validation onto that binary regardless of
the `version` input.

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
CRD YAML files and writes kubeconform-compatible **JSON** JSONSchema files
named `{{ .ResourceKind }}_{{ .Group }}_{{ .ResourceAPIVersion }}.json` under
`/schemas` at Docker build time. Per kubeconform's template data the kind is
lowercased and the version is the API version alone, e.g.
`agenticrunnerdeployment_agentrunner.wrossmorrow.org_v1alpha1.json`. A
matching `-schema-location` template is passed to kubeconform at validation
time.

Core Kubernetes resources validate against the kubernetes-json-schema
standalone trees baked under `/schemas/core/<vX.Y.Z>-standalone[-strict]/`
(pinned to `K8S_SCHEMA_VERSION` in the Dockerfile; `CONFIG_VALIDATOR_K8S_VERSION`
defaults to the same pin). Passing a `kubernetes_version` outside the baked
pin yields kubeconform's "could not find schema" error, since the image is
air-gapped.

Only the `AgenticRunner*` CRDs shipped in `config/crd/*.yaml` are baked in.
ARC CRDs (`AutoscalingRunnerSet`, `EgressGrant`, ...) are not in this repo;
if you need them validated, mount or bake their schemas as optional external
build inputs (extra `*.yaml` passed to `crd2jsonschema` alongside the repo
CRDs).

## Flags and environment variables

| Flag / env var | Default | Description |
| --- | --- | --- |
| `--listen-addr` | `:8080` | Streamable HTTP MCP listener (`POST /mcp`). |
| `--health-addr` | `:9090` | Unauthenticated `/healthz` + Prometheus `/metrics` listener. |
| `--max-concurrent` | `8` | Subprocess semaphore: max concurrent validator invocations. |
| `--validate-timeout` | `5s` | Per-invocation validator timeout. |
| `CONFIG_VALIDATOR_AUTH_TOKEN` | unset | Optional bearer token required on `/mcp`; unset disables auth. |
| `--auth-token-file` | unset | Read the bearer token from this file; `CONFIG_VALIDATOR_AUTH_TOKEN` takes precedence when both are set. |
| `CONFIG_VALIDATOR_ENVOY_BIN_DIR` | `/usr/local/bin` | Directory holding the baked versioned envoy binaries (`envoy-<version>`) backing the optional `version` input. |
| `ENVOY_BIN` | unset | Force all envoy validations onto this binary (PATH or absolute path); overrides `version` selection when set. |

## Air-gap security model

The add-on is designed to run as a **shared in-cluster service with zero
privileges**:

- **Zero outbound network.** The hardened `NetworkPolicy`
  (`deploy/networkpolicy.yaml`) declares `policyTypes: [Ingress, Egress]`
  with `egress: []` — strictly zero egress. Ingress on `:8080` is admitted
  only from runner pods labeled `app.kubernetes.io/managed-by: agentrunner`
  (the label `pkg/render` stamps on runner pods).
- **Zero Secrets by default.** No RBAC, no ServiceAccount token
  (`automountServiceAccountToken: false`); the optional bearer token on
  `/mcp` (`CONFIG_VALIDATOR_AUTH_TOKEN` / `--auth-token-file`, wired to
  agents via `AgenticRunnerMCPServer.spec.authSecretRef`) is the only
  Secret-aware path and is off by default.
- **Read-only root filesystem.** The Deployment sets
  `readOnlyRootFilesystem: true`, drops all capabilities, runs as
  `65532:65532` with `RuntimeDefault` seccomp, and mounts a 64Mi `emptyDir`
  at `/tmp` for subprocess temp dirs.
- **Everything baked in.** Validator binaries and schemas are pinned into
  the image at build time; nothing is fetched at runtime.

## Deploy

```sh
just containerize-config-validator tag=vX.Y.Z   # build context = repo root
docker push ghcr.io/wrossmorrow/agentrunner-config-validator-mcp:vX.Y.Z
kubectl create namespace config-validator-mcp
kubectl apply -f addons/config-validator-mcp/deploy/deployment.yaml \
             -f addons/config-validator-mcp/deploy/service.yaml \
             -f addons/config-validator-mcp/deploy/networkpolicy.yaml
# Wire agents to it (adjust the namespace / runner namespace labels noted
# inside the manifests):
kubectl apply -f addons/config-validator-mcp/deploy/mcpserver.yaml
```

Reference manifests live in `deploy/` and are locked in by the contract
tests in `internal/deploytest` (run by `just check-config-validator`):
security-critical fields (`automountServiceAccountToken: false`,
`runAsNonRoot: true`, `runAsUser: 65532`, `readOnlyRootFilesystem: true`,
`drop: [ALL]`, `seccompProfile: RuntimeDefault`, `egress: []`, the
`managed-by: agentrunner` ingress selector) and the Dockerfile runtime base
are asserted there, so drift fails CI rather than production.

### Runtime base constraint (glibc + libstdc++)

The runtime stage **must not** be a static-only base (`distroless/static`,
`scratch`, ...). The Go server alone would run there, but the baked `envoy`
binary is C++ and dynamically linked against glibc (`ld-linux-x86-64.so.2`)
plus `libstdc++`/`libgcc_s`; copying it into a static base fails at container
boot with `exec /usr/local/bin/envoy: no such file or directory` (the file
exists — the dynamic linker does not). The Dockerfile therefore uses
`debian:bookworm-slim` + `libstdc++6` (mirroring `addons/usage-sink`);
`gcr.io/distroless/cc-debian12:nonroot` is an acceptable alternative. A
`RUN envoy --version` smoke check in the runtime stage makes a wrong base
fail at build time, and the contract test re-asserts the base. Do not
"slim down" the base without keeping glibc + libstdc++ available.

## CI

The add-on image is built and published by
`.github/workflows/images-addons.yml`: pushes to `main` and `v*.*.*` tags,
PR builds when `addons/config-validator-mcp/**` or `config/crd/**` change,
and manual `workflow_dispatch` runs with an `addon`/`push` selector.
Local builds remain available on-demand via
`just containerize-config-validator`.

## Checks

```sh
just check-config-validator
```

In CI, this target runs in the dedicated `config-validator-mcp` job in
`.github/workflows/ci.yml` (triggered by changes to
`addons/config-validator-mcp/`, `config/crd/`, `justfile`, or that
workflow); the add-on check is intentionally run separately from
`just check` rather than folded into it. Tests that require `helm` or
`actionlint` skip cleanly when the binaries are absent;
the `internal/deploytest` contract tests parse `deploy/*.yaml` and the
Dockerfile without needing docker.