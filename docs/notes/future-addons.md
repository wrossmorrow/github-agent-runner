# Design Notes: Candidate Reference Add-Ons (`addons/*`)

> Status: **Exploratory notes** (`addons/usage-sink` shipped; `addons/egress-gate` planned; `addons/egress-sink` **shipped** — in-pod ALS wiring ratified in issue #324, receiver add-on + `charts/egress-sink` chart in issues #325/#326, with the `images-addons.yml` image-build job and `ci.yml` egress-sink/egresswire CI jobs in place (added in PR #341); remaining add-ons exploratory).

## 1. Design Principle: Protocol Contract in Core, Reference Implementation in `addons/`

Core `github-agent-runner` (`api/`, `pkg/`, `cmd/`) stays pure-Go, dependency-light, and vendor-neutral by coupling **only to standard wire protocols** rather than concrete backing services:

- **Core owns the wire contract** (URL/address flags, standard headers, projected Kubernetes `ServiceAccount` JWT audiences, `NetworkPolicy` selectors, MCP HTTP config, or standard toolchain registry environment variables).
- **`addons/<name>/` provides a small, self-contained reference implementation** (with its own `go.mod`, `Dockerfile`, and `deploy/` manifests, modeled on [`addons/usage-sink`](../../addons/usage-sink/README.md)) so operators can stand up the capability out-of-the-box on GKE Autopilot or `kind`—or swap in existing enterprise infrastructure (Envoy Gateway, Artifactory, LiteLLM, custom MCP servers) speaking the same wire contract.

Several of the highest-value add-on candidates below double as **UX/performance accelerators** and **structural fixes for Table 2 security items** in [`docs/SECURITY.md`](../SECURITY.md).

---

## 2. Candidate Overview

| Add-On | Core Wire Contract | Operational / UX Value | Security Items Addressed ([`SECURITY.md`](../SECURITY.md)) |
| :--- | :--- | :--- | :--- |
| **`addons/egress-gate`** *(planned)* | Standard TLS HTTP/1.1 & HTTP/2 `CONNECT` + `Proxy-Authorization: Bearer <projected-k8s-sa-jwt>` | Turnkey cluster gatekeeper enabling zero-`0.0.0.0/0` runner pod `NetworkPolicy` on GKE Autopilot without CRD sync in the gateway. | Closes **`EGR-01`** (`--noproxy '*'` bypass) and **`EGR-10b`** (resolved-IP DNS rebinding) via `1B-Gate`. |
| **`addons/package-proxy`** | Standard language registry env vars (`GOPROXY`, `GONOSUMDB`/`GOSUMDB`, `UV_INDEX_URL`/`PIP_INDEX_URL`, `npm_config_registry`, Cargo sparse-index URL) | Warm LAN-speed dependency downloads across ephemeral pods without NFS/RWX small-file latency or 10 GB cache limits (complements [`build-caching.md`](build-caching.md)). | Shrinks **`EGR-12`** (removes `storage.googleapis.com` & package CDNs from pod egress; enforces `GET`/`HEAD`-only) and **`EGR-17`** (eliminates writable cross-pod RWX cache poisoning for dependencies). |
| **`addons/github-readonly-mcp`** | `AgenticRunnerMCPServer` streamable-HTTP / SSE (`Authorization: Bearer <mcp-token>` + `x-github-repo` / `x-session-id` headers) | Structured PR-thread, issue, diff, and smart-truncated failing CI job-log tools; unlocks CI Failure Triage ([`examples/FUTURE.md`](../../examples/FUTURE.md)). | Mitigates **`EGR-12`**, **`EGR-14b`**, and **`EGR-15b`** on read-only/triage runners (removes live `GH_TOKEN` `/tokens/token` and direct `api.github.com` access from the sandbox). |
| **`addons/egress-sink`** *(**shipped** — in-pod Envoy ALS wiring, issue #324; reference collector + [`charts/egress-sink`](../../charts/egress-sink/README.md) chart, issues #325/#326; `images-addons.yml` image-build job added in PR #341)* | Envoy gRPC `AccessLogService` (`envoy.service.accesslog.v3`, h2c `:50051`) + `common_properties.metadata` (the ALS-path carrier for the decision-point's `egress` dynamic metadata; JWT claims on top) | Lands structured outbound connection & denial audit history as stdout JSONL (the shipped v1 posture) alongside [`addons/usage-sink`](../../addons/usage-sink/README.md); DuckDB/MotherDuck flush deferred. | End-to-end egress auditability; tamper-proof pod attribution when fed from `egress-gate`. |
| **`addons/config-validator-mcp`** | `AgenticRunnerMCPServer` streamable-HTTP (`validate_envoy`, `validate_k8s`, `validate_helm`) | Gives agents real `envoy --mode validate`, `kubeconform` + CRD/CEL checks, and chart validation without bloating every language toolchain image or spinning turns blind. | Eliminates temptation to grant runner pods Kubernetes API RBAC just for `kubectl apply --dry-run=server`; runs completely air-gapped (`egress: []`, zero secrets). |
| **`addons/model-gateway-local`** | OpenAI-compatible `/v1/chat/completions` + `x-session-*` / `x-github-*` attribution headers | Zero-friction `spec.agent.gateway.endpoint` for [`KIND_TESTING.md`](../KIND_TESTING.md) and small installs without a full Envoy AI Gateway / LiteLLM stack. | Supports **`EGR-14a`** testing and keeps raw upstream provider API keys (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`) out of runner namespaces. |

*(Note: the deployable `session-hub` UI/service lives in its own dedicated repository consuming [`pkg/sessionhub`](../../pkg/sessionhub/).)*

---

## 3. Add-On Sketches

### 3.1 `addons/egress-gate` — Stateless Outer Egress Gatekeeper (`1B-Gate`)

- **Problem:** In-pod Envoy sidecars share the pod network namespace with `agent`. As long as the runner pod's `NetworkPolicy` allows `0.0.0.0/0:443`, subprocesses inside `agent` can ignore `HTTPS_PROXY` (`EGR-01`), while GKE Autopilot forbids `CAP_NET_ADMIN` `iptables` init containers.
- **Contract & Design:**
  - Per-deployment host allowlists, SNI validation (`EGR-11`), and optional `decision-point` `EgressGrant` checks remain inside the per-pod Envoy sidecar.
  - In-pod Envoy mounts a projected `serviceAccountToken` (`audience: "agentrunner-egress-gate"`, unmounted in `agent`/`runner`) and tunnels approved upstream connections over TLS HTTP/1.1 or HTTP/2 `CONNECT` to `egress-gate:8443` with `Proxy-Authorization: Bearer <jwt>`.
  - `egress-gate` validates the JWT via Kubernetes `TokenReview` (`system:auth-delegator`, bounded TTL cache), strips `Proxy-Authorization`, enforces public IPv4 `:443` via a `net.Dialer.Control` CIDR guard, and logs verified `{namespace, service_account, pod, authority, bytes_tx, bytes_rx}`.
  - Anyone running an existing Envoy Gateway or corporate egress proxy can implement the exact same TLS `CONNECT` + JWT check instead of deploying `addons/egress-gate`.

### 3.2 `addons/package-proxy` — Read-Only (`GET`/`HEAD`) Pull-Through Package Cache

- **Problem:** Language toolchains require broad multi-tenant CDN hosts in `egressAllowlist`—most notably Go's `proxy.golang.org` redirecting module `.zip` fetches to `storage.googleapis.com`, which allows a prompt-injected agent to `PUT`/`POST` stolen data to an attacker-owned GCS bucket (`EGR-12`). Meanwhile, writable shared RWX `AgenticRunnerBuildCache` PVCs expose cached tarballs/wheels to cross-pod tampering (`EGR-17`).
- **Contract & Design:**
  - Single lightweight service speaking read-only (`GET` / `HEAD` only; `405` on all mutating verbs) pull-through upstream routes (`/go/...` → `proxy.golang.org` + `sum.golang.org`, `/pypi/...` → `pypi.org` + `files.pythonhosted.org`, `/npm/...` → `registry.npmjs.org`, `/crates/...` → `index.crates.io` + `static.crates.io`) backed by local NVMe/RWO disk or object storage with content-hash / immutable-version caching.
  - Optional `pkg/render` convenience knob (or toolchain env) sets `GOPROXY`, `UV_INDEX_URL`, `PIP_INDEX_URL`, and `npm_config_registry` to the in-cluster `.svc.cluster.local` endpoint (covered by `EGR-06` `namespaceSelector` rules).
  - Result: runner pods need **zero external package-registry or `storage.googleapis.com` egress** while keeping pod-local `/home/runner/_work/_cache` ephemeral.

### 3.3 `addons/github-readonly-mcp` — Repo-Scoped GitHub & CI-Log MCP Server

- **Problem:** Reviewer and triage agents frequently need PR review threads, issue history, or failing GitHub Actions check-run logs. Granting that via `/tokens/token` + `gh` CLI inside `agent` exposes a live GitHub token (`EGR-14b`) and direct `api.github.com` write/Camo surfaces (`EGR-12`, `EGR-15b`), and raw CI job logs easily blow out model context windows.
- **Contract & Design:**
  - Standard `AgenticRunnerMCPServer` HTTP service running outside runner pods with its own read-only GitHub App credentials (`Contents: Read`, `Pull requests: Read`, `Issues: Read`, `Actions: Read`).
  - Enforces repository scope from verified session/MCP configuration (or signed session token) rather than trusting free-form repo arguments from the LLM.
  - Exposes high-signal read tools: `get_pr_diff`, `list_review_threads`, `get_issue_context`, `list_check_runs`, and `get_failed_job_logs` (automatically extracting failed steps, `::error::` lines, and bounded tail context).
  - Pairs naturally with `EGR-14a` (Envoy `credential_injector` attaching the MCP bearer token so `agent` holds zero credentials).

### 3.4 `addons/egress-sink` — Egress ALS Audit Collector

- **Problem:** [`addons/usage-sink`](../../addons/usage-sink/README.md) is intentionally purpose-built for Envoy AI Gateway (`io.envoy.ai_gateway` token/cost metadata). Per-pod Envoy egress proxies (and `egress-gate`) instead emit `CONNECT` `:authority`, upstream IP, byte counts, and `egress` allow/deny reason codes (`EGRESS_ALLOWED_STATIC`, `EGRESS_ALLOWED_GRANT`, `EGRESS_HOST_NOT_ALLOWED`, etc.).
- **Contract & Design:**
  - Dedicated gRPC `AccessLogService` receiver (or companion DuckDB/MotherDuck schema) tailored to egress `HTTPAccessLogEntry` + `TCPAccessLogEntry` batches.
  - Produces an `egress_events` table joinable with `usage-sink`'s LLM token table and `session-hub` session records by `{github_repo, pod / instance_id, timestamp}` for security auditing and allowlist tuning.
- **Wire contract ratified (issue #324):** the in-pod Envoy side is wired and default-off. `Options.EgressSinkAddress` (`--egress-sink-address`, Helm `controller.egressSinkAddress`) injects, at render time, an h2c `STRICT_DNS` `egress_sink` cluster and an `envoy.access_loggers.http_grpc` / `HttpGrpcAccessLogConfig` entry (no `json_format` — the receiver parses the protobuf `HTTPAccessLogEntry` natively) appended alongside the stdout access log on every HCM in all modes (static, dynamic, and gated); the bootstrap `node` carries per-deployment attribution (`node.id = "<ns>.<deployment-name>"`, `node.metadata = {namespace, deployment}`), and the NetworkPolicy gains a scoped sink rule. Fail-open: Envoy drops ALS logs when the sink is unreachable. Per-pod tamper-proof attribution remains the `egress-gate`'s job (the ALS path only carries per-deployment attribution because the bootstrap is a per-deployment ConfigMap).
- **Shipped (issues #325, #326):** the reference collector lives in [`addons/egress-sink/`](../../addons/egress-sink/) (pure-Go stdout JSONL v1 — DuckDB/MotherDuck flush deferred, see the add-on README) and installs as a unit via the [`charts/egress-sink/`](../../charts/egress-sink/) Helm chart, which carries the two wire-contract details the render's sink rule and Envoy's h2c dial depend on (`appProtocol: kubernetes.io/h2c` on the gRPC port; the `app.kubernetes.io/name: egress-sink` pod label matched by the core render's NetworkPolicy `podSelector`). **Image-build & CI wiring (added in PR #341):** the `images-addons.yml` image-build job for `agentrunner-egress-sink` (paths filter + dispatch choice + build job mirroring `usage-sink-build`, multi-arch GHCR publish) and the `egress-sink`/`egresswire` `ci.yml` jobs exist; the chart is auto-discovered by `charts/*/Chart.yaml` with no further workflow edits.

### 3.5 `addons/config-validator-mcp` — Air-Gapped Config & Schema Validator MCP

- **Problem:** Agents authoring or refactoring infrastructure configs (Envoy v3 bootstrap YAML, Kubernetes manifests, CRDs with CEL rules, Helm templates) inside language toolchain containers cannot run heavy specialized validators like `envoy --mode validate` or `kubectl apply --dry-run=server`—either spinning turns probing for missing binaries or shipping subtle proto/schema typos caught only in CI. Baking a 150+ MB `envoy` binary and K8s schema catalog into every language toolchain image bloats pulls, and granting runner pods K8s API access for server-side dry-runs weakens pod isolation.
- **Contract & Design:**
  - Stateless HTTP `AgenticRunnerMCPServer` baking the pinned `envoy` binary, `kubeconform` + pre-bundled Kubernetes/ARC/`AgenticRunner*` OpenAPI & CEL schemas, and Helm chart linter into one shared cluster Pod.
  - Exposes pure-function tools (`validate_envoy_bootstrap`, `validate_k8s_manifests`, `validate_crd_cel`, `validate_helm_chart`) returning structured line/field diagnostics in milliseconds.
  - Runs **completely air-gapped**: `automountServiceAccountToken: false`, zero Secrets, `readOnlyRootFilesystem: true` (with a bounded tmpfs for `envoy --mode validate`), and a `NetworkPolicy` with **`egress: []` (zero outbound network access)**.

### 3.6 `addons/model-gateway-local` — Minimal Quickstart Model Gateway

- **Problem:** `spec.agent.gateway.endpoint` is required on every `AgenticRunnerDeployment`, which is the right production boundary (keys stay outside the cluster or in an AI Gateway), but creates setup friction for local [`KIND_TESTING.md`](../KIND_TESTING.md) evaluations where an operator just has one upstream API key.
- **Contract & Design:**
  - Tiny reference deployment for `kind` / dev clusters accepting OpenAI-compatible `/v1/chat/completions` requests with a cluster-local `AGENT_GATEWAY_TOKEN`, holding the upstream provider key in its own isolated namespace, and logging/echoing `x-session-*` and `x-github-*` attribution headers for local debugging.
