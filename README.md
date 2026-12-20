# agentrunner

Self-hosted **"agentic" GitHub Actions runners** on Kubernetes using **Actions Runner Controller (ARC) v2** and the [`pi`](https://pi.dev/) coding-agent harness.

Platform admins declare toolchains (`AgenticRunnerToolchain`) and runner profiles (`AgenticRunnerDeployment`) via Kubernetes CRDs—specifying the container image, model, external gateway endpoint, egress allowlists, and base instructions. Repository maintainers target those runners like any standard ARC v2 scale set (`runs-on: <runnerScaleSetName>`) and invoke agentic tasks through reusable workflows and a thin composite GitHub Action.

- **ARC v2**: <https://github.com/actions/actions-runner-controller>
- **pi harness**: <https://pi.dev/>

**Start here**: [ONBOARDING.md](docs/ONBOARDING.md) (step-by-step wiring checklist) · [ARCHITECTURE.md](docs/ARCHITECTURE.md) (security boundary, CRD schemas, migration) · [REUSABLE_WORKFLOWS.md](docs/REUSABLE_WORKFLOWS.md) (inputs/secrets/permissions).

## The autonomous loop (5 stages)

A repository wired through the reusable workflows gets a five-stage loop:

1. **Solve** — `agent-solve-issue.yml` → `reusable-solve-issue.yml@v0` hydrates an issue, runs the author runner, pushes `bot/issue-<n>`, and opens a PR (with a consecutive-kill circuit breaker via `max-consecutive-failures`, default 2, that stops repeated `maxTurns`/`maxDuration` kills and labels `needs-human`).
2. **Review** — `agent-review.yml` → `reusable-review.yml@v0` runs a read-only reviewer, posting a verdict as a PR review or comment, and skipping drafts/dependabot where appropriate.
3. **Fix** — `agent-fix-pr.yml` → `reusable-fix-pr.yml@v0` runs a bounded repair loop (`max-iterations`, default 3) against `/fix` or `changes_requested` feedback, guarded by the same consecutive-kill circuit breaker plus an opt-in read-only **escalation stage** (`escalation-rounds`) that triages stuck PRs via a validated directive artifact and runs a targeted fix round before adding `needs-human`.
4. **Automerge gate** — `agent-automerge.yml` → `reusable-automerge.yml@v0` enforces a deterministic policy (`.github/automerge-policy.json`) plus a read-only agent compliance audit before merge.
5. **Merge** — the reusable-automerge merge job approves via the merge-bot App (when configured) and enables native auto-merge (squash, delete-branch, match-head-commit).

- **Sync repair** — `sync-prs` helper mode: after `main` advances, behind `bot/*` PRs (or PRs carrying the opt-in `automerge` label) can be re-synced server-side via `PUT .../pulls/{n}/update-branch`, so CI and `agent-review` re-run — without a local merge from an egress-restricted runner. Conflicted (`dirty`) PRs are flagged with an optional label and a sticky status row instead of being forced. Live runs must pass the merge-bot App installation token (never `GITHUB_TOKEN`, which would not dispatch `pull_request: synchronize`). See [docs/REUSABLE_WORKFLOWS.md](docs/REUSABLE_WORKFLOWS.md). The thin caller workflow is not part of this change.

The reusable workflows and their published refs are pinned to the `@v0` floating major tag (see [REUSABLE_WORKFLOWS.md](docs/REUSABLE_WORKFLOWS.md)), with immutable `@vX.Y.Z` pins cut by `just release`.

**Platform additions**:

- **`AgenticRunnerGitHubApp`** (`argapp`) — declarative, namespaced GitHub App definitions (`intent: review | author | release | merge | controller`, PEM Secret ref, App/Install IDs, convenience URLs) referenced via `spec.agent.githubAppRef`. Enforces intent-vs-mode compatibility at render time and supports opt-in live permission verification (`spec.verify.enabled: true`) via an isolated, zero-RBAC check Job writing to `/dev/termination-log` — so `agentrunner-controller` never reads PEM Secrets or dials GitHub.
- **`AgenticRunnerMCPServer`** (`armcp`) — scoped, namespaced MCP-server declarations referenced from a deployment (`mcpServerRefs`) or inlined (`mcpServers[]`), authenticating via either `authSecretRef` or short-lived kubelet `projectedToken` JWTs through Envoy `:10001`.
- **`mcp-gateway`** (`addons/mcp-gateway/`, Helm chart `charts/agentrunner-mcp-gateway`) — optional in-cluster MCP gateway with Kubernetes `TokenReview` auth, per-`(namespace, serviceAccount)` `tools/list` filtering & `tools/call` ACLs, upstream credential translation, audit logs/metrics, and dynamic `ToolGrant` (`agentrunner.wrossmorrow.org/v1alpha1`) approvals.
- **`egress-proctor` & `decision-point`** (`addons/egress-proctor/`, Helm chart `charts/agentrunner-egress-proctor`) — optional dynamic egress control plane (`spec.agent.egress.mode: dynamic`) with TLS + mandatory TokenReview auth, `EgressGrant` (`agentrunner.wrossmorrow.org/v1alpha1`) TTL approvals, and structured `x-agentrunner-egress-*` denial guidance.
- **`egress-gate`** (`addons/egress-gate/`, Helm chart `charts/egress-gate`) — optional in-cluster L3/L4 egress gate (`1B-Gate`) that lets runner namespaces drop internet-wide `0.0.0.0/0` NetworkPolicy rules completely.
- **`egress-sink`** (`addons/egress-sink/`, Helm chart `charts/egress-sink`) — optional Envoy ALS egress-log collector (`:50051` gRPC h2c) emitting structured JSONL audit logs for every outbound CONNECT/HTTP request; enable with `--egress-sink-address` / Helm `controller.egressSinkAddress`.
- **`usage-sink`** (`addons/usage-sink/`, Helm chart `charts/usage-sink`) — optional Envoy ALS usage telemetry collector.
- **`test-proof`** (`addons/test-proof/`, Helm chart `charts/agentrunner-test-proof`) — optional verifiable test-proof claims service (SQLite DSSE claim store, `v1/claims` read + pre-signed-write API; zero-RBAC, Secret-only key wiring, deny-all egress by default).
- **session-hub** — fail-open session transcript archival via `spec.agent.sessionSink` (`endpoint` + `authSecretRef` or `projectedToken`): `agentrunnerd` posts `metadata.json` and a gzipped `transcript.jsonl.gz` — an initial `status="active"` snapshot, incremental flushes (default ~5s; tune with `flushIntervalSeconds`), and a final `status="closed"` upload on completion/failure/timeout.
- **`agentrunner-doctor`** — operator preflight & scaffolding (`--init`): verifies GitHub settings (ruleset, auto-merge, workflows, vars/secrets, automerge policy) and Kubernetes refs (toolchain, GitHub Apps, secrets, configmaps, MCP, egress). `agentrunner-doctor --repo <org>/<repo> [--skip-k8s] [--json] [--strict]`.
- **`just release vX.Y.Z [--push]`** — repeatable release: pins `action@main`/`workflow-helper@main` refs to `@vX.Y.Z` in a detached worktree, validates and (with `--push`) tags `vX.Y.Z` plus lockstep nested Go module tags.

---

## Architecture

An `AgenticRunnerDeployment` compiles into an ARC v2 `AutoscalingRunnerSet` whose pods keep the **stock `ghcr.io/actions/actions-runner` container** unmodified and run the toolchain + security boundary as **Kubernetes 1.29+ native sidecars**:

```text
+-----------------------------------------------------------------------+
| Ephemeral ARC v2 Runner Pod (NetworkPolicy enforced)                  |
|                                                                       |
|  runner (stock) ──localhost──> agent (AgenticRunnerToolchain image)   |
|    actions/checkout   /home/     agentrunnerd + pi --mode rpc         |
|    thin action step  <=====>     reads /etc/agentrunner & /tokens:ro  |
|                      _work         |                |                 |
|                                    v                v                 |
|                            envoy (loopback)  github-auth             |
|                            (allowlist)       (App RBAC -> /tokens)   |
+------------------------------------|----------------|-----------------+
                                     v                v
                        External Model Gateway    GitHub API
```

- **Dedicated GitHub App RBAC**: The `github-auth` sidecar mints short-lived, repo-scoped tokens to a `tmpfs` mounted read-only into `agent` (never into `runner`), bounded by a dedicated review-bot App (`Contents: Read`, `Pull requests: Write`).
- **Per-pod Egress Control**: the always-on `envoy` egress sidecar (`127.0.0.1:10000`) + a generated `NetworkPolicy` restrict outbound traffic to GitHub, the configured model gateway, and `AgenticRunnerToolchain.spec.egressAllowlist` (static mode by default; opt-in `dynamic` mode adds the decision-point ext_proc sidecar for centrally-managed `EgressGrant` access requests).
- **Gateway Separation of Concerns**: `pi` configuration (`models.json`, limits, CI attribution headers, and layered `AGENTS.md`) is rendered per deployment/run and assumes an external Model Gateway / Agent Router owns upstream LLM credentials and usage accounting.
- **Container-scoped metrics telemetry** — `pkg/telemetry` samples the job container's cgroup/pid-namespace/statfs on a ticker (default 5s, `AGENTRUNNER_METRICS_INTERVAL_SECONDS`, clamped 1–60; `AGENTRUNNER_METRICS_ENABLED=0/false/no/off` disables) and appends versioned JSONL records (`v: 1`, RFC3339 `ts`) to `metrics.jsonl` in the job workspace (final sample on shutdown). These env vars are read at runtime by `agentrunnerd` but are not exposed as AgenticRunnerDeployment fields; they apply only where the agent container env is directly controllable (e.g. bare agentrunnerd or a manual ARC override). Optional fail-open upload of the history as `sessions/<id>/metrics.jsonl.gz` to the session hub when `sessionSink` is configured (`resource_summary` roll-up included in metadata).
- **Fail-Open Transcript Archival (`spec.agent.sessionSink`)**: Optional HTTP archival endpoint (`endpoint` + `authSecretRef`) wired into the Envoy allowlist and `NetworkPolicy` (with `NO_PROXY` scoped to internal/in-cluster endpoints only, so external endpoints route through the Envoy proxy); `agentrunnerd` posts `metadata.json` + gzipped `transcript.jsonl.gz` — an initial `status="active"` snapshot, incremental gzipped transcript flushes (default ~5s; tune per deployment with `spec.agent.sessionSink.flushIntervalSeconds`, rendered as `AGENTRUNNER_SESSION_SINK_FLUSH_INTERVAL_SECONDS`, clamped 1–60) as the pi JSONL session file grows, and a final `status="closed"` upload on completion, error, or timeout — without failing the run or adding cloud IAM to runner pods.
- **Allowlisted Per-Run Model Overrides (`spec.agent.allowedModels`)**: An optional list of additional model IDs this deployment is allowed to run on. Requests carrying a per-run `model` override (via the Action input) are validated fail-closed against this list — an override that is not an exact match is rejected with HTTP `403`; a blank entry, a leading `-`, or whitespace inside an entry is rejected at render/validation time. An empty or omitted `allowedModels` disables overrides completely and every run uses the deployment's fixed `spec.agent.model`.
- **Run-Token Auth for `agentrunnerd` (`spec.agent.runAuthSecretRef`)**: Optional defense-in-depth for the loopback `POST /run` / `POST /review` endpoints (security audit #198). When a Secret is referenced, its key is mounted read-only into the `agent` and `runner` containers (`AGENTRUNNER_RUN_TOKEN_FILE`); `agentrunnerd` then requires a matching `Authorization: Bearer <token>` header (constant-time comparison, `401` otherwise) and the composite action presents it automatically. `GET /healthz` stays open for the readiness probe. When unset, behavior is unchanged (the endpoints rely on the `127.0.0.1` bind and the pod network boundary).

---

## Dependencies

`agentrunner` expects these external pieces in your environment:

- **Kubernetes v1.29+**: Required for native sidecars (`initContainers` with `restartPolicy: Always`). Production clusters should also use a CNI that enforces `NetworkPolicy` (e.g. Cilium, Calico, AWS VPC CNI, GKE Dataplane V2).
- **ARC v2 (`gha-runner-scale-set-controller`)**: Installed in the cluster (default namespace `arc-systems`); `agentrunner` composes ARC v2 `AutoscalingRunnerSet`s rather than replacing ARC.
- **GitHub Apps (two/three distinct permission roles)**:
  1. **Runner registration (`arc-github-auth`)**: An ARC GitHub App with `Administration: Read & write` (repo-scoped) or `Self-hosted runners: Read & write` (org-scoped)—or a PAT for quick local testing.
  2. **Review bot (`review-bot-app-key`)**: A dedicated GitHub App with **`Contents: Read-only`** and **`Pull requests: Read & write`** so the review agent pod cannot push commits even if prompt-injected.
  3. **Author bot (`author-bot-app-key` — only for `write-branch` author deployments)**: A separate GitHub App with **`Contents: Read & write`** and **`Pull requests: Read & write`** and **no `Workflows` permission** so author pods cannot touch workflow files.
- **Model Gateway / Endpoint**: An OpenAI-compatible (`/v1/chat/completions`) endpoint or AI gateway serving a tool-calling model capable of code review. Gateways include [Agent Router](https://theagentrouter.ai/), [LiteLLM](https://www.litellm.ai/), [OpenRouter](https://openrouter.ai/), or a local [vLLM](https://vllm.ai/)/[llama.cpp](https://github.com/ggml-org/llama.cpp) server for testing.
- **Container Images**: Cluster pull access (or preloaded `kind` images) for stock `ghcr.io/actions/actions-runner:latest`, `envoyproxy/envoy:v1.40-latest`, and the `agentrunner-*` images.

---

## Install (Helm OCI)

### 1. Install the Controller & CRDs
```bash
helm upgrade --install agentrunner-controller \
  oci://ghcr.io/wrossmorrow/charts/agentrunner-controller \
  --namespace agentrunner-system \
  --create-namespace
```

*(The controller auto-detects the installed ARC controller version from `arc-systems`; override with `--set controller.arcVersion=<ver>` if needed.)*

### 2. Provision Namespace Secrets & Base Policy
In your runner namespace (e.g. `actions-runners`):

```bash
kubectl create namespace actions-runners

# 1. ARC v2 runner registration auth (PAT or ARC GitHub App)
kubectl -n actions-runners create secret generic arc-github-auth \
  --from-literal=github_token="<ARC_REGISTRATION_TOKEN>"

# 2. Dedicated review-bot GitHub App private key (Contents: Read, Pull requests: Write)
kubectl -n actions-runners create secret generic review-bot-app-key \
  --from-file=private-key.pem=/path/to/review-bot.pem

# 3. Model gateway bearer token
kubectl -n actions-runners create secret generic agent-gateway-token \
  --from-literal=token="<GATEWAY_BEARER_TOKEN>"

# 4. Base read-only reviewer prompt (00-base.md)
kubectl -n actions-runners create configmap org-review-policy \
  --from-literal=00-base.md='You are a read-only code review agent running in CI.
Inspect the repository and diff using your read and git tools. Do not modify files or push commits.
End your final response with a single JSON object matching:
{"verdict":"APPROVE"|"COMMENT"|"REQUEST_CHANGES","summary":"...","comments":[{"path":"...","line":1,"severity":"info"|"warning"|"error","body":"..."}]}'
```

### 3. Apply a Toolchain & Runner Deployment
Edit [examples/toolchain-go.yaml](examples/toolchain-go.yaml) and [examples/deployment-go-reviewer.yaml](examples/deployment-go-reviewer.yaml) with your repository URL, gateway endpoint, and GitHub App/Installation IDs, then apply:

```bash
kubectl apply -f examples/toolchain-go.yaml
kubectl apply -f examples/deployment-go-reviewer.yaml

kubectl get artc
kubectl -n actions-runners get ard
```

---

## System Prompt Fragments

`agentrunnerd` assembles the system prompt from numbered `*.md` fragments found across the configured `agentsDirs` (e.g. `/opt/agents`, `/etc/agentrunner/prompts`, `/etc/agentrunner`), sorted lexicographically by basename:

- **`00-*.md`** (e.g. `00-base.md`) — a **base prompt fragment**. If any `00-*.md` file is present across the directories, it fully **overrides** the built-in default system prompt (JSON schema, reviewer verdict rules, writer `status` schema, suggestion-block discipline, write-branch guardrails), preserving backwards-compatible override behavior. Deployments serving write-branch runs (`output: branch-commit` / `revert-pr`) should include the writer `status` schema in their `00-*.md` override: the built-in writer prompt ends its final response with `{"status":"COMPLETED"|"NOOP","title":"...","summary":"...","comments":[]}`, and `agentrunnerd` stamps the final `COMPLETED` | `NOOP` | `BLOCKED` | `FAILED` status (surfaced as the action's `status` output; `verdict` stays empty for write runs).
- **`10-*.md` and higher** (e.g. `10-org-policy.md`, `15-toolchain-crd.md`, `20-deployment.md`) — **augmentations**. When no `00-*.md` fragment is present, the built-in default system prompt is prepended ahead of these fragments (separated by a blank line) so org policy and toolchain hints layer on top of the built-in rules instead of silently shadowing them.

With no `00-*.md` fragment present and no fragments at all, the built-in default system prompt is used unchanged.

---

## Use in a GitHub Actions Workflow

> **Building the full autonomous loop?** See [docs/REUSABLE_WORKFLOWS.md](docs/REUSABLE_WORKFLOWS.md) for adoption docs covering the four reusable workflows (`reusable-review` / `reusable-solve-issue` / `reusable-fix-pr` / `reusable-automerge`), their inputs/secrets/permissions, the required repository variables, and the `.github/automerge-policy.json` policy schema.
>
> The canonical thin callers are `.github/workflows/agent-*.yml` (this repo uses the local `./.github/workflows/reusable-*.yml`; consumers use upstream `wrossmorrow/github-agent-runner/.github/workflows/reusable-*.yml@v0`, the floating major tag). Runner labels (`runs-on:`) are your own `spec.runner.runnerScaleSetName` values.

Add a workflow to your target repository referencing the scale-set name (`spec.runner.runnerScaleSetName`) and [`action/`](action/action.yml) (pin a release tag or, for production, a full commit SHA):

```yaml
on: [pull_request]

permissions:
  contents: read

jobs:
  agent-review:
    runs-on: agentic-go-review
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
          persist-credentials: false

      - uses: wrossmorrow/github-agent-runner/action@v0.0.1
        with:
          instructions: |
            Review the diff against ${{ github.base_ref }}.
            Verify any new exported functions have corresponding unit tests.
          fail-on: error
          output: pr-review
```

### Action Inputs

| Input | Default | Description |
| :--- | :--- | :--- |
| `instructions` | *(required)* | Task prompt passed to the agent (e.g. review criteria, check rules) |
| `model` | `""` | Optional per-run model override; when non-empty and different from the deployment's `spec.agent.model`, it must be an exact string match in `spec.agent.allowedModels` (request is rejected with HTTP `403` otherwise). Omitted/empty means use the configured model |
| `fail-on` | `error` | Fail the check when any finding meets severity (`none` \| `warning` \| `error`) |
| `output` | `pr-review` | Where to publish results (`pr-review` \| `suggest` \| `comment` \| `issue-comment` \| `release-draft` \| `branch-commit` \| `revert-pr` \| `stdout`); `issue-comment` requires `Issues: R/W`, `release-draft` requires `Contents: R/W`, and `branch-commit`/`revert-pr` require `spec.agent.mode: write-branch` + a separate App (`Contents: R/W`, `Pull requests: R/W`, no `Workflows`) |
| `branch` | `""` | Target branch for `branch-commit` / `revert-pr` output (defaults to PR head/current branch for `branch-commit` — required in detached-HEAD non-PR runs — or `bot/revert-<short-sha>` for `revert-pr`; rejects malformed refs and `spec.agent.protectedBranches`, defaulting to `main`, `master`, `HEAD`, set `[]` on CRD to defer to GitHub Rulesets) |
| `open-pr` | `"false"` | Open a pull request after pushing for `branch-commit` output (`true` \| `false`; `revert-pr` always opens a PR regardless of `open-pr`) |
| `tag` | `""` | Git tag name for `release-draft` output (defaults to `GITHUB_REF_NAME` on tag pushes) |
| `pr-number` | `""` | Optional pull request number to target for non-PR event triggers (e.g. `workflow_dispatch`); must be a positive integer no greater than 9007199254740991 (2^53-1) when set (validated fail-fast with `::error::`) and passed as integer `prNumber` to `agentrunnerd`. When empty, `prNumber` is omitted and hydrated from `GITHUB_EVENT_PATH` |
| `post-on-fail` | `"false"` | Skip posting the result entirely when the reviewer verdict is `APPROVE` (useful for pre-merge audits that must never post an approval review); applies to reviewer outputs only — write outputs (`branch-commit` / `revert-pr`) always post |
| `endpoint` | `http://127.0.0.1:8788/run` | Local `agentrunnerd` sidecar HTTP endpoint (`POST /run` and backwards-compatible alias `POST /review`) |

### Action Outputs

*(Outputs are populated whenever `agentrunnerd` completes a run and emits `AGENTRUNNER_RESULT=`; they remain empty on hard HTTP `4xx`/`5xx` or connection failures so downstream `if:` / `needs.` checks fail closed.)*

| Output | Description |
| :--- | :--- |
| `verdict` | Structured review verdict returned by the agent for reviewer outputs (`APPROVE`, `COMMENT`, `REQUEST_CHANGES`); empty for write outputs (`branch-commit` / `revert-pr`) |
| `status` | Run status stamped by `agentrunnerd` for write-branch outputs (`COMPLETED`, `NOOP`, `BLOCKED`, `FAILED`); empty for reviewer outputs. `NOOP` (nothing to do) is a success; `BLOCKED`/`FAILED` exit non-zero |
| `summary` | Concise summary returned by the agent |
| `findings` | Number of findings emitted by the agent |
| `turns` | Number of agent turns executed |
| `exit-code` | Exit code determined from `fail-on` threshold |
| `session-id` | Unique session UUID generated for this agent run |
| `pr-number` | Pull request number targeted or opened during this run (empty when no PR is associated or on hard pre-trailer failure) |

---

## Published Artifacts

| Artifact | Location |
| :--- | :--- |
| Helm chart (CRDs + controller) | `oci://ghcr.io/wrossmorrow/charts/agentrunner-controller` |
| Controller image | `ghcr.io/wrossmorrow/agentrunner-controller` |
| GitHub App token sidecar | `ghcr.io/wrossmorrow/agentrunner-github-auth` |
| Toolchain sidecar images | `ghcr.io/wrossmorrow/agentrunner-{agent,python,golang,rust,java}` (versioned tags e.g. `:1.26`, `:1.26-0.0.9`, `:3.13`, `:21`) |

---

## Local Testing & Development

- **Local `kind` walkthrough**: See [docs/KIND_TESTING.md](docs/KIND_TESTING.md) to test locally against `kind` + a host model server (`http://host.docker.internal:11500/v1`).
- **Architecture & design notes**: See [PLAN.md](PLAN.md).

### Common `just` Recipes
```bash
just check                    # gofmt check, go vet, go build, go test -race -shuffle=on
just test-workflows           # run the workflow-helper Python action tests
just render-summary           # render built-in example manifests and list Kind/Name
just containerize golang 1.26 # build a toolchain image (agent|python|golang|rust|java; minor tags auto-apply matrix build args)
just containerize-github-auth # build the github-auth sidecar image
just containerize-controller  # build the controller image
just sync-chart-crds          # copy config/crd/*.yaml into charts/agentrunner-controller/crds/
just release vX.Y.Z [--push] # cut a release (pins action@main/workflow-helper@main to vX.Y.Z)
```

### `agentrunner-doctor`
Operator diagnostics for a repo: GitHub settings (ruleset, allow-auto-merge, workflows present, vars/secrets, automerge-policy sanity, k8s refs) with a human or `--json` summary, and `--strict` to fail on warnings.
```bash
agentrunner-doctor --repo <org>/<repo>                  # full check (GitHub + k8s)
agentrunner-doctor --repo <org>/<repo> --skip-k8s       # GitHub only
agentrunner-doctor --repo <org>/<repo> --json --strict  # CI-friendly, fail on warnings
```
Optional flags: `--branch`, `--namespace`, `--kube-context`, `--timeout` (default 60s).

### `agentrunner-render` CLI
`agentrunner-render` compiles a toolchain + deployment into ARC v2 manifests locally (no cluster required).

```bash
# render the built-in Go reviewer example as JSON (or wrap the output in a v1 List)
go run ./cmd/agentrunner-render --example
go run ./cmd/agentrunner-render --example -list -repo-url https://github.com/<owner>/<repo> -gateway https://<gateway>/v1

# render from your own JSON inputs
go run ./cmd/agentrunner-render -toolchain examples-toolchain.json -deployment examples-deployment.json -list

# print a compact per-object summary instead of full JSON (including resolved MCP server names)
go run ./cmd/agentrunner-render --example -summary

# load AgenticRunnerMCPServer YAML manifests and reference them from the deployment
go run ./cmd/agentrunner-render -toolchain tc.json -deployment dep.json \
  -mcp mcp/jira.yaml -mcp mcp/github.yaml -summary
```

**Flags of note**

| Flag | Description |
| :--- | :--- |
| `-mcp <path>` | Path to an `AgenticRunnerMCPServer` YAML manifest. Repeatable or comma-separated; manifests are validated (unreadable file, invalid YAML, unexpected `kind`, invalid spec, duplicate names) before rendering. |
| `-summary` | Print a one-line-per-object summary (including resolved MCP server names, if any) instead of full JSON output. |
| `-example` | Render the built-in Go reviewer example. |
| `-list` | Wrap output in a Kubernetes v1 `List` (for `kubectl apply -f -`). Ignored by `-summary`. |
| `-toolchain` / `-deployment` | Paths to `AgenticRunnerToolchain` / `AgenticRunnerDeployment` JSON (used when not `--example`). |
| `-repo-url`, `-gateway`, `-model`, `-image`, `-github-auth-image`, `-github-app-id`, `-github-install-id`, `-namespace`, `-arc-version`, `-arc-controller-namespace`, `-arc-controller-sa` | Override the rendered manifests. |

The deployments' `spec.agent.mcpServerRefs` (or inline `spec.agent.mcpServers`) control which loaded `AgenticRunnerMCPServer` manifests are resolved into the rendered config.

### Repository Layout
- `api/v1alpha1/`: `AgenticRunnerToolchain` and `AgenticRunnerDeployment` Go types and validation.
- `pkg/render/`: Pure-Go renderer compiling CRDs into ARC v2 `AutoscalingRunnerSet`, `ConfigMap`, `Role`/`RoleBinding`, and `NetworkPolicy` manifests.
- `pkg/controller/`: `controller-runtime` reconciler watching `AgenticRunnerDeployment` and `AgenticRunnerToolchain`.
- `pkg/pirpc/` & `pkg/review/`: `pi --mode rpc` JSONL client, per-run `models.json` + numbered `AGENTS.md` assembly, `git diff --stat` prompting, verdict parsing, and `gh` PR review poster.
- `cmd/agentrunner-controller/`, `cmd/agentrunnerd/`, `cmd/agentrunner-render/`: Controller manager, sidecar HTTP daemon, and manifest CLI.
- `images/`: Dockerfiles for `controller`, `github-auth`, and multi-stage `toolchains`.
- `charts/agentrunner-controller/`, `config/crd/`, `config/controller/`, `examples/`, `action/`: Helm chart (with `values.schema.json`), CRDs, examples, and composite GitHub Action.
- `docs/` (`ONBOARDING.md`, `ARCHITECTURE.md`, `KIND_TESTING.md`, `REUSABLE_WORKFLOWS.md`): onboarding checklist, security boundary + CRD schemas + migration, kind walkthrough, and reusable-workflow adoption docs.
- `addons/usage-sink/`: optional Envoy ALS telemetry sink (MotherDuck flush).
- `addons/egress-sink/`: optional Envoy ALS egress-log collector (stdout JSONL audit records; `charts/egress-sink` chart).
- `scripts/release.sh`: repeatable release cutting (`just release`).
- `cmd/agentrunner-doctor/`: operator diagnostics (`agentrunner-doctor`).

---

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for details.

---

Built with Antigravity (Google DeepMind) using Gemini 4 Neon.
