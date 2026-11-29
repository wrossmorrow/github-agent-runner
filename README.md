# agentrunner

Self-hosted **"agentic" GitHub Actions runners** on Kubernetes using **Actions Runner Controller (ARC) v2** and the [`pi`](https://pi.dev/) coding-agent harness.

Platform admins declare toolchains (`AgenticRunnerToolchain`) and runner profiles (`AgenticRunnerDeployment`) via Kubernetes CRDs—specifying the container image, model, external gateway endpoint, egress allowlists, and base instructions. Repository maintainers target those runners like any standard ARC v2 scale set (`runs-on: <runnerScaleSetName>`) and invoke agentic tasks (such as PR code reviews or test-coverage checks) with a thin composite GitHub Action.

- **ARC v2**: <https://github.com/actions/actions-runner-controller>
- **pi harness**: <https://pi.dev/>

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
|                            egress-proxy      github-auth              |
|                            (Squid allowlist) (App RBAC -> /tokens)    |
+------------------------------------|----------------|-----------------+
                                     v                v
                        External Model Gateway    GitHub API
```

- **Dedicated GitHub App RBAC**: The `github-auth` sidecar mints short-lived, repo-scoped tokens to a `tmpfs` mounted read-only into `agent` (never into `runner`), bounded by a dedicated review-bot App (`Contents: Read`, `Pull requests: Write`).
- **Per-pod Egress Control**: `egress-proxy` (Squid) + a generated `NetworkPolicy` restrict outbound traffic to GitHub, the configured model gateway, and `AgenticRunnerToolchain.spec.egressAllowlist`.
- **Gateway Separation of Concerns**: `pi` configuration (`models.json`, limits, CI attribution headers, and layered `AGENTS.md`) is rendered per deployment/run and assumes an external Model Gateway / Agent Router owns upstream LLM credentials and usage accounting.
- **Fail-Open Transcript Archival (`spec.agent.sessionSink`)**: Optional HTTP archival endpoint (`endpoint` + `authSecretRef`) wired into Squid `allowed_domains` and `NetworkPolicy` (with `NO_PROXY` scoped to internal/in-cluster endpoints only, so external endpoints route through Squid); `agentrunnerd` posts `metadata.json` + gzipped `transcript.jsonl.gz` on completion, error, or timeout without failing the run or adding cloud IAM to runner pods.
- **Allowlisted Per-Run Model Overrides (`spec.agent.allowedModels`)**: An optional list of additional model IDs this deployment is allowed to run on. Requests carrying a per-run `model` override (via the Action input) are validated fail-closed against this list — an override that is not an exact match is rejected with HTTP `403`; a blank entry, a leading `-`, or whitespace inside an entry is rejected at render/validation time. An empty or omitted `allowedModels` disables overrides completely and every run uses the deployment's fixed `spec.agent.model`.

---

## Dependencies

`agentrunner` expects these external pieces in your environment:

- **Kubernetes v1.29+**: Required for native sidecars (`initContainers` with `restartPolicy: Always`). Production clusters should also use a CNI that enforces `NetworkPolicy` (e.g. Cilium, Calico, AWS VPC CNI, GKE Dataplane V2).
- **ARC v2 (`gha-runner-scale-set-controller`)**: Installed in the cluster (default namespace `arc-systems`); `agentrunner` composes ARC v2 `AutoscalingRunnerSet`s rather than replacing ARC.
- **GitHub Apps (two distinct permission roles)**:
  1. **Runner registration (`arc-github-auth`)**: An ARC GitHub App with `Administration: Read & write` (repo-scoped) or `Self-hosted runners: Read & write` (org-scoped)—or a PAT for quick local testing.
  2. **Review bot (`review-bot-app-key`)**: A dedicated GitHub App with **`Contents: Read-only`** and **`Pull requests: Read & write`** so the agent pod cannot push commits even if prompt-injected.
- **Model Gateway / Endpoint**: An OpenAI-compatible (`/v1/chat/completions`) endpoint or AI gateway serving a tool-calling model capable of code review (e.g., an org agent gateway, LiteLLM, or a local server like `flint` for testing).
- **Container Images**: Cluster pull access (or preloaded `kind` images) for stock `ghcr.io/actions/actions-runner:latest`, `ubuntu/squid:latest`, and the `agentrunner-*` images.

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

- **`00-*.md`** (e.g. `00-base.md`) — a **base prompt fragment**. If any `00-*.md` file is present across the directories, it fully **overrides** the built-in default system prompt (JSON schema, verdict rules, suggestion-block discipline, write-branch guardrails), preserving backwards-compatible override behavior.
- **`10-*.md` and higher** (e.g. `10-org-policy.md`, `15-toolchain-crd.md`, `20-deployment.md`) — **augmentations**. When no `00-*.md` fragment is present, the built-in default system prompt is prepended ahead of these fragments (separated by a blank line) so org policy and toolchain hints layer on top of the built-in rules instead of silently shadowing them.

With no `00-*.md` fragment present and no fragments at all, the built-in default system prompt is used unchanged.

---

## Use in a GitHub Actions Workflow

> **Building the full autonomous loop?** See [docs/REUSABLE_WORKFLOWS.md](docs/REUSABLE_WORKFLOWS.md) for adoption docs covering the four reusable workflows (`reusable-review` / `reusable-solve-issue` / `reusable-fix-pr` / `reusable-automerge`), their inputs/secrets/permissions, the required repository variables, and the `.github/automerge-policy.json` policy schema.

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
| `endpoint` | `http://127.0.0.1:8788/run` | Local `agentrunnerd` sidecar HTTP endpoint (`POST /run` and backwards-compatible alias `POST /review`) |

### Action Outputs

*(Outputs are populated whenever `agentrunnerd` completes a run and emits `AGENTRUNNER_RESULT=`; they remain empty on hard HTTP `4xx`/`5xx` or connection failures so downstream `if:` / `needs.` checks fail closed.)*

| Output | Description |
| :--- | :--- |
| `verdict` | Structured verdict returned by the agent (e.g. `APPROVE`, `COMMENT`, `REQUEST_CHANGES`) |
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
just render-summary           # render built-in example manifests and list Kind/Name
just containerize golang 1.26 # build a toolchain image (agent|python|golang|rust|java; minor tags auto-apply matrix build args)
just containerize-github-auth # build the github-auth sidecar image
just containerize-controller  # build the controller image
just sync-chart-crds          # copy config/crd/*.yaml into charts/agentrunner-controller/crds/
```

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

---

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for details.

---

Built with Antigravity (Google DeepMind) using Gemini 4 Neon.
