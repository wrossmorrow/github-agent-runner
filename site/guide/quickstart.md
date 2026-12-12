# Quickstart

`agentrunner` packages self-hosted ARC v2 agentic runners as Kubernetes CRDs alongside reusable GitHub Actions workflows and a preflight diagnostic CLI ("doctor").

## 1. Install the Controller & CRDs

```bash
helm upgrade --install agentrunner-controller \
  oci://ghcr.io/wrossmorrow/charts/agentrunner-controller \
  --namespace agentrunner-system \
  --create-namespace
```

Prerequisites on your cluster:

- Kubernetes **v1.29+** (required for native sidecar `initContainers` with `restartPolicy: Always`) and a `NetworkPolicy`-enforcing CNI.
- **ARC v2** (`gha-runner-scale-set-controller`) installed in the cluster.
- Two distinct GitHub Apps for **review** (`Contents: Read`, `Pull requests: Write`) and **author** (`Contents: Write`, `Pull requests: Write`), plus an optional isolated **merge** App for hands-off auto-merge on ruleset-protected branches.
- **Model Gateway**: any OpenAI-compatible `/v1/chat/completions` endpoint — pointing at OpenRouter, Labs, self-hosted/local models (such as `Qwen/Qwen3.8-27B` or `thinkingmachines/inkling-2-mini` or `RecursiveSI/flint`), or (better) to a gateway multiplexing local and hosted models. We use [Agent Router](https://theagentrouter.ai/) for development of this project.

## 2. Declare Your Toolchain & Runners

Apply an `AgenticRunnerToolchain` (container image, base `AGENTS.md`, default egress allowlist), optional `AgenticRunnerMCPServer` resources, and separate `AgenticRunnerDeployment` profiles for review (`read-only`) and authoring (`write-branch`).

Read the full walkthrough in [Deploying to Kubernetes](/guide/deploy), starter manifests in [examples/](https://github.com/wrossmorrow/github-agent-runner/tree/main/examples), or test locally on kind with [Local Testing with kind](/docs/KIND_TESTING).

## 3. Wire Up GitHub Workflows

Call the reusable workflows from `wrossmorrow/github-agent-runner` pinned to `@v0` (stable floating major release), an immutable `@vX.Y.Z` tag, or `@main`. See the complete inputs, permissions, and policy schema in [Reusable Agent Workflows](/docs/REUSABLE_WORKFLOWS).

Grant at least `contents: read` and `pull-requests: write` (shown in the snippet) — the reusable review workflow declares both because its sticky status-comment jobs write to the PR (`status-comments` defaults to `true`), and GitHub fails a job statically if the caller grants less. Add `status-comments` (default `true`) and an optional `session-hub-url` to get an auditable sticky `<!-- agentrunner:status -->` timeline on the issue/PR with `[Session]` links into session-hub:

```yaml
permissions:
  contents: read
  pull-requests: write

jobs:
  review:
    uses: wrossmorrow/github-agent-runner/.github/workflows/reusable-review.yml@v0
    with:
      runner: github-agent-runner-review
      instructions: Review the PR diff against the base branch.
      status-comments: true
      session-hub-url: https://session-hub.example.com
```

Our own `session-hub` implementation is here: https://github.com/wrossmorrow/interactive-coding-kubernetes.

## 4. Verify with `agentrunner-doctor`

Before triggering your first review/author or full autonomous run, run the read-only preflight doctor against your repository and Kubernetes context. Download a prebuilt binary from [GitHub Releases](https://github.com/wrossmorrow/github-agent-runner/releases) (`darwin`/`linux` × `amd64`/`arm64`) or run from a checkout:

```bash
# Prebuilt binary (swap darwin_arm64 for darwin_amd64, linux_amd64, or linux_arm64):
curl -fsSL -o agentrunner-doctor \
  https://github.com/wrossmorrow/github-agent-runner/releases/latest/download/agentrunner-doctor_darwin_arm64
chmod +x agentrunner-doctor
./agentrunner-doctor --repo owner/name
```

Or from a checkout:

```bash
git clone https://github.com/wrossmorrow/github-agent-runner.git
cd github-agent-runner
go run ./cmd/agentrunner-doctor \
  --repo owner/name
```

Use `--skip-k8s` in CI when no cluster context is available, `--json` for structured output, or `--strict` to fail on warnings.
