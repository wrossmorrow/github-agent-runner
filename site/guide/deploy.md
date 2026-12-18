# Deploying to Kubernetes

This guide walks through deploying `agentrunner` onto a live Kubernetes cluster (such as GKE, EKS, or AKS) and wiring up a repository for the full autonomous loop. For local kind testing, see [Local Testing with kind](/docs/KIND_TESTING).

## 1. Cluster Prerequisites

- **Kubernetes v1.29+**: required for native sidecar `initContainers` (`restartPolicy: Always`).
- **`NetworkPolicy`-enforcing CNI**: Cilium, Calico, GKE Dataplane V2, or AWS VPC CNI with network policy enabled (required so `agentrunner`'s generated `NetworkPolicy` restricts runner egress to the Envoy egress proxy + DNS).
- **ARC v2 (`gha-runner-scale-set-controller`)**: installed in the cluster (typically namespace `arc-systems`).

```bash
helm install arc \
  --namespace arc-systems \
  --create-namespace \
  oci://ghcr.io/actions/actions-runner-controller-charts/gha-runner-scale-set-controller
```

## 2. Install `agentrunner-controller`

Install the controller and CRDs into `agentrunner-system`:

```bash
helm upgrade --install agentrunner-controller \
  oci://ghcr.io/wrossmorrow/charts/agentrunner-controller \
  --namespace agentrunner-system \
  --create-namespace
```

> **Upgrading across minor versions:** Helm does not update CRDs in `crds/` on `helm upgrade`. Refresh CRDs first when upgrading across minor versions:
> ```bash
> helm show crds oci://ghcr.io/wrossmorrow/charts/agentrunner-controller | kubectl apply --server-side --force-conflicts -f -
> ```

## 3. GitHub Apps & Kubernetes Secrets

Create a dedicated namespace for your runners (for example `actions-runners`) and provision separate GitHub App credentials per role so no runner can escalate privileges or self-approve:

| Secret / Credential | Purpose | Minimal GitHub App Permissions |
| :--- | :--- | :--- |
| `arc-github-auth` | ARC v2 runner registration (`spec.runner.githubConfigSecret`) | `Administration: Read & write` (repo) or `Self-hosted runners: Read & write` (org) |
| `review-app-pem` | `github-auth` sidecar on review/audit runners (`read-only`) | `Contents: Read`, `Pull requests: Read & write`, `Metadata: Read` |
| `author-app-pem` | `github-auth` sidecar on author runners (`write-branch`) | `Contents: Read & write`, `Pull requests: Read & write`, `Metadata: Read` |
| `gateway-auth` | Bearer token / API key for your model gateway (`gateway.authSecretRef`) | — |
| Optional `sink-auth` / MCP secrets | Auth headers for `sessionSink.authSecretRef` and `AgenticRunnerMCPServer` | — |

Create the secrets in your runner namespace:

```bash
kubectl create namespace actions-runners

kubectl -n actions-runners create secret generic arc-github-auth \
  --from-literal=github_app_id="<ARC_APP_ID>" \
  --from-literal=github_app_installation_id="<INSTALL_ID>" \
  --from-file=github_app_private_key=./arc-app.pem

kubectl -n actions-runners create secret generic review-app-pem \
  --from-file=private-key.pem=./review-app.pem

kubectl -n actions-runners create secret generic author-app-pem \
  --from-file=private-key.pem=./author-app.pem

kubectl -n actions-runners create secret generic gateway-auth \
  --from-literal=token="<MODEL_GATEWAY_TOKEN>"
```

If you use hands-off automerge on a ruleset-protected default branch, create a separate **merge App** (`Contents: Read & write`, `Pull requests: Read & write`, `Issues: Read & write`, `Actions: Read-only`) and store its App ID and PEM in GitHub Actions (not in Kubernetes):

- Repository Actions variable: `MERGE_BOT_APP_ID`
- Repository Actions secret: `MERGE_BOT_PRIVATE_KEY`

## Models, Self-Hosting & Agent Router

`agentrunner` never holds upstream provider API keys inside runner pods — every agent invocation simply calls `spec.agent.gateway.endpoint` (any OpenAI-compatible `/v1/chat/completions` endpoint):

- **Self-hosted & local models first**: run open-weight tool-calling models (such as Qwen, Inkling, flint) on your own GPUs or locally via vLLM or llama.cpp — keeping code diffs inside your own infrastructure with predictable cost.
- **Model Gateway**: point `spec.agent.gateway.endpoint` at a model gateway ([Agent Router](https://theagentrouter.ai/), [LiteLLM](https://www.litellm.ai/)) to route seamlessly across local models and hosted frontier APIs from a single cluster endpoint, centralizing auth, rate limits, and cost attribution.
- **Per-run model selection**: each `AgenticRunnerDeployment` sets a fixed default `spec.agent.model`, and can optionally enable fail-closed per-run overrides via `spec.agent.allowedModels` (any non-allowlisted model requested from a workflow is rejected with HTTP `403`).

## 4. Apply Toolchain, GitHub App, MCP, and Runner Manifests

Apply manifests in order (`Toolchain` → optional `GitHubApp` / `MCPServer` / `BuildCache` → `Deployment`):

1. **`AgenticRunnerToolchain`** (cluster-scoped): picks the prebuilt toolchain image (`ghcr.io/wrossmorrow/agentrunner-golang`, `-python`, `-rust`, `-java`, etc.), compute resources, base egress allowlist, and shared `AGENTS.md` instructions.
2. **`AgenticRunnerGitHubApp`** (optional, namespace-scoped, short name `argapp`): declares a GitHub App once per namespace (`intent: review | author | release | merge | controller`, `appId`, `installationId`, `privateKeySecretRef`, optional convenience `urls`, and optional `verify.enabled: true` for live permission checks via an isolated zero-RBAC check Job). Reference it from deployments via `spec.agent.githubAppRef` instead of repeating inline `githubApp*` fields, and let the controller reject intent-vs-mode mismatches automatically.
3. **`AgenticRunnerMCPServer`** (optional, namespace-scoped): configures HTTP or stdio MCP servers (for example session transcript recall or an in-cluster `mcp-gateway`), authenticating via `authSecretRef` or short-lived kubelet `projectedToken` JWTs through Envoy `:10001`.
4. **`AgenticRunnerDeployment`** (namespace-scoped, one per role):
   - **Review runner** (`mode: read-only` or `suggest`, `runnerScaleSetName: github-agent-runner-review`) referencing `review-app-pem` (or `githubAppRef: { name: review-bot }`).
   - **Author runner** (`mode: write-branch`, `runnerScaleSetName: github-agent-runner-author`) referencing `author-app-pem` (or `githubAppRef: { name: author-bot }`) with `limits.maxTokens >= 16384` (recommended for reasoning models) and `protectedBranches` left enabled.

See ready-to-adapt starter manifests in [`examples/`](https://github.com/wrossmorrow/github-agent-runner/tree/main/examples).

Confirm the controller reconciled each deployment and created the backing ARC scale sets:

```bash
kubectl -n actions-runners get agenticrunnerdeployments,autoscalingrunnersets
```

## 4a. Dynamic egress mode (optional)

Envoy is the always-on egress proxy in every mode: the default (`static`)
enforces the allowlist inside the generated Envoy route config at
`127.0.0.1:10000` with no external dependency. To opt one deployment into
dynamic mode (`spec.agent.egress.mode: dynamic` — an Envoy forward proxy plus
a decision-point ext_proc sidecar, CONNECT tunnel denials with structured
`x-agentrunner-egress-*` headers, and dynamic `EgressGrant` access requests),
complete the checklist in
[Onboarding §6a](/docs/ONBOARDING#6a-dynamic-egress-mode-optional):

1. **Deploy the proctor first** — the sibling
   [`agentrunner-envoyegress`](https://github.com/wrossmorrow/agentrunner-envoyegress)
   repo's `deploy/README.md` install (proctor **v0.2.0 or newer** — TLS +
   `--auth-mode=required`, no opt-out — plus the `EgressGrant` CRD in the
   `agentrunner-egress` namespace); agentrunner never reads `EgressGrant`
   itself. Every runner namespace must carry the proctor CA ConfigMap
   (`ConfigMap/proctor-ca`, key `ca.crt` — distributed via
   `TLS_DISTRIBUTION_NAMESPACES` in `deploy/install-proctor.sh` or a
   trust-manager Bundle): the rendered decision-point dials the proctor over
   TLS with that CA pin and a projected audience token, and fails at startup
   without them.
2. **Configure the controller** — `--decision-point-image`, `--envoy-image`,
   `--egress-proctor-address`, and `--kubernetes-api-egress-cidrs`
   (matching `controller.*` Helm values; the GKE Autopilot runbook in the same
   section explains how to discover the API-server CIDRs).
3. **Opt in per deployment** — set `spec.agent.egress.mode: dynamic` on the
   `AgenticRunnerDeployment`(s) that should use it (the deprecated
   `spec.agent.egress.backend: envoy` still works as an alias).
   The dynamic-mode decision-point serves ext_proc on a pod-private Unix
   socket (`/var/run/decision-point/extproc.sock`, bootstrap `pipe:` endpoint)
   **by default** — no loopback TCP ext_proc listener exists for the same-pod
   `agent` to reach (EGR-07b posture, matching upstream's UDS-only topology).
   To keep the legacy loopback TCP listener (`127.0.0.1:8443`) — already
   shielded from other pods by the default-deny ingress NetworkPolicy, but
   reachable by any process in the pod itself — set
   `spec.agent.egress.extProcUnixSocket: false` explicitly. The field is
   dynamic-mode only (explicit values under static renders are rejected).
4. **Verify** — run `agentrunner-doctor` with `--egress-proctor-address` and
   `--kubernetes-api-egress-cidrs`; it checks the `EgressGrant` CRD, proctor
   address, proctor CA ConfigMap (`k8s.egress_proctor_ca`), and CIDR
   configuration for dynamic-mode deployments.

The denial contract (the `REASON: host. guidance.` 403 body, the reason codes,
the `x-agentrunner-egress-{reason,host,escalation,guidance}` headers, and the
`/egress-request <host> <ttl> <reason>` comment flow with its 168h TTL cap)
is ratified in
[Architecture §Egress modes](/docs/ARCHITECTURE#egress-modes) — point
agent instructions there so runners know how to react to a denial.

## 5. Configure the Target GitHub Repository

1. In **Settings → General**: enable **Allow auto-merge** and **Automatically delete head branches**.
2. In **Settings → Rules → Rulesets**: add an active branch ruleset on `main` requiring pull requests with **`>= 1` approving review** (and optionally **Dismiss stale pull request approvals when new commits are pushed**).
3. In **Settings → Secrets and variables → Actions**:
   - Set variable `AGENT_REVIEW_BOT_LOGIN` (e.g. `my-review-app[bot]`).
   - Optionally set variable `MERGE_BOT_APP_ID` and secret `MERGE_BOT_PRIVATE_KEY`.
4. Commit `.github/automerge-policy.json` and the four thin `agent-*.yml` workflow callers on `main` (see [Reusable Agent Workflows](/docs/REUSABLE_WORKFLOWS)).

## 6. Run Preflight Verification

Verify GitHub settings, rulesets, workflows, policy JSON, Actions variables/secrets, separation of powers, and Kubernetes/ARC health in one command:

```bash
git clone https://github.com/wrossmorrow/github-agent-runner.git
cd github-agent-runner
go run ./cmd/agentrunner-doctor \
  --repo owner/name
```

A healthy setup exits `0` with `0 failed` across all `[github-repo]`, `[workflows]`, `[policy]`, `[github-actions]`, and `[kubernetes]` checks.
