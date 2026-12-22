# Onboarding a New Repository

Step-by-step checklist for wiring a new repository into the 5-stage autonomous
loop (solve → review → fix PR → automerge gate → merge). See
[README.md](../README.md) for the platform overview and [ARCHITECTURE.md](ARCHITECTURE.md)
for the isolation boundary and CRD schema.

**Scope**: this checklist assumes you have an existing ARC v2 setup (or can
create one — see [KIND_TESTING.md](KIND_TESTING.md) for the two mandatory GitHub
Apps) and that the runner namespace exists (default: `actions-runners`).

## Prerequisites

- [ ] Cluster with ARC v2 installed (`arc-systems` namespace)
- [ ] `kubectl`, `helm`, `gh`, and `just` available locally
- [ ] Repository admin access (for Actions vars/secrets and branch protection)
- [ ] Repo convention: default branch `main` (protected)
- [ ] Cluster sized for the workloads (see "Resource sizing" below)

## 1. GitHub Apps (least-privilege)

Create three App registrations for the loop. The ARC registration App (`arc-github-auth`) is read only by the ARC controller via the deployment's `githubConfigSecret` and is never mounted in a pod. The agent App(s)' keys are mounted read-only into the `github-auth` sidecar (`/run/secrets/gh-app/private-key.pem`), which mints a short-lived, repo-scoped token into tmpfs `/tokens` that the agent sidecar reads read-only.

### 1a. `arc-github-auth` (ARC registration)

- [ ] App name: `arc-github-auth` (or similar)
- [ ] Permissions: **Administration: Read & write** (Repository) **OR** **Self-hosted runners: Read & write** (Enterprise/Org)
- [ ] Store the private key as Secret `arc-github-auth` in the runner namespace (keys: `github_app_id`, `github_app_installation_id`, `github_app_private_key`; or a PAT as `github_token` for local testing)
- [ ] Confirm the cluster can read the secret (`kubectl get secret arc-github-auth`)

### 1b. `review-bot` (PR review, read-only)

- [ ] App name: `review-bot` (or similar)
- [ ] Permissions: **Contents: Read-only**, **Pull requests: Read & write**, **Metadata: Read-only** (auto)
- [ ] Install the App on the repo or org (the reviewer posts reviews + inline comments)
- [ ] Store the private key as a Secret (e.g. `review-bot-app-key`) and wire it into the deployment via `spec.agent.githubAppSecretRef` + repo name (the App id/installation are read from the same secret or configMap)

### 1c. `author-bot` (write-branch author)

- [ ] App name: `author-bot` (or similar)
- [ ] Permissions: **Contents: Read & write**, **Pull requests: Read & write** — **deliberately no Workflows permission** (the author must not touch workflows)
- [ ] Install the App on the repo
- [ ] Store the private key as a Secret (e.g. `author-bot-app-key`) and wire it into the write-branch deployment via `spec.agent.githubAppSecretRef`

### 1d. (Optional) `merge-bot` (automerge approval)

- [ ] App name: `merge-bot`
- [ ] Permissions: **Contents: Read & write**, **Pull requests: Read & write**, **Issues: Read & write** (needed so GitHub honors `Closes #N` markers when auto-merging), **Actions: Read-only** (the sync-prs pass lists in-progress workflow runs on head branches before `update-branch`, and the minted token requests `permission-actions: read`)
- [ ] Store the private key as Actions secret `MERGE_BOT_PRIVATE_KEY` and the App id as Actions var `MERGE_BOT_APP_ID`
- [ ] Mark this App as the one that approves via the API in `reusable-automerge.yml`'s merge job

> Note — do **not** create a fourth App for read-only MCP/session access. Read-only
> MCP servers authenticate with a repo-scoped RO token via the Secret they
> reference, not a GitHub App.

### 1e. (Optional) Declare Apps as `AgenticRunnerGitHubApp` CRs

Instead of wiring each deployment's App inline via `spec.agent.githubApp*`
fields, you can declare each App once per namespace as an
`AgenticRunnerGitHubApp` (short name `argapp`) and reference it from every
deployment in that namespace via `spec.agent.githubAppRef` (mutually exclusive
with the inline fields). The CR also records the App's least-privilege
`spec.intent` (see the per-intent permission matrices in
[SECURITY.md](SECURITY.md)) so live permission drift is detectable.

- [ ] Store the App private key as a Secret in the runner namespace (e.g. `review-bot-app-key`), then declare the App once:
  ```yaml
  apiVersion: agentrunner.wrossmorrow.org/v1alpha1
  kind: AgenticRunnerGitHubApp
  metadata:
    name: review-bot
    namespace: actions-runners
  spec:
    intent: review            # review | author | release | merge | controller
    appId: "111111"
    installationId: "222222"
    privateKeySecretRef:
      name: review-bot-app-key
  ```
- [ ] Reference it from the deployment instead of the inline fields:
  ```yaml
  spec:
    agent:
      mode: read-only
      githubAppRef:
        name: review-bot
  ```
  The `spec.intent` must fit `spec.agent.mode` (read-only deployments reject write-intent `author`/`merge` Apps; write-branch deployments reject read-intent `review` Apps; `controller` and `release` fit both modes) — both `pkg/render` and `agentrunner-doctor` (`k8s.githubapp.<deployment>`) enforce this and flag missing/misconfigured CRs.
- [ ] (Recommended) Enable live verification so permission drift is re-checked on the configured cadence (default `24h`, minimum `5m`):
  ```yaml
  spec:
    verify:
      enabled: true
  ```
  The controller runs the check in an isolated, token-less Job (`cmd/github-app-check`: one read-only `GET /app/installations/{id}`, reported via termination message) and writes `status.phase` (`Ready` / `OverPrivileged` / `UnderPrivileged` / `Suspended` / `Error`) — see [ARCHITECTURE.md](ARCHITECTURE.md) and [SECURITY.md](SECURITY.md). Annotate the CR with `agentrunner.wrossmorrow.org/verify-now` to force an immediate check.

## 2. Deploy the CRDs

- [ ] Install the chart (bundled CRDs install at release-creation time; re-apply explicitly to upgrade schemas):
  ```sh
  kubectl apply -f charts/agentrunner-controller/crds/
  helm upgrade --install agentrunner-controller \
    oci://ghcr.io/wrossmorrow/charts/agentrunner-controller \
    --namespace agentrunner-system --create-namespace \
    --version 0.1.0
  ```
- [ ] Verify all five CRDs are present:
  ```sh
  kubectl get crd agenticrunnerdeployments.agentrunner.wrossmorrow.org \
    agenticrunnertoolchains.agentrunner.wrossmorrow.org \
    agenticrunnermcpservers.agentrunner.wrossmorrow.org \
    agenticrunnerbuildcaches.agentrunner.wrossmorrow.org \
    agenticrunnergithubapps.agentrunner.wrossmorrow.org
  ```
  - Upgrading from `v0.0.x` (`agentic.example.io/v1alpha1`)? Follow the [v0.0.x → v0.1.0 migration steps](ARCHITECTURE.md#v00x--v010-crd-migration-steps) to recreate CRs under `agentrunner.wrossmorrow.org/v1alpha1` and remove the old CRDs.
- [ ] Fork-only: run `just sync-chart-crds` (`config/crd/` ⇄ `charts/agentrunner-controller/crds/` stay byte-identical)

## 3. Repo settings & ruleset

- [ ] Set the default branch (`main`)
- [ ] Branch protection on `main`:
  - [ ] Require a pull request before merging
  - [ ] Require at least one approving review
  - [ ] Require status checks (CI) to pass
  - [ ] Dismiss stale approvals on push
- [ ] Enable GitHub "Allow auto-merge" (repo settings → General → Allow auto-merge) — `reusable-automerge.yml` enables native auto-merge on the PR
- [ ] Add the `automerge` opt-in label and the `needs-human` / `do-not-merge` / `skip-automerge` block labels (defaults in `.github/automerge-policy.json`)
- [ ] Disable stale branches via GitHub auto-delete / repository settings (optional hygiene)
- [ ] If your CI uses path-filtered jobs (e.g. `.github/workflows/ci.yml`), require a `CI Gate` aggregator check (like the `ci-gate` job in `.github/workflows/ci.yml`) instead of the individual filtered jobs: filtered jobs report `skipped` for unrelated PRs, which leaves a ruleset requiring one of them blocked forever on PRs that legitimately don't trigger it. A single `CI Gate` job that waits on the filtered jobs and passes when they are skipped gives the ruleset one stable check to require.

## 4. Actions vars & secrets

Set these on the repo (Settings → Secrets and variables → Actions → Variables/Secrets):

| Name | Kind | Purpose |
|---|---|---|
| `AGENT_REVIEW_BOT_LOGIN` | Variable | Review-bot login (e.g. `review-bot[bot]` — the `[bot]` suffix is required to match `pull_request_review.user.login`; the doctor warns without it). Used by the policy gate and the bot-thread-resolution steps. Fall back (`""`) if the repo has no review bot — the doctor will warn. |
| `MERGE_BOT_APP_ID` | Variable | App id of the merge bot (enabled only when `MERGE_BOT_PRIVATE_KEY` is set). |
| `MERGE_BOT_PRIVATE_KEY` | Secret | PEM key for the merge-bot App; consumed by `reusable-automerge.yml` and `reusable-sync-prs.yml` (so `update-branch` dispatches `synchronize`). |
| (gateway/session-sink/MCP secrets) | Secrets | `agent-gateway-token`, `session-hub-token` (or your sink token), per-MCP-server tokens — created in the runner namespace, not in Actions. |

## 5. Caller workflows + automerge policy

Drop in the five core caller workflows (thin wrappers around the reusable
workflows) plus the optional sixth chained-issue caller (`.github/workflows/agent-chain-issues.yml`), and a policy file. In your repo, replace `./.github/workflows/reusable-*.yml`
with the full-path upstream references (`@v0` tracks the latest published major):

| Caller workflow | Trigger | Calls |
|---|---|---|
| `.github/workflows/agent-review.yml` | `pull_request` (paths-ignore non-code changes) | `reusable-review.yml@v0` |
| `.github/workflows/agent-solve-issue.yml` | `workflow_dispatch` + `issue_comment` (`/solve`) | `reusable-solve-issue.yml@v0` |
| `.github/workflows/agent-fix-pr.yml` | `pull_request_review` (`changes_requested` / `commented`) + `issue_comment` (`/fix` / `/fix sync` / `/fix conflicts`) + `workflow_dispatch` | `reusable-fix-pr.yml@v0` |
| `.github/workflows/agent-automerge.yml` | `pull_request_review` (`submitted`) + `workflow_dispatch` | `reusable-automerge.yml@v0` |
| `.github/workflows/agent-sync-prs.yml` | `push` to `main` + `workflow_dispatch` | `reusable-sync-prs.yml@v0` |
| `.github/workflows/agent-chain-issues.yml` *(optional)* | `issues` (closed, `state_reason: completed`) + `workflow_dispatch` | `reusable-chain-issues.yml@v0` |

Example (adapted) `agent-review.yml`:

```yaml
name: Agent Review

on:
  pull_request:
    paths-ignore: ["**/*.md", "LICENSE", ".gitignore", "docs/**"]

permissions:
  contents: read
  pull-requests: write

jobs:
  review:
    uses: wrossmorrow/github-agent-runner/.github/workflows/reusable-review.yml@v0
    with:
      runner: <your-review-runner-scale-set-name>
      instructions: |
        Review this PR against the repo conventions in AGENTS.md.
      output: suggest
```

> **Caller permissions.** Grant enough for the workflow's sticky status comments,
> which default to `status-comments: true` in `v0.1.x` — GitHub intersects caller
> and reusable permissions, and the runner jobs themselves only need the read scopes:
>
> | Caller workflow | Required caller permissions |
> | --- | --- |
> | `agent-review.yml` (`reusable-review.yml`) | `contents: read` + `pull-requests: write` |
> | `agent-fix-pr.yml` (`reusable-fix-pr.yml`) | `contents: read` + `pull-requests: write` + `issues: read` |
> | `agent-solve-issue.yml` (`reusable-solve-issue.yml`) | `contents: read` + `issues: write` |
> | `agent-automerge.yml` (`reusable-automerge.yml`) | `contents: write` + `pull-requests: write` + `issues: read` |
> | `agent-sync-prs.yml` (`reusable-sync-prs.yml`) | `contents: write` + `pull-requests: write` + `issues: read` + `actions: read` |
> | `agent-chain-issues.yml` (`reusable-chain-issues.yml`) | `contents: read` + `issues: write` + `pull-requests: read` + `actions: read` |
>
> Without them, the sticky `<!-- agentrunner:status -->` timeline fails static
> permission validation at workflow startup (`agent-chain-issues.yml` already grants `issues: write` + `actions: read`, so existing callers need no permission changes for chained solve status rows). The optional `session-hub-url` input
> (no trailing slash, e.g. `https://session-hub.example.com`) turns the `[Session]`
> links in the sticky comment into clickable URLs; leave it unset otherwise.
>
> **Path B — in-flight bot thread resolution.** If you would rather keep `review`
> strictly `contents: read`, add an isolated caller-side `resolve_threads` job to
> `agent-review.yml` that resolves the in-flight bot threads the reviewer confirmed
> resolved but could not be resolved in-pod (the `review` job emits the IDs via the
> `pending-resolved-thread-ids` output; the follow-up job needs `contents: write` +
> `pull-requests: write`). See [REUSABLE_WORKFLOWS.md](REUSABLE_WORKFLOWS.md#optional-resolving-addressed-bot-review-threads)
> ("Resolving addressed bot review threads") for the full snippet.

- [ ] Copy the caller workflow files (the five core callers, plus `agent-chain-issues.yml` if using `queued-solve` chaining) into `.github/workflows/`, swap in the reusable-workflow refs (`@v0`), and set `runner:` / `author-runner:` to your own scale-set name (e.g. `<repo>-review`) — or scaffold the five core callers directly with `agentrunner-doctor --init --apply --write-workflows-dir . --force` (scaffolding/validation for `agent-chain-issues.yml` is manual)
- [ ] Copy `.github/automerge-policy.json` as-is for now (see ramp-up in §8)
- [ ] Confirm `inputs.verify-command` / `inputs.timeout-minutes` are appropriate for your repo (defaults: `just check`; `timeout-minutes` defaults to `60` across all agent reusable workflows as an outer safety net so `spec.agent.limits.maxDuration` on the CRD drives the actual run budget)
- [ ] Round-trip: run each caller by hand (workflow_dispatch) before trusting auto-triggers

## 6. Kubernetes deployments

Create the toolchain and deployment manifests (namespaced):

- [ ] Toolchain (example `examples/toolchain-go.yaml`):
  - `spec.image`: `ghcr.io/wrossmorrow/agentrunner-golang:1.26` (or your language image)
  - `spec.resources.requests`: `cpu: 2`, `memory: 4Gi`, `ephemeral-storage: 8Gi` (see sizing below)
  - `spec.resources.limits`: `cpu: 4`, `memory: 8Gi`
  - `spec.egressAllowlist`: `[proxy.golang.org, sum.golang.org, storage.googleapis.com]`
  - `spec.agentsMd`: short guidance block
- [ ] Deployments (example `examples/deployment-go-reviewer.yaml`):
  - `spec.runner.githubConfigSecret`: `arc-github-auth`
  - `spec.runner.runnerScaleSetName`: `<your-scale-set>` (e.g. `github-agent-runner-review`)
  - `spec.runner.minRunners: 0`, `maxRunners`: 5
  - `spec.toolchainRef.name`: `go-1.26` (or your toolchain)
  - `spec.agent.harness: pi`, `provider: <your-gateway-provider>`, `model: <model-id>`
  - `spec.agent.gateway.endpoint`: `https://<your-gateway>/v1` + `authSecretRef` (or `projectedToken: {audience}` to mount a kubelet ServiceAccount token instead of a static Secret — see [SECURITY.md](SECURITY.md); give each deployment its own `spec.runner.serviceAccountName` or doctor WARNs on the shared-SA caveat)
  - `spec.agent.limits.maxTurns: 25`, `maxDuration: 10m` (review) or 15m (write-branch), `maxTokens: 32768` (author), `maxCostUsd: 2.00`
  - `spec.agent.protectedBranches: [main, master, HEAD]` (default)
  - `spec.agent.githubAppSecretRef.name: review-bot-app-key` (review) or `author-bot-app-key` (write-branch)
- [ ] Apply: `kubectl -n actions-runners apply -f <your-yaml>.yaml`
- [ ] Keep `spec.agent.limits.maxDuration` strictly below the reusable workflow's `timeout-minutes` (default `60`; e.g. `10m` review, `15m`–`30m` write-branch): when the agent-side duration fires first, the agent exits cleanly, the run is marked failed instead of being SIGKILLed mid-write, the consecutive-kill breaker records `[end:timeout]`, and `save-dirty-workdir` gets a chance to upload the `[WIP patch]` artifact (`agent-wip-issue-<issue>-<run_id>-<attempt>` / `agent-wip-pr-<pr>-<run_id>-<attempt>`).
- [ ] Resuming a failed solve/fix run: trigger `/solve resume [run-id]` or `/fix resume [run-id]` in a comment (or pass `resume_run_id` on `workflow_dispatch`). `reusable-solve-issue.yml` and `reusable-fix-pr.yml` list the non-expired `agent-wip-*-<run_id>-*` artifact (paginated), download and apply `wip.patch` fail-open via `actions/download-artifact` + `git apply`, and pass `allow-dirty: "true"` to the agent step. Callers must grant `actions: read` for artifact discovery and download (a 403 fails open with a warning and falls back to clean-slate). See [REUSABLE_WORKFLOWS.md](REUSABLE_WORKFLOWS.md).
- [ ] Deployments:
  - [ ] **Read-only reviewer** (this checklist's default) — `mode: read-only` (suggest)
  - [ ] **Write-branch author** — `mode: write-branch`, `model: <reasoning-model>`, `limits.maxTokens: 32768`, `limits.maxDuration: 15m`
  - [ ] (Optional) **MCP-bot** — `spec.agent.mcpServerRefs: [name-of-armcp]` (or inline `spec.agent.mcpServers[]`; both shapes accept `projectedToken: {audience}` — a kubelet-projected ServiceAccount token — instead of `authSecretRef`: mutually exclusive with `authSecretRef`, `expirationSeconds` must be 0 (3600s default) or 600–86400, and each deployment should carry its own `spec.runner.serviceAccountName` or doctor WARNs on the shared-SA caveat)
  - [ ] (Optional) **Session-sink** — `spec.agent.sessionSink: {endpoint, authSecretRef}` (or `projectedToken: {audience}`)
  - [ ] (Optional) **In-cluster MCP gateway** — route all runner MCP traffic through the `addons/mcp-gateway` add-on
    ([`charts/agentrunner-mcp-gateway`](../charts/agentrunner-mcp-gateway/README.md)): give each deployment its own
    `spec.runner.serviceAccountName` (the gateway's ACL identity is the projected SA — a shared `default` SA collapses
    per-deployment ACLs and doctor WARNs), then point an `AgenticRunnerMCPServer` (or inline `mcpServers[]`) at the
    gateway Service with `projectedToken: {audience: agentrunner-mcp-gateway}`. The gateway authenticates callers via
    cached `TokenReview`, filters `tools/list` per `(namespace, serviceAccount)` ACL globs (the `serviceAccount`
    selector may be a `path.Match` glob like `arc-runner-*`; the `namespace` selector is one exact namespace or
    the literal `"*"` opt-in for cross-namespace reach — other namespace globs are rejected at load time),
    gates `requireGrantTools`
    behind approvable `ToolGrant` CRs, and emits a structured audit record per `tools/call`. Architecture details:
    [ARCHITECTURE.md](ARCHITECTURE.md#mcp-gateway-optional). Static `authSecretRef` auth stays fully supported.
    Operators running this alongside config-validator-mcp can lock that chart's NetworkPolicy ingress down to the
    gateway pods via `gatewayIngress.{namespaceSelector,podSelector}` in
    [`charts/config-validator-mcp`](../charts/config-validator-mcp/README.md).
  - [ ] (Optional) **Shared build cache** — create an `AgenticRunnerBuildCache` (examples: [build-cache-pvc.yaml](../examples/build-cache-pvc.yaml) for controller-managed or BYO RWX PVC, [build-cache-hostpath.yaml](../examples/build-cache-hostpath.yaml) for dedicated single-tenant/kind node pools) and set `spec.buildCacheRef.name` on your `AgenticRunnerDeployment` to persist `/home/runner/_work/_cache` across ephemeral runner pods (without any GitHub Actions cache API calls or `actions: write` grants; controller-managed PVCs are created once — resize/recreate the PVC directly if growing storage, and avoid `hostPath` in shared multi-tenant clusters).

## 6a. Dynamic egress mode (optional)

Envoy is the always-on egress proxy in every mode, and the default (`static`)
enforces the allowlist inside the generated Envoy route config with no external
dependency. To opt a deployment into dynamic mode
(`spec.agent.egress.mode: dynamic` — decision-point + Envoy sidecar pair,
denial conventions, and topology in
[ARCHITECTURE.md](ARCHITECTURE.md#egress-modes)), work through this checklist:

- [ ] **Deploy the proctor first (TLS + required auth).** Dynamic mode requires
  the proctor + `EgressGrant`
  CRD (`agentrunner.wrossmorrow.org/v1alpha1`) installed in the
  `agentrunner-egress` namespace. The supported install path is the in-repo
  [`charts/agentrunner-egress-proctor`](../charts/agentrunner-egress-proctor/README.md)
  Helm chart: it ships the new-group CRD and runs the proctor with
  **TLS + `--auth-mode=required` (TokenReview), no opt-out** — set
  `apiServerCidr` and `tlsDistributionNamespaces` (see the chart README).
  The sibling [`agentrunner-envoyegress`](https://github.com/wrossmorrow/agentrunner-envoyegress)
  repo (proctor **v0.2.0 or newer**; cert-manager PKI via its
  [`deploy/install-proctor.sh`](https://github.com/wrossmorrow/agentrunner-envoyegress/blob/main/deploy/README.md)
  or its `charts/envoyegress-proctor` chart) remains a **legacy/external**
  source — before migrating off it (or staying on it), check the
  EgressGrant API-group upgrade note in [ARCHITECTURE.md](ARCHITECTURE.md)
  (its own group migration is external to this repo). In v0.2.0 the proctor's
  `:8443` listener is **gRPC-only**: health/metrics moved to `--health-addr`
  (default `:8080`), so update any proctor probes/scrapes that targeted
  `:8443`. agentrunner never installs or reads `EgressGrant` itself — the
  decision-point sidecar only watches the CR in its own namespace, and the
  decision-point's grant-watch informer fails closed without the CRD.
- [ ] **Confirm the proctor CA ConfigMap is distributed.** Each runner
  namespace must carry `ConfigMap/proctor-ca` (key `ca.crt`): v0.2.0's
  decision-point dials the proctor over TLS with that CA pin
  (`--proctor-ca`) plus an audience-`agentrunner-egress-proctor` projected
  ServiceAccount token (`--proctor-token`), and **fails at startup without the
  pair** (the v0.1.0 plaintext fallback is gone). The proctor install
  distributes the CA per caller namespace via
  `TLS_DISTRIBUTION_NAMESPACES` in `deploy/install-proctor.sh` (or a
  trust-manager Bundle) — add every runner namespace to that list, then verify:

  ```sh
  kubectl get configmap proctor-ca -n <runner-namespace> -o jsonpath='{.data.ca\.crt}'
  ```

  `agentrunner-doctor` enforces this with the `k8s.egress_proctor_ca` check
  (FAIL when the ConfigMap or its `ca.crt` key is missing).
- [ ] **Verify the proctor pod labels.** The rendered runner NetworkPolicy
  scopes proctor egress to pods labeled
  `app.kubernetes.io/name=agentrunner-envoyegress` +
  `app.kubernetes.io/component=proctor` (the upstream
  `deploy/proctor-deployment.yaml` pod template labels — verified, not an
  assumption). Confirm your cluster's proctor pods match:

  ```sh
  kubectl get pods -n agentrunner-egress \
    -l app.kubernetes.io/name=agentrunner-envoyegress,app.kubernetes.io/component=proctor
  ```

  This rule is the decision-point sidecars' only egress path to the proctor,
  so a fork or custom chart with different pod labels breaks proctor
  connectivity silently (fail closed): adjust the proctor `podSelector` in
  `pkg/render/render.go` (`buildNetworkPolicy`) to match your deployment.
- [ ] **Set the controller flags** (or the matching
  `controller.*` Helm chart values):
  - `--decision-point-image` (chart `controller.decisionPointImage`) — the
    decision-point ext_proc image.
  - `--envoy-image` (chart `controller.envoyImage`) — the Envoy forward-proxy
    image (default `envoyproxy/envoy:v1.40-latest`).
  - `--egress-proctor-address` (chart `controller.egressProctorAddress`,
    default `agentrunner-envoyegress.agentrunner-egress.svc.cluster.local:8443`)
    — must match where the proctor Service actually lives.
  - `--egress-proctor-ca-configmap` (chart
    `controller.egressProctorCAConfigMap`, default `proctor-ca`) and
    `--egress-proctor-token-audience` (chart
    `controller.egressProctorTokenAudience`, default
    `agentrunner-egress-proctor`) — the v0.2.0 authenticated proctor-dial
    knobs; override only when the CA ConfigMap name or the proctor's
    `--auth-audience` differs from the defaults.
  - `--kubernetes-api-egress-cidrs`
    (chart `controller.kubernetesAPIEgressCIDRs`) — CIDRs of the Kubernetes API
    server(s) the decision-point watches for grants; when empty, the grant-watch
    NetworkPolicy egress rule renders off and dynamic grants will not resolve
    (doctor warns). See the GKE Autopilot runbook below for how to discover
    these CIDRs.
- [ ] **Opt in per deployment**: set `spec.agent.egress.mode: dynamic` on the
  `AgenticRunnerDeployment`(s) that should use it (unset stays `static`). The
  deprecated `spec.agent.egress.backend: envoy` still works as an alias;
  `backend: squid` is rejected (Squid was removed — delete the field).
- [ ] **ext_proc transport defaults to the pod-private UDS**: dynamic-mode
  decision-points serve ext_proc on `/var/run/decision-point/extproc.sock`
  (bootstrap `pipe:` endpoint) — there is no loopback TCP ext_proc listener in
  the pod. Existing dynamic deployments flip transport at their next pod roll
  (envoy and decision-point roll together in the same pod spec; no
  mixed-transport window). To keep the legacy loopback TCP listener, set
  `spec.agent.egress.extProcUnixSocket: false` explicitly.
- [ ] **Clean up pre-rc3 un-prefixed resources after upgrading the controller**
  (only if dynamic-mode deployments ran before the upgrade): the decision-point
  resources are now deployment-name-prefixed, so the old un-prefixed
  `decision-point-server-options` ConfigMap, `agentrunner-envoyegress-decision-point`
  Role/RoleBinding, and `decision-point` ServiceAccount are no longer in the
  desired bundle and are **not** pruned automatically — delete them manually
  (or delete/recreate the deployment, which GCs its owned resources via owner
  references). Delete the stale `decision-point` ServiceAccount **promptly** — until it is
  removed, any pod in the namespace that sets `serviceAccountName: decision-point` keeps
  `get/list/watch` access on egressgrants.
- [ ] **Re-scope existing EgressGrants after upgrading the controller** (only if dynamic-mode
  deployments were granted access before the upgrade): grant scope is
  `{namespace, serviceAccount}`, and the decision-point pods now run as
  `<deployment>-decision-point` instead of the old fixed `decision-point`, so any `EgressGrant`
  (and pending proctor escalation) approved before the upgrade whose `serviceAccount` selector
  names the old SA stops matching — those hosts fail closed
  (`EGRESS_GRANT_SCOPE_MISMATCH`) until the grants are re-created or re-scoped to the new
  per-deployment SA. Find them with `kubectl get egressgrants -A` and inspect each grant's
  serviceAccount selector; re-issue any naming the old `decision-point` SA (e.g. via the
  `/egress-request` comment flow or `proctor approve`).
- [ ] **Migrate pre-rename EgressGrants (v0.7.0-era installs only)**: if your
  grants were created against the old EgressGrant API group (before the
  controller/render/doctor switched to `agentrunner.wrossmorrow.org/v1alpha1`),
  they stop matching on upgrade and dynamic hosts fail closed. Follow the
  "EgressGrant API-group rename" upgrade note in [ARCHITECTURE.md](ARCHITECTURE.md):
  detect the old-group CRDs, apply the in-repo
  `charts/agentrunner-egress-proctor/crds/egressgrants.yaml` CRD, re-issue the
  grants under the new `apiVersion`, roll the dynamic deployments, re-run
  `agentrunner-doctor` (`k8s.egress_grant_crd` must pass), and only then delete
  the old CRDs.
- [ ] **Verify with `agentrunner-doctor`**: with dynamic-mode deployments
  present, the Kubernetes checks
  `k8s.egress_grant_crd` (CRD present — FAIL when missing),
  `k8s.egress_proctor_address` (valid `host:port`),
  `k8s.egress_proctor_ca` (`ConfigMap/proctor-ca` with `ca.crt` present in
  each runner namespace — FAIL when missing), and
  `k8s.kubernetes_api_egress_cidrs` (WARN when empty) run automatically:

  ```sh
  agentrunner-doctor --repo <org>/<repo> \
    --egress-proctor-address <host:port> \
    --kubernetes-api-egress-cidrs <cidr>[,<cidr>...]
  ```

  The strict private block is **default-on** (`--egress-strict-private-block=true`,
  EGR-05b), so no flag is needed for it; doctor emits the
  `k8s.egress_strict_private_block` WARN only when the block is **explicitly
  disabled** (`--egress-strict-private-block=false`, RFC1918 :443 egress stays
  open — see the opt-out guidance in the GKE Autopilot runbook below), and it
  also warns (`k8s.netpol.enforcement`) when `kindnet` is detected in
  `kube-system` because kindnet does not enforce `NetworkPolicy` by default.
  A missing render-managed `<deployment>-egress` `NetworkPolicy` is a FAIL
  (`k8s.netpol.<deployment>`).

### GKE Autopilot runbook

- **Discover the control-plane endpoint CIDRs** for
  `--kubernetes-api-egress-cidrs` (the grant-watch NetworkPolicy egress target):

  ```sh
  gcloud container clusters describe <cluster> --format='value(privateEndpointConfig.gcpPrivateEndpoint, masterAuth.masterVersion)'
  ```

  Pass the master IPv4 range that corresponds to the cluster's endpoint config
  (private endpoint ⇒ the control-plane internal/RFC1918 range; public
  endpoint ⇒ the master's public IPv4 range) as
  `--kubernetes-api-egress-cidrs`.
- **DNS needs no special handling.** The rendered egress NetworkPolicy scopes
  UDP/TCP port 53 to cluster DNS: `kube-system` `kube-dns` pods
  (`namespaceSelector` + `podSelector`) plus the `169.254.20.10` NodeLocal
  DNSCache link-local address — no extra rule is required for Envoy-proxied
  pods. Clusters with custom upstream resolvers (e.g. outside the VPC) add
  their server CIDRs via `--egress-dns-allow-cidrs` (`egressDNSAllowCIDRs`).
  This selector assumes CoreDNS/kube-dns pods carry `k8s-app=kube-dns` in
  `kube-system` (true on GKE/EKS/kubeadm) and that namespaces carry the
  auto-injected `kubernetes.io/metadata.name` label; clusters whose DNS pods
  use different labels get fail-closed DNS egress, and
  `--egress-dns-allow-cidrs` can only add ipBlocks (resolver IPs), not an
  alternative podSelector. This is only the NetworkPolicy half of DNS
  egress; the recursive-tunneling half (`EGR-03`) is closed on gated
  renders by the pod-level DNS lockdown (`dnsPolicy: None` +
  cluster-scoped `dnsConfig.searches` + nameservers pinned via
  `--egress-gate-dns-servers`, see `pkg/render`
  `EgressGateDNSLockdown`), with the residual kube-dns upstream-forwarding
  risk documented in the `EGR-03` row of
  [SECURITY.md](SECURITY.md).
- **Envoy container restrictions are already handled by the render.** GKE
  Autopilot rejects root containers; the render already runs envoy as its own
  non-root uid/gid `101`, and its readiness/startup check is an exec probe
  against the loopback listener (`exec 3<>/dev/tcp/127.0.0.1/10000`) rather than
  a `tcpSocket` port probe (Envoy binds `127.0.0.1:10000` only, so a pod-IP port
  probe fails on GKE). No manual pod-shape edits are needed.
- **Strict private block — default-on (`--egress-strict-private-block`, EGR-05b).** The render now
  blocks by default (deny-by-absence) RFC1918 ranges, the full link-local
  range `169.254.0.0/16` (covering the cloud metadata IP `169.254.169.254/32`),
  and CGNAT `100.64.0.0/10` (RFC 6598, common EKS/GKE/Cilium pod/service CIDRs)
  from the internet egress rule (DNS and the configured Kubernetes-API/proctor
  rules stay open). Consequences for existing deployments:
  - **Dynamic mode:** with empty `--kubernetes-api-egress-cidrs`, the render now
    emits the fail-closed `192.0.2.1/32` placeholder for the grant-watch rule —
    dynamic deployments **must** set the control-plane CIDRs
    (see the runbook step above) or grants can never resolve.
  - **Proctor:** a strict render with a **non-cluster DNS** proctor address has
    no proctor egress path at all (the port cannot be namespace-scoped); keep
    the default cluster DNS proctor address or the decision-point sidecars fail
    closed.
  - **Opt-out / escape hatch:** set `--egress-strict-private-block=false`
    (chart: `controller.egressStrictPrivateBlock: false`) only as an explicit
    opt-out; doctor's `k8s.egress_strict_private_block` WARN then signals that
    choice. Prefer carving specific ranges back out with
    `--egress-private-allow-cidrs` (`egressPrivateAllowCIDRs`, CSV / repeatable)
    for non-K8s private endpoints reached directly over `NO_PROXY` (private-VPC
    gateways, `.internal` hostnames): each allowed CIDR is subtracted from the
    deny list via CIDR splitting (allowing `10.1.0.0/16` keeps `10.0.0.0/8`
    excepted minus `10.1.0.0/16`), while the cloud-metadata `/32`s are never
    carved out (IMDS stays blocked). Malformed entries (e.g. `10.0.0.0/33`)
    are ignored — fail-closed, the corresponding ranges stay blocked — so a
    typo silently keeps the endpoint unreachable; check the rendered
    `except` list if an allowed range still appears blocked. In-cluster
    `<svc>.<ns>.svc...` endpoints
    need neither: `EGR-06` gives them dedicated `namespaceSelector` rules.
    Since EGR-00 the block applies to **all** renders, including the default
    static mode; static renders have no Kubernetes-API-CIDR exception, so a
    private endpoint reached directly (`NO_PROXY`) still needs its CIDR in
    `--egress-private-allow-cidrs` to keep NetworkPolicy egress there.

### Finding the egress access logs

Envoy writes one **structured JSON access-log line per proxied request to its
stdout** in both egress modes (log shape: see
[ARCHITECTURE.md § Egress access logs](ARCHITECTURE.md#egress-access-logs)) —
the audit trail of which host each runner pod actually contacted:

- **Live runner pods:** `kubectl logs <runner-pod> -c envoy` (the Envoy native
  sidecar is named `envoy`). A denied host shows a `"response_code": 403`
  line; an allowed host shows `200` with `upstream_host` set.
- **GKE Autopilot:** container stdout ships to Cloud Logging automatically,
  including after the ephemeral runner pod terminates — query logs for the
  runner namespace and filter by container `envoy` (e.g. in the Cloud Logging
  query builder: `resource.type="k8s_container"` +
  `resource.labels.container_name="envoy"`).
- **Dynamic mode** adds an `egress` metadata field to each line carrying the
  decision-point's caller identity; static mode omits it (no decision-point).

## 6b. Egress-gate rollout (EGR-01, optional)

The opt-in **egress gate** (`EGR-01` 1B-Gate in
[SECURITY.md](SECURITY.md)) replaces the runner pod's `0.0.0.0/0` internet
`NetworkPolicy` rule with a scoped rule to the stateless `egress-gate`
Service: every runner container (`agent`, the stock ARC `runner`, and
`github-auth` — all proxied through the in-pod Envoy at
`127.0.0.1:10000`) tunnels upstream over TLS `CONNECT`, and in-pod Envoy
injects the projected ServiceAccount JWT the gate verifies via `TokenReview`.
With the gate flags **unset**, renders stay byte-identical to the
pre-gate posture (direct `0.0.0.0/0` egress preserved).

Rollout order (each step must land before the next):

- [ ] **Deploy `addons/egress-gate` first**, per
  [`addons/egress-gate/README.md`](../addons/egress-gate/README.md):
  build/ship the image (`just containerize-egress-gate tag=<tag>` or
  `go run ./cmd/egress-gate gen-cert` for local TLS material), apply the
  `addons/egress-gate/deploy/` manifests, and fill in the gate's own
  `NetworkPolicy` TODOs (runner-namespace peer label + kube-apiserver
  endpoint CIDRs for `TokenReview`). Do **not** roll out with the shipped
  `192.0.2.1/32` TEST-NET-1 placeholder CIDR in the gate policy: it
  blackholes the gate's `TokenReview` dials and every gated CONNECT tunnel
  fails authentication (doctor catches this with the
  `k8s.egress_gate.netpol.api_cidr` FAIL before you flip the flags).
- [ ] **Publish the gate CA** as a ConfigMap with a `ca.crt` key in each
  runner namespace (the name you pass via `--egress-gate-ca-configmap`).
- [ ] **Label every runner namespace** as a gate peer — the gate's ingress
  `NetworkPolicy` admits tunnels only from namespaces carrying
  `agentrunner.io/egress-gate-peers: "true"`:

  ```sh
  kubectl label namespace <runner-namespace> agentrunner.io/egress-gate-peers=true
  ```

- [ ] **Set the five controller flags** (or the matching Helm values —
  `egressGateAddress`/`egressGateNamespace`/`egressGateCAConfigMap`/
  `egressGateAudience`/`egressGateDnsServers`):

  ```text
  --egress-gate-address=egress-gate.egress-gate.svc:8443
  --egress-gate-namespace=egress-gate
  --egress-gate-ca-configmap=egress-gate-ca
  --egress-gate-audience=agentrunner-egress-gate
  --egress-gate-dns-servers=169.254.20.10,10.96.0.10
  ```

  `--egress-gate-dns-servers` lists the cluster DNS resolver IPs pinned as
  `dnsConfig.nameservers` on gated pods (required — `dnsPolicy: None` has no
  node-resolver fallback): the GKE NodeLocal DNSCache link-local address
  `169.254.20.10` and/or the kube-dns/CoreDNS Service ClusterIP (adjust the
  example to the cluster's actual values).

  A namespace embedded in a cluster-scoped address (`<svc>.<ns>.svc`)
  overrides `--egress-gate-namespace` for both the `NetworkPolicy` rule and
  the gate's TLS SNI. Once set, rendered `NetworkPolicy` manifests carry no
  `0.0.0.0/0` anywhere: all egress rides the gate tunnel, and the GitHub
  Actions service domains ARC needs (`github.com`, `api.github.com`,
  `codeload.github.com`, `*.actions.githubusercontent.com`, results-receiver /
  pipelines subdomains, and `*.blob.core.windows.net` for artifact/cache SAS
  URLs) are allowlisted in the in-pod Envoy automatically.

  Renders also apply the `EGR-03` DNS lockdown to every runner pod:
  `dnsPolicy: None` plus a `dnsConfig` that pins `nameservers` to the
  operator-supplied cluster DNS IPs (`--egress-gate-dns-servers` — the
  kube-dns/CoreDNS Service ClusterIP and/or the GKE NodeLocal DNSCache
  link-local address `169.254.20.10`, the same targets the `EGR-02`
  `NetworkPolicy` rule scopes port 53 to) and confines search domains to
  `<ns>.svc.cluster.local` / `svc.cluster.local` / `cluster.local` (`ndots`
  pinned to `5`). The nameserver pins are mandatory: kubelet gives
  `dnsPolicy: None` pods an **empty** base DNS config (no fallback to the
  node resolver), so gated renders fail closed without
  `--egress-gate-dns-servers`. Proxied hostnames no longer resolve in-pod
  (CONNECT tunnels ride end-to-end and `egress-gate` dials upstream by
  name); only cluster-internal names still resolve. Residual: kube-dns
  itself still forwards external queries upstream, so full closure of DNS
  tunneling needs the cluster DNS confined too (e.g. a `cluster.local`-only
  CoreDNS view for runner namespaces) — see the `EGR-03` row in
  [SECURITY.md](SECURITY.md).
- [ ] **Check external non-443 endpoints before flipping the flags:** with
  `0.0.0.0/0` gone, only the gate tunnel remains — and the tunnel always
  rides port 443 (`--allowed-ports=443` on the gate by default). In-cluster
  endpoints keep their own `namespaceSelector` `NetworkPolicy` rules, but an
  **external** (non-cluster) session-sink/gateway endpoint on a custom port
  (e.g. `:8443`) — or an `http://` endpoint on the implicit `:80` (no
  explicit port) — becomes unreachable under gating (the ungated internet
  rule is 443-only too: ungated renders already hard-fail external
  `http://` endpoints on implicit/explicit `:80` per issue #310, since the
  `NoPort80` netpol rule would blackhole them). Doctor now flags the gated
  shapes: with the gate flags set, any configured endpoint (gateway,
  session-sink, inline MCP servers) whose host is not an in-cluster Service
  FQDN and that rides a port the gate would not allow — an explicit non-443
  port or the implicit `:80` of an `http://` URL — WARNs as
  `k8s.egress_gate.external_non443_endpoint`. Either move such endpoints
  in-cluster (or to `https://`), add the port to the gate's
  `--allowed-ports`, or keep the deployment in static, ungated mode until
  then.
- [ ] **Check external *credentialed* endpoints before flipping the flags:**
  endpoints carrying an `authSecretRef` or `projectedToken` (gateway,
  session-sink, MCP) route their bearer token through the in-pod `:10001`
  credential proxy, which
  dials the upstream directly from envoy — under gating the `0.0.0.0/0`
  rule is gone, and the gate cannot be the path instead: it tunnels only
  raw CONNECT bytes, which cannot carry the `Authorization` header Envoy
  injects per request (issue #329 — there is no gate-tunneled shape for
  these upstreams). Gated renders therefore hard-fail external
  (non-loopback, non-cluster-Service-FQDN) credentialed endpoints, and
  doctor reports the same condition as
  `k8s.egress_gate.credentialed_external_endpoint` (FAIL). Move such
  endpoints to in-cluster Services (which keep their `EGR-06` rules) or
  keep the deployment ungated; tokenless endpoints are unaffected.
- [ ] **Re-render / redeploy every `AgenticRunnerDeployment`** so the new
  `NetworkPolicy`, proxy env, and allowlist land, then **verify with
  `agentrunner-doctor`** — pass the same `--egress-gate-address` /
  `--egress-gate-namespace` flags. Doctor's `k8s.egress_gate*` checks FAIL
  when the gate `Service`/endpoints are missing, a runner namespace is
  unlabeled, a rendered `NetworkPolicy` still contains `0.0.0.0/0`, or the
  gate's own `NetworkPolicy` still carries the `192.0.2.0/24` TEST-NET-1
  kube-apiserver placeholder CIDR (`k8s.egress_gate.netpol.api_cidr`) or no
  rule at all permitting TCP 443/6443 to the kube-apiserver endpoints
  (`k8s.egress_gate.netpol.api_rule`), WARN when `k8s.egress_gate.dns_lockdown.*`
  spots a stale `AutoscalingRunnerSet` predating the `EGR-03` DNS lockdown or
  an external endpoint on a port the gate would not allow — an explicit
  non-443 port or the implicit `:80` of an `http://` URL
  (`k8s.egress_gate.external_non443_endpoint`), FAIL on an external
  credentialed endpoint with no egress path under gating
  (`k8s.egress_gate.credentialed_external_endpoint` — the render hard-fails
  such deployments too), WARN when the gate's own
  `NetworkPolicy` is missing entirely (`k8s.egress_gate.netpol` — the gate
  itself would be unconfined), and WARN on the reverse drift (gate deployed
  while the flags are unset).

> **CNI caveat:** default kind (kindnet) does not enforce `NetworkPolicy`, so
> the replacement rule itself needs Calico/Cilium or a GKE Autopilot cluster
> to be exercised (see [KIND_TESTING.md](KIND_TESTING.md)); the proxy-path
> portion (proxy env + allowlist + gate tunnel) is testable on default kind.
>
> **Dynamic-mode allowlist caveat:** the decision-point's `--allow` args are
> treated as exact-match hosts, so the wildcard entries above
> (`*.actions.githubusercontent.com` beyond the two spelled-out subdomains,
> `*.blob.core.windows.net`) may not match there even though static mode
> handles them via Envoy suffix matching. In practice this means
> `actions/upload-artifact` / `actions/cache` in **dynamic** mode dial
> `<account>.blob.core.windows.net` SAS hosts that cannot be pre-enumerated
> and can be denied unless the decision-point build is confirmed to support
> wildcard `--allow` entries or an `EgressGrant` covering the Blob hosts is
> issued. Verify artifact upload/download in dynamic mode during the kind
> smoke test (issue #283 Verification) before rolling the flags out there.

### Optional: ALS egress sink (`--egress-sink-address`)

Beyond the container-stdout access log, renders can optionally stream every
outbound CONNECT/HTTP event to an Envoy gRPC
`AccessLogService` (ALS) receiver — the wire contract sketched in
[future-addons.md §3.4](notes/future-addons.md) (ratified in issue #324). It
is **default off**: with `--egress-sink-address` (Helm
`controller.egressSinkAddress`) unset, renders are byte-identical to the
pre-sink posture. The sink works in **every mode** (static, dynamic, and with
the egress-gate flags on either) — it is not tied to gating.

- Set `--egress-sink-address=egress-sink.<ns>.svc:50051` (an h2c gRPC ALS
  receiver; `--egress-sink-namespace` / Helm `controller.egressSinkNamespace`
  only matters when the address host is not a `<svc>.<ns>.svc...` cluster
  name) — and pass the mirror flags to `agentrunner-doctor` so its option
  surface matches the controller.
- **Fail-open semantics:** Envoy drops ALS logs when the sink is unreachable —
  egress is **never blocked by sink health**. Treat the sink as an audit
  channel, not a control plane: if it is down you lose the queryable audit
  trail, but runner egress keeps flowing (the stdout access log keeps working
  regardless — the ALS entry is appended alongside it, never replacing it).
- **Attribution limitation:** the ALS `StreamAccessLogs` requests carry
  `node.id = "<ns>.<deployment-name>"` plus
  `node.metadata = {namespace, deployment}` — **per-deployment** attribution,
  because the bootstrap comes from a per-deployment ConfigMap. Tamper-proof
  **per-pod** attribution is the egress-gate's job (per
  [future-addons.md §3.4](notes/future-addons.md)).
- The rendered `NetworkPolicy` gains a scoped rule for the sink port
  (`namespaceSelector` sink namespace + `podSelector
  app.kubernetes.io/name: egress-sink`) in every mode — required even under
  gating and the default-on strict private block, because the sink ClusterIP
  is RFC1918.

**Installing the reference receiver:**

1. Install the `charts/egress-sink` chart (the pod label
   `app.kubernetes.io/name: egress-sink` and the `appProtocol:
   kubernetes.io/h2c` Service port it renders are what the rule above and
   Envoy's h2c dial depend on — install the default render, or re-point
   both if you override `nameOverride`):

   ```sh
   helm install egress-sink ./charts/egress-sink \
     --namespace egress-sink --create-namespace
   ```

2. Set `controller.egressSinkAddress: egress-sink.egress-sink.svc:50051` on
   the controller (the render/flag wiring already landed — issue #324):

   ```sh
   helm upgrade agentrunner-controller \
     oci://ghcr.io/wrossmorrow/charts/agentrunner-controller \
     --namespace agentrunner-system \
     --set controller.egressSinkAddress=egress-sink.egress-sink.svc:50051
   ```

3. Verify records: run any job (one allowlisted host and one denied host is
   the smoke-test shape — see [KIND_TESTING.md](KIND_TESTING.md) §9), then
   check the sink pod's stdout JSONL — one record per outbound
   CONNECT/HTTP entry, with authority, response code/flags, byte counts,
   duration, upstream host, `node_id` attribution, and (in dynamic mode)
   the `egress` decision metadata:

   ```sh
   kubectl -n egress-sink logs deploy/egress-sink | tail -5
   ```

> **Note:** the `agentrunner-egress-sink` image is published by the
> `images-addons.yml` CI image-build job (added in PR #341; multi-arch,
> GHCR). For development, build locally with
> `just containerize-egress-sink tag=<tag>` and pin `image.tag` (see
> `charts/egress-sink/README.md`).

### Optional: In-pod GitHub broker (`--gh-broker`, EGR-15b 2b)

An opt-in rewiring that removes the direct `gh`/`git` credential path from the
`agent` container: instead of mounting `/tokens/token`, the agent gets
`AGENTRUNNER_GH_BROKER_URL=http://127.0.0.1:8585` and every `gh`/`git`
credential use goes through the in-pod gh-broker (`cmd/gh-broker`, wired into
the `github-auth` sidecar via `GH_BROKER_MODE` + `GITHUB_REPO_NAME`). The
broker enforces a repo-pinned, method/mode-gated allowlist and re-sanitizes
outbound bodies server-side; `gh-shim.sh` in the toolchain image becomes a
thin client of that surface. See the `EGR-15b`/`EGR-14b` rows and the Pitfall
#6 decision record in [SECURITY.md](SECURITY.md).

- Enable per-deployment with `spec.agent.githubBroker: true` on the
  `AgenticRunnerDeployment` (CRD field `githubBroker`), or mirror it
  controller/doctor-wide with `--gh-broker` (chart:
  `controller.ghBroker`) — mirroring the egress-gate flag pattern. Renders
  stay byte-identical for broker-off deployments.
- The broker requires a **repo-level** `spec.runner.githubConfigUrl`
  (`https://github.com/<owner>/<repo>`); render and doctor fail closed on an
  org-level URL because the broker pins its allowlist to one repo.
- The broker capability mode defaults to the agent mode (write for
  write-branch, read-only otherwise) and can be overridden per deployment
  with `spec.agent.githubBrokerMode: read-only|write|release|release-draft`.
  Modes are **cumulative**: `release` adds the draft-release endpoints on top
  of `write` (a legacy write-superset kept unchanged for existing
  deployments), so `release` on a read-only agent also grants broker-mediated
  pushes and PR creation on the pinned repo; `release-draft` adds only the
  draft-release endpoints on top of `read-only` and is the least-privilege
  choice for release-notes runners. The mode is only honored when
  the broker is enabled for the deployment (`spec.agent.githubBroker: true`
  or the controller `--gh-broker` flag); with the broker off, a configured
  `githubBrokerMode` is silently inert (legacy token-mount render).
- The `github-auth` sidecar must run a broker-capable image; doctor's
  `k8s.gh_broker.<deployment>` checks FAIL a broker-on deployment whose
  `agent` container still mounts `gh-token`, lacks
  `AGENTRUNNER_GH_BROKER_URL`, or whose `github-auth` container lacks
  `GH_BROKER_MODE` wiring.
- **Image prerequisite:** the broker-capable `github-auth` image (one that
  ships `cmd/gh-broker`) must actually be deployed before enabling this.
  On a non-broker-capable image the agent has no `gh-token` mount and
  nothing listens on `127.0.0.1:8585`, so all GitHub access — `gh` calls
  via the shim, and the broker-routed git fetch/push path in write modes —
  fails for that deployment. Doctor's `k8s.gh_broker.*` checks validate the
  render shape (env/mounts), not broker liveness, so they still pass in
  that state; pin the image tag that ships the broker.
- The broker listens on plain HTTP loopback: it is reachable by every
  container in the pod netns by design (the pod is the trust boundary and the
  broker's own allowlist is the enforcement surface — EGR-15a/15b rows in
  SECURITY.md). Do not expose the port outside the pod.

## 7. Verify with agentrunner-doctor

Run after the Apps are wired and the CRDs are applied:

```sh
# full check (k8s included) — default timeout 60s
agentrunner-doctor --repo <org>/<repo>

# GitHub-side only (e.g. before the cluster is up)
agentrunner-doctor --repo <org>/<repo> --skip-k8s

# JSON output for CI / scripting
agentrunner-doctor --repo <org>/<repo> --json

# strict (fail on warnings)
agentrunner-doctor --repo <org>/<repo> --strict
```

Expected output groups (exit code 0 = no failures; exit 1 = failures or
warnings under `--strict`; exit 2 = usage/fatal errors):

- **GitHub — repo settings** — branch ruleset with ≥1 approving review; allow auto-merge
- **GitHub — workflows** — `agent-review/solve-issue/fix-pr/automerge` present
- **GitHub — vars & secrets** — `AGENT_REVIEW_BOT_LOGIN`, `MERGE_BOT_APP_ID`/`MERGE_BOT_PRIVATE_KEY`
- **GitHub — automerge policy** — `.github/automerge-policy.json` parses; `dryRun`, `requireAgentAudit`, `optInLabel`, `maxChangedFiles`, `maxChangedLines` sane
- **Kubernetes — refs** — toolchain, secrets, configmaps, MCP refs resolve; ARC runnersets present and mode-matched to their callers

Optional flags: `--branch` (default repo default branch), `--namespace` (default all), `--kube-context`, `--timeout` (default 60s), `--json`, `--strict`.

## 7a. Scaffold via `--init`

Use the onboarding mode to plan (and optionally apply) the GitHub-side setup in one pass:

```sh
# dry-run (default): print the plan; zero mutations, no files written
agentrunner-doctor --init --repo <org>/<repo> --skip-k8s

# review-only values that can also be set
agentrunner-doctor --init --repo <org>/<repo> --review-bot-login 'review-bot[bot]' --merge-bot-app-id <app-id>

# apply: execute the planned repo settings, labels and Actions variables, and
# write the scaffolding files (skip-safe; --force overwrites)
agentrunner-doctor --init --apply --write-workflows-dir . \
  --workflow-ref v0 --review-bot-login 'review-bot[bot]'
```

`--init` writes the five core caller workflows (`agent-review.yml`, `agent-solve-issue.yml`,
`agent-fix-pr.yml`, `agent-automerge.yml`, `agent-sync-prs.yml`) and `.github/automerge-policy.json` (dryRun: true,
`allowedBranchPrefixes: ["bot/"]`) into the target directory — nothing is mutated remotely
without `--apply`. Dry-run is the default and performs zero remote or local mutations. Passing `--force` on an already-onboarded repo refreshes existing caller workflows cleanly (for example to adopt `agent-sync-prs.yml` and updated inputs). (Optional sixth caller `agent-chain-issues.yml` is copied manually when opting in to chained issue solving.)

> `agentrunner-doctor` requires the core four `agent-*.yml` callers and automatically validates `agent-sync-prs.yml` when present (without warning repos that have not enabled sync yet).

## 8. Automerge ramp-up (staging, then prod)

The checked-in `.github/automerge-policy.json` defaults to `dryRun: false`.
Follow the ramp-up before relying on auto-merge:

- [ ] **Phase 1 — dry run**: set `dryRun: true` in `.github/automerge-policy.json`, commit, verify the policy gate and audit summaries on the first real PRs (`agent-automerge.yml` run logs show `would-merge` / audit result)
- [ ] **Phase 2 — 1–2 real PRs**: after a few PRs complete with `dryRun: true`, verify the policy decision matches the human gut-feel call (allow/decline) and that the audit summary mentions any gaps
- [ ] **Phase 3 — auto-merge on**: confirm GitHub Settings → General → Allow auto-merge (on); confirm the branch ruleset requires at least one approving review and that the review bot + merge bot are in the required-checks list (if your policy requires `review-bot-login`)
- [ ] **Phase 4 — flip the switch**: set `dryRun: false`, observe the next 1–2 PRs merge via native auto-merge (squash, delete-branch, match head commit)

## Resource & timeout sizing (GKE Autopilot)

- **Compiled toolchains (Go/Rust/Java)**: budget `memory: 4Gi` at the request level and more than the default 1 GiB ephemeral-storage; raise to `memory: 4Gi`–`8Gi` and `ephemeral-storage: 8Gi+` in the toolchain's `resources.requests/limits`. On GKE Autopilot, a default ~1 GiB ephemeral-storage reservation (the platform default pod budget) can evict compiled-toolchain pods mid-build; raise ephemeral-storage and memory before running repo-wide lints or full builds.
- **Toolchain `resources` size the agent sidecar only**: the helper sidecars (`envoy`, `decision-point` (dynamic mode only), `github-auth`) and the stock `runner` container get fixed, intentionally small, non-configurable requests/limits from `pkg/render` (they only wait for jobs / proxy traffic). Build headroom therefore has to come from the toolchain — and if the toolchain omits `resources` entirely, the agent renders with no `resources` block at all and GKE Autopilot's platform defaults (500m CPU / 2Gi memory / 1Gi ephemeral-storage) apply, so set `resources` on every toolchain running on Autopilot.
- **The ARC `listener` container gets a rendered `spec.listenerTemplate`**: without one, GKE Autopilot bills the AutoscalingRunnerSet listener Deployment at its platform default 500m CPU / 2Gi per listener (~500× its actual usage). `pkg/render` now always emits `spec.listenerTemplate` with a fixed small block (requests 50m CPU / 64Mi memory / 64Mi ephemeral-storage, limits 200m / 128Mi / 64Mi). Override it per deployment with `spec.runner.listenerResources` (requests/limits pass through verbatim, toolchain-pass-through style) for clusters whose Autopilot machine-family constraints differ. Existing `AutoscalingRunnerSet`s pick up the new default on controller re-render/re-apply.
- **Reasoning models on write-branch author deployments**: set `spec.agent.limits.maxTokens: 32768` and `spec.agent.limits.maxDuration: 15m`. Reasoning-heavy models can consume most of the budget before the workspace-write stage; the doctor warns when `maxTokens < 16384` (default 32768 is well above that floor).
- **Reviewer agents**: `maxDuration: 10m` (the worked example) with `maxTurns: 25` and `maxTokens` left at the default is usually sufficient for read-only reviews.
- **Opt-in escalation for stuck PRs (`reusable-fix-pr.yml`)**: set `escalation-rounds: "1"` and `escalation-runner: <read-only-runner>` (plus optional `escalation-review-model` / `escalation-fix-model`) in `agent-fix-pr.yml` to run a read-only advisory triage and targeted fix round when `max-iterations` is reached, delaying `needs-human` until escalation is exhausted or finds nothing actionable. Requires `status-comments: true` (the sticky timeline enforces the lifetime cap) and any override model listed in `spec.agent.allowedModels` on the target deployment. See [REUSABLE_WORKFLOWS.md](REUSABLE_WORKFLOWS.md#escalating-review-and-solution-opt-in).

## Egress allowlist quirks

- **`proxy.golang.org` redirects** — Go module proxy traffic redirects to `storage.googleapis.com` (e.g. for the actual `.zip` payload). The allowlist must include `storage.googleapis.com` in addition to `proxy.golang.org`, otherwise the agent gets an Envoy 403 partway through `go mod download`. (`sum.golang.org` is only consulted for the checksum verification step; keep it.)
- **Leading-dot wildcard entries are rejected** — use the `*.`-prefix form (`*.example.com`); render validation rejects entries like `.example.com` at apply time. With the Envoy allowlist, apex and wildcard are separate allowlist entries: `example.com` and `*.example.com` match different hosts, so list both when you need both.
- **Session-sink / MCP hosts** — the host from `spec.agent.sessionSink.endpoint` / `mcpServers[].url` is added to the Envoy allowlist automatically whether the endpoint is external or in-cluster; in-cluster hosts are additionally put into `NO_PROXY` (so they bypass the proxy — the allowlist entry is redundant for them).
- **Pin the expected hosts** — the platform only enforces what the allowlist says; add every host the agent needs (plus the redirect target) rather than loosening the proxy.

## Related docs

- [REUSABLE_WORKFLOWS.md](REUSABLE_WORKFLOWS.md) — reusable workflow inputs/outputs, `@v0` vs `@vX.Y.Z` pinning
- [KIND_TESTING.md](KIND_TESTING.md) — local kind testing (two required GitHub Apps)
- [ARCHITECTURE.md](ARCHITECTURE.md) — isolation boundary, CRD schemas, migration, token separation
- [README.md](../README.md) — platform overview
- [FUTURE.md](../examples/FUTURE.md) — roadmap (schema-verification checks, usage-sink query API, deploy-verify sidecar, audit history)
