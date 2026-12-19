# Tutorial 2: Turn On the Autonomous Loop

**Goal:** Extend your Tutorial 1 setup into the full 5-stage autonomous loop: **label an issue → agent opens a PR → reviewer reviews → author fixes findings → policy-gated automerge**.

**Prerequisite:** Complete [Tutorial 1: Your First PR Review Bot](/tutorials/01-first-review-bot) first so your cluster, ARC v2, `agentrunner-controller`, and `my-repo-review` runner are already working.

---

## Why Separate GitHub Apps?

`agentrunner` enforces **separation of powers** at GitHub's edge using three distinct bot identities:

| Role | GitHub App Permissions | Where Credentials Live |
| :--- | :--- | :--- |
| **Review Bot** *(from Tutorial 1)* | `Contents: Read`, `Pull requests: Read & write` | K8s Secret (`review-app-pem`) |
| **Author Bot** *(new)* | `Contents: Read & write`, `Pull requests: Read & write` (**no** `Workflows: write`, no `Issues: write`) | K8s Secret (`author-app-pem`) |
| **Merge Bot** *(new)* | `Contents: Read & write`, `Pull requests: Read & write`, `Issues: Read & write` (so `Closes #N` is honored on automerge), `Actions: Read-only` (used by `agent-sync-prs.yml`) | GitHub Actions (`MERGE_BOT_APP_ID` + `MERGE_BOT_PRIVATE_KEY`) |

Because `author-bot` cannot approve its own PRs, cannot touch `.github/workflows/**`, and cannot merge past your branch ruleset, no single compromised agent run can land unreviewed code on `main`.

---

## Step 1: Add the Author Runner in Kubernetes

Create the `author-app-pem` Secret in `actions-runners`:

```bash
kubectl -n actions-runners create secret generic author-app-pem \
  --from-file=private-key.pem=./author-app.pem
```

Apply a `write-branch` `AgenticRunnerDeployment` alongside your existing review deployment:

```yaml
# deployment-author.yaml
apiVersion: agentrunner.wrossmorrow.org/v1alpha1
kind: AgenticRunnerDeployment
metadata:
  name: my-repo-author
  namespace: actions-runners
spec:
  toolchainRef:
    name: golang
  runner:
    githubConfigUrl: https://github.com/owner/repo
    githubConfigSecret: arc-github-auth
    runnerScaleSetName: my-repo-author
    minRunners: 0
    maxRunners: 2
  agent:
    mode: write-branch
    model: your-model-name
    gateway:
      endpoint: https://your-model-gateway.example.com/v1
      authSecretRef:
        name: gateway-auth
    githubAppRef:
      name: author-bot   # AgenticRunnerGitHubApp with intent: author + privateKeySecretRef: author-app-pem
    limits:
      maxTurns: 60
      maxDuration: 20m
      maxTokens: 16384
```

*(Create `AgenticRunnerGitHubApp/author-bot` with `spec.intent: author`, your Author Bot `appId`/`installationId`, `privateKeySecretRef.name: author-app-pem`, and `verify.enabled: true` — mirroring `github-app-review.yaml` from Tutorial 1. Inline `githubApp*` fields remain supported if you prefer.)*

Apply and verify both scale sets exist:

```bash
kubectl apply -f github-app-author.yaml -f deployment-author.yaml
kubectl -n actions-runners get argapp,ard,autoscalingrunnersets
```

---

## Step 2: Configure GitHub Repo Secrets & Branch Ruleset

In your repository settings on GitHub:

1. **Merge Bot credentials** (Settings → Secrets and variables → Actions):
   - **Variable** `MERGE_BOT_APP_ID`: your Merge Bot App ID
   - **Secret** `MERGE_BOT_PRIVATE_KEY`: your Merge Bot private key PEM
   - **Variable** `AGENT_REVIEW_BOT_LOGIN`: your Review Bot login (e.g. `my-review-bot[bot]`)
2. **Branch Ruleset on `main`:**
   - Require pull requests before merging with at least **1 approving review** (and dismiss stale approvals on new pushes).
   - Require your CI status check(s) to pass.
   - Do **not** grant `author-bot` bypass permissions; grant `merge-bot` permission to merge approved PRs.

---

## Step 3: Scaffold Workflows & Policy With `agentrunner-doctor`

Run `agentrunner-doctor --init` from the root of a local checkout of `owner/repo` to preview (dry-run) the labels, variables, workflows, and `.github/automerge-policy.json` it will configure:

```bash
# Dry-run preview (zero mutations)
./agentrunner-doctor --init --repo owner/repo --namespace actions-runners \
  --review-runner my-repo-review \
  --author-runner my-repo-author \
  --review-bot-login 'my-review-bot[bot]' \
  --merge-bot-app-id "<MERGE_BOT_APP_ID>"
```

When the plan looks right, add `--apply --write-workflows-dir .`:

```bash
./agentrunner-doctor --init --apply --write-workflows-dir . \
  --repo owner/repo --namespace actions-runners \
  --review-runner my-repo-review \
  --author-runner my-repo-author \
  --review-bot-login 'my-review-bot[bot]' \
  --merge-bot-app-id "<MERGE_BOT_APP_ID>"
```

This creates the five core caller workflows and policy file:
- `.github/workflows/agent-solve-issue.yml` (triggers on `/solve` comments or manual `workflow_dispatch`)
- `.github/workflows/agent-review.yml` (reviews every PR)
- `.github/workflows/agent-fix-pr.yml` (fixes `REQUEST_CHANGES` / `/fix` comments)
- `.github/workflows/agent-sync-prs.yml` (rebases open bot PRs onto `main` when needed)
- `.github/workflows/agent-automerge.yml` (merges only when policy + CI + review approval all pass)
- `.github/automerge-policy.json` (starts in `"dryRun": true` — flip it to `false` once you trust the loop; requires `bot/` branch prefix, `automerge` opt-in label, max changed files/lines, and blocks `.github/**` and `**/CODEOWNERS` — add stricter paths like `**/go.mod` to `blockedPaths` yourself if desired)

Commit and push those files to `main`, then verify everything is green:

```bash
./agentrunner-doctor --repo owner/repo --namespace actions-runners --strict
```

---

## Step 4: Run Your First Autonomous Issue

1. Open a small, well-scoped GitHub issue in `owner/repo` (for example, adding a unit test or fixing a small bug).
2. Comment `/solve` on the issue (and optionally add the **`automerge`** label if you flipped `"dryRun": false` in `.github/automerge-policy.json` and want hands-off merge once approved).
3. Watch the loop run end-to-end:
   - `agent-solve-issue.yml` runs on `my-repo-author`, pushes `bot/issue-<N>`, and opens a PR.
   - `agent-review.yml` runs on `my-repo-review` and posts a verdict.
   - If the reviewer requests changes, `agent-fix-pr.yml` fixes them on `bot/issue-<N>` and re-triggers review.
   - Once CI passes and `my-review-bot[bot]` posts `APPROVE`, `agent-automerge.yml` validates `.github/automerge-policy.json` and merges the PR via `merge-bot`.

::: tip Optional: Escalating stuck PRs before `needs-human`
By default, if a PR hits `max-iterations` (3) review/fix rounds, `reusable-fix-pr.yml` stops and adds the `needs-human` label. To give stuck PRs one fresh-eyes pass on a stronger model before paging a human, add four inputs to `.github/workflows/agent-fix-pr.yml` (requires `status-comments: true` and the stronger model(s) listed in `spec.agent.allowedModels` on the corresponding `AgenticRunnerDeployment`):

```yaml
    with:
      runner: my-repo-author
      # ... existing inputs ...
      escalation-rounds: "1"
      escalation-runner: my-repo-review          # read-only scale-set
      escalation-review-model: <stronger-model>  # triages threads & solution direction
      escalation-fix-model: <fix-model>          # optional; defaults to model
```

The escalation agent runs **read-only** (`output: stdout`), writes a validated JSON fix directive as a workflow artifact (never read from PR comments), and hands it to `my-repo-author` for one targeted fix round — only adding `needs-human` if escalation is exhausted or finds nothing actionable.

Both `/solve` and `/fix` also include a **consecutive-kill circuit breaker** (`max-consecutive-failures`, default `"2"`): if the same issue or PR hits daemon `maxTurns` or `maxDuration` twice in a row, hydration stands down, adds `needs-human`, and posts a one-time scope-split note instead of burning another budget (bypassable once with `/solve force`, `/fix force`, or `force: true` on `workflow_dispatch`).
:::

---

## Next Step

Before running autonomous agents on sensitive production repositories, harden the pod network and GitHub credential boundaries in **[Tutorial 3: Production Security Hardening](/tutorials/03-production-security)**.
