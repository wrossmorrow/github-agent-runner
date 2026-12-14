# Tutorial 1: Your First PR Review Bot

**Goal:** Wire up a sandboxed AI PR reviewer on one GitHub repository and watch it post its first review.

**Prerequisite:** Complete [Tutorial 0: Prerequisites & Cluster Setup](/tutorials/00-prerequisites) so ARC v2, `agentrunner-controller`, `arc-github-auth`, `gateway-auth`, and `agentrunner-doctor` are ready.

---

## Step 1: Create the Review Bot GitHub App & Secret

Create a GitHub App for PR reviews (installed on your target repository `owner/repo`) with minimal read-only permissions:
- `Contents: Read`
- `Pull requests: Read & write`
- `Metadata: Read`

Store its private key in your runner namespace:

```bash
kubectl -n actions-runners create secret generic review-app-pem \
  --from-file=private-key.pem=./review-app.pem
```

---

## Step 2: Apply a Toolchain & Review Deployment

Pick a prebuilt toolchain image (`agentrunner-golang`, `agentrunner-python`, `agentrunner-rust`, or `agentrunner-java`; you can use `:latest` or pin a minor/release tag such as `:1.27-0.7.0`). Here is a Go example:

```yaml
# toolchain-golang.yaml
apiVersion: agentrunner.wrossmorrow.org/v1alpha1
kind: AgenticRunnerToolchain
metadata:
  name: golang
spec:
  image: ghcr.io/wrossmorrow/agentrunner-golang:latest
  egressAllowlist:
    - proxy.golang.org
    - sum.golang.org
    - storage.googleapis.com
  # Recommended on GKE Autopilot (which defaults to 1Gi ephemeral storage):
  # pod-local GOCACHE + repo checkout can exceed 1Gi during `go test -race`.
  resources:
    requests:
      ephemeral-storage: 6Gi
    limits:
      ephemeral-storage: 6Gi
```

Create one `read-only` `AgenticRunnerDeployment` for your repository (replace `owner/repo`, your Review Bot App IDs, and your model gateway endpoint/model):

```yaml
# deployment-review.yaml
apiVersion: agentrunner.wrossmorrow.org/v1alpha1
kind: AgenticRunnerDeployment
metadata:
  name: my-repo-review
  namespace: actions-runners
spec:
  toolchainRef:
    name: golang
  runner:
    githubConfigUrl: https://github.com/owner/repo
    githubConfigSecret: arc-github-auth
    runnerScaleSetName: my-repo-review
    minRunners: 0
    maxRunners: 2
  agent:
    mode: read-only
    model: your-model-name
    gateway:
      endpoint: https://your-model-gateway.example.com/v1
      authSecretRef:
        name: gateway-auth
    githubAppId: "<REVIEW_APP_ID>"
    githubAppInstallationId: "<REVIEW_INSTALL_ID>"
    githubAppSecretRef:
      name: review-app-pem
    limits:
      maxTurns: 40
      maxDuration: 15m
```

Apply both manifests and confirm the controller reconciled an ARC `AutoscalingRunnerSet`:

```bash
kubectl apply -f toolchain-golang.yaml -f deployment-review.yaml
kubectl -n actions-runners get ard,autoscalingrunnersets
```

---

## Step 3: Add the Review Workflow to Your Repo

Add `.github/workflows/agent-review.yml` to `owner/repo` on your default branch:

```yaml
name: Agent Review

on:
  pull_request:
    types: [opened, synchronize, reopened, ready_for_review]

permissions:
  contents: read
  pull-requests: write

jobs:
  review:
    uses: wrossmorrow/github-agent-runner/.github/workflows/reusable-review.yml@v0
    with:
      runner: my-repo-review
      fail-on: error
      output: pr-review
      instructions: |
        Review the PR diff against the base branch.
        Deterministic checks (lint, tests) run separately in CI — focus on bugs, security/isolation boundaries, and edge cases.
```

*(You can also set `output: suggest` if you want inline diff suggestions rather than a formal PR review.)*

---

## Step 4: Verify With `agentrunner-doctor`

```bash
./agentrunner-doctor --repo owner/repo --namespace actions-runners
```

Check that Kubernetes runner status, `NetworkPolicy`, and GitHub repo checks are green (warnings about missing `author`/`automerge` workflows are expected until Tutorial 2).

---

## Step 5: Open a Test PR

Open any small PR in `owner/repo`. Within a minute:

1. ARC scales up an ephemeral `my-repo-review` pod in `actions-runners`.
2. The `agent` container checks out the diff, inspects the changes against your `instructions`, and posts a structured review (`APPROVE`, `COMMENT`, or `REQUEST_CHANGES`) with inline line comments as `your-review-bot[bot]`.
3. Once the job finishes, the pod terminates back to `minRunners: 0`.

---

## Next Step

Ready to let agents solve issues, fix their own review comments, and automerge behind policy guardrails? Continue to **[Tutorial 2: Turn On the Autonomous Loop](/tutorials/02-autonomous-loop)**.
