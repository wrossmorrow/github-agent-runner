# Tutorial 0: Prerequisites & Cluster Setup

**Goal:** Prepare the one-time shared foundation on your Kubernetes cluster before adding any repositories or bots.

**What you can skip for now:** You do **not** need `egress-gate`, `decision-point`, `bazel-remote`, `egress-sink`, `usage-sink`, or `session-hub` to get started. Those are optional add-ons covered in Tutorials 3 and 4.

---

## 1. Kubernetes Cluster

You need a **Kubernetes v1.29+** cluster (required for native sidecar `initContainers` with `restartPolicy: Always`) running a **`NetworkPolicy`-enforcing CNI**:

- **GKE:** Autopilot or Standard with Dataplane V2.
- **EKS:** Calico, Cilium, or AWS VPC CNI with Network Policy enabled.
- **AKS:** Azure CNI Powered by Cilium or Calico.
- **Local testing:** `kind` with Calico or Cilium (`disableDefaultCNI: true`; default `kindnet` does not enforce `NetworkPolicy` — see [Local Testing with kind](/docs/KIND_TESTING)).

---

## 2. Install ARC v2 (`gha-runner-scale-set-controller`)

`agentrunner-controller` renders ARC v2 `AutoscalingRunnerSet` resources, so ARC v2 must be installed in the cluster first:

```bash
helm install arc \
  --namespace arc-systems \
  --create-namespace \
  oci://ghcr.io/actions/actions-runner-controller-charts/gha-runner-scale-set-controller
```

---

## 3. Install `agentrunner-controller`

Install the controller and CRDs into `agentrunner-system`:

```bash
helm upgrade --install agentrunner-controller \
  oci://ghcr.io/wrossmorrow/charts/agentrunner-controller \
  --namespace agentrunner-system \
  --create-namespace

kubectl -n agentrunner-system rollout status deploy/agentrunner-controller
```

> **Upgrading across minor versions:** Helm only installs CRDs from `crds/` on the initial install and does not update them on subsequent `helm upgrade` runs. When upgrading across minor versions (to pick up new CRD fields such as `githubBrokerMode` or `spec.remote.http`), refresh CRDs first:
> ```bash
> helm show crds oci://ghcr.io/wrossmorrow/charts/agentrunner-controller | kubectl apply --server-side --force-conflicts -f -
> ```

---

## 4. Create the Runner Namespace & Shared Secrets

Create a namespace for your runner pods (for example `actions-runners`) and store the two shared credentials:

1. **ARC Registration GitHub App** — installed on your target repository with **`Administration: Read & write`** (repo-level) or **`Self-hosted runners: Read & write`** (org-level).
2. **Model Gateway API key** — any OpenAI-compatible `/v1/chat/completions` endpoint (self-hosted vLLM / llama.cpp, LiteLLM, [Agent Router](https://theagentrouter.ai/), or a hosted API). Skip `gateway-auth` if your internal gateway is unauthenticated.

```bash
kubectl create namespace actions-runners

# 1. ARC runner registration App
kubectl -n actions-runners create secret generic arc-github-auth \
  --from-literal=github_app_id="<ARC_APP_ID>" \
  --from-literal=github_app_installation_id="<ARC_INSTALL_ID>" \
  --from-file=github_app_private_key=./arc-app.pem

# 2. Model gateway bearer token / API key (omit if unauthenticated)
kubectl -n actions-runners create secret generic gateway-auth \
  --from-literal=token="<MODEL_GATEWAY_TOKEN>"
```

> **Security note:** When referenced via `gateway.authSecretRef`, `agentrunner` mounts `gateway-auth` into the **`envoy` sidecar only** (`127.0.0.1:10001`). The `agent` container never sees the token in its environment or on disk.

---

## 5. Install `agentrunner-doctor`

Download the prebuilt `agentrunner-doctor` CLI from [GitHub Releases](https://github.com/wrossmorrow/github-agent-runner/releases) (swap `darwin_arm64` for `darwin_amd64`, `linux_amd64`, or `linux_arm64`):

```bash
curl -fsSL -o agentrunner-doctor \
  https://github.com/wrossmorrow/github-agent-runner/releases/latest/download/agentrunner-doctor_darwin_arm64
chmod +x agentrunner-doctor
```

*(You will use `agentrunner-doctor` in every tutorial below to verify cluster health, GitHub rulesets, and `NetworkPolicy` posture.)*

---

## Next Step

With the cluster ready, wire up your first repository in **[Tutorial 1: Your First PR Review Bot](/tutorials/01-first-review-bot)**.
