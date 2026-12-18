# Tutorial 3: Production Security Hardening

**Goal:** Layer on `agentrunner`'s three production security controls — **Envoy credential injection**, **the in-pod GitHub broker (`--gh-broker`)**, and **hard L3/L4 egress gating (`1B-Gate`)** — so a prompt-injected agent cannot steal tokens or bypass the proxy with `curl --noproxy '*'`.

**Prerequisite:** Complete [Tutorial 1](/tutorials/01-first-review-bot) (and optionally [Tutorial 2](/tutorials/02-autonomous-loop)). For the full threat model, see [Security Architecture & Threat Model](/docs/SECURITY).

---

## What You Already Get by Default

Even before turning on any opt-in flags, every runner pod already enforces:
- Non-root containers with `capabilities.drop: ["ALL"]`, `allowPrivilegeEscalation: false`, `seccompProfile: RuntimeDefault`, and `enableServiceLinks: false`.
- Default-deny pod-to-pod `Ingress` `NetworkPolicy`.
- Cloud IMDS (`169.254.169.254`) and IPv6 (`::/0`) blocked, plus default-on RFC1918 / link-local / CGNAT blocking (`egressStrictPrivateBlock: true`).
- Scoped DNS `:53` (cluster `kube-dns` + Kubernetes NodeLocal DNSCache `169.254.20.10/32` only).
- Static Envoy (`127.0.0.1:10000`) with `:443`-only `CONNECT` and TLS SNI inspection (blocks domain fronting and raw non-TLS tunnels).
- `.git/config` snapshot/restore, `.git/hooks` purge, and `gitops` config validation (`EGR-13a`/`EGR-13b`).
- Outbound Camo image stripping (`EGR-15a`) and credential redaction (`EGR-17`).

---

## Layer 1: Keep Gateway, SessionSink & MCP Tokens Out of `agent`

Whenever you set `authSecretRef` on `spec.agent.gateway`, `spec.agent.sessionSink`, `AgenticRunnerMCPServer`, or a read-write `AgenticRunnerBuildCache.spec.remote.http`, `agentrunner` **automatically**:
1. Mounts the Secret read-only into the **`envoy` sidecar only** (never `agent`, `runner`, or `github-auth`).
2. Rewrites the runtime URL to `http://127.0.0.1:10001/...` where Envoy's `credential_injector` attaches `Authorization` via file-backed SDS over pinned upstream TLS.

No extra flag is needed. And if you prefer an external credential protector (e.g. an in-cluster MCP gateway, Infisical AgentVault, or mTLS), simply omit `authSecretRef` and point at its URL — `agentrunner` leaves tokenless endpoints untouched.

---

## Layer 2: Remove `/tokens/token` From `agent` (`--gh-broker`)

By default, `github-auth` writes the short-lived GitHub App installation token to `/tokens/token` mounted read-only in `agent`. Enabling **`--gh-broker`** removes that mount from `agent` completely:

- `github-auth` runs `cmd/gh-broker` on `127.0.0.1:8585` (repo-pinned to `<owner>/<repo>`, capability-gated by `GH_BROKER_MODE`, server-side Camo sanitization + secret redaction, and git smart-HTTP proxying without mounting the workspace).
- `gh-shim.sh` switches to a thin HTTP client; `agentrunnerd` routes `GhPoster`, pre-fetches, and `git` through the broker.

Enable it **per-deployment** first to test:

```yaml
spec:
  agent:
    githubBroker: true
    # Optional override for release-notes runners (least privilege: draft releases only, no git push / PR create):
    # githubBrokerMode: release-draft
```

Or enable it **cluster-wide** in the controller Helm chart:

```bash
helm upgrade agentrunner-controller \
  oci://ghcr.io/wrossmorrow/charts/agentrunner-controller \
  --namespace agentrunner-system \
  --reuse-values \
  --set controller.ghBroker=true
```

Verify with `agentrunner-doctor`:

```bash
./agentrunner-doctor --repo owner/repo --namespace actions-runners --gh-broker
```

---

## Layer 3: Hard L3/L4 Egress Gating (`1B-Gate`)

Without `1B-Gate`, the pod's `NetworkPolicy` still allows TCP `443` to `0.0.0.0/0` (minus IMDS/RFC1918), so an adversarial process ignoring `HTTPS_PROXY` (`curl --noproxy '*'`) could dial an arbitrary public IP on `:443`.

**`1B-Gate`** removes `0.0.0.0/0` from runner pods entirely:
- Every external `:443` connection must transit the in-pod Envoy → outer `egress-gate` over HTTP/2 TLS authenticated with an `envoy`-only projected ServiceAccount JWT (`TokenReview`).
- Runner pods switch to `dnsPolicy: None` pinned to your cluster DNS IPs (`--egress-gate-dns-servers`).

### Step 3.1: Install `charts/egress-gate`

Install the stateless, policy-free `egress-gate` into its own namespace and label your runner namespace as a permitted peer.

> **Prerequisites:**
> - **`apiServerCidr`** is mandatory: `charts/egress-gate`'s `NetworkPolicy` defaults to the fail-closed placeholder `192.0.2.1/32` — without your real Kubernetes API server CIDR (for example `172.16.0.0/28` on a GKE private cluster, or `<API_IP>/32`), `TokenReview` calls fail and all gated egress blackholes.
> - **`cert-manager`** must be installed in the cluster when `pki.enabled=true` (the default; otherwise Helm fails on missing `Issuer`/`Certificate` CRDs). With `pki.enabled=true`, the chart's built-in post-install/post-upgrade hook Job copies `egress-gate-ca` into every namespace listed in `tlsDistributionNamespaces`. Set `--set pki.enabled=false` if you manage TLS certificates manually (see [ONBOARDING.md](/docs/ONBOARDING)).

```bash
helm upgrade --install egress-gate \
  oci://ghcr.io/wrossmorrow/charts/egress-gate \
  --namespace egress-gate \
  --create-namespace \
  --set apiServerCidr=<YOUR_API_SERVER_CIDR> \
  --set 'tlsDistributionNamespaces={actions-runners}'

kubectl label namespace actions-runners agentrunner.io/egress-gate-peers=true
```

### Step 3.2: Find Your Cluster DNS IP

```bash
# Standard CoreDNS / kube-dns Service ClusterIP (or 169.254.20.10 if using NodeLocal DNSCache)
kubectl -n kube-system get svc kube-dns -o jsonpath='{.spec.clusterIP}'
```

### Step 3.3: Enable `1B-Gate` on `agentrunner-controller`

> **Important:** Under `1B-Gate`, credentialed endpoints (`authSecretRef` on `gateway`, `sessionSink`, MCP, or `buildCache`) must be **in-cluster** (e.g. `http://agent-router.ai-gateway.svc:8080`), because `egress-gate` carries raw `CONNECT` tunnels and cannot carry the per-request header injected by `:10001`. Render fails loudly if an external credentialed endpoint is configured under gating.

```bash
helm upgrade agentrunner-controller \
  oci://ghcr.io/wrossmorrow/charts/agentrunner-controller \
  --namespace agentrunner-system \
  --reuse-values \
  --set controller.egressGateAddress=egress-gate.egress-gate.svc:8443 \
  --set controller.egressGateCAConfigMap=egress-gate-ca \
  --set 'controller.egressGateDnsServers={169.254.20.10}'
```

*(Replace `169.254.20.10` with your `kube-dns` ClusterIP if your cluster does not run NodeLocal DNSCache.)*

### Step 3.4: Verify With `agentrunner-doctor --strict`

```bash
./agentrunner-doctor --repo owner/repo --namespace actions-runners --strict \
  --gh-broker \
  --egress-gate-address egress-gate.egress-gate.svc:8443 \
  --egress-gate-dns-servers 169.254.20.10
```

You now have full L3/L4 `1B-Gate` egress confinement, DNS lockdown, `:10001` credential isolation, and `--gh-broker` GitHub token isolation all working together.

---

## Step 4 (Optional): Zero-Secret MCP Gateway & `projectedToken` Auth

If your runners call internal or external MCP servers (like `config-validator-mcp` or `session-hub /mcp`), you can replace static bearer Secrets in runner namespaces with **1-hour kubelet-projected ServiceAccount JWTs** injected by Envoy `:10001`:

1. Give each `AgenticRunnerDeployment` its own `spec.runner.serviceAccountName` (so per-deployment ACLs can distinguish review vs. author pods; `agentrunner-doctor` warns if `projectedToken` rides the shared `default` SA).
2. Configure `projectedToken` (mutually exclusive with `authSecretRef`) on `AgenticRunnerMCPServer` (also supported on `spec.agent.gateway` and `spec.agent.sessionSink`):

```yaml
apiVersion: agentrunner.wrossmorrow.org/v1alpha1
kind: AgenticRunnerMCPServer
metadata:
  name: mcp-gateway
  namespace: actions-runners
spec:
  url: http://agentrunner-mcp-gateway.mcp-gateway.svc:8443/mcp
  projectedToken:
    audience: agentrunner-mcp-gateway
```

3. Deploy the in-repo **`agentrunner-mcp-gateway`** chart (`oci://ghcr.io/wrossmorrow/charts/agentrunner-mcp-gateway`, setting `apiServerCidr` to your cluster's API CIDR): it authenticates callers via Kubernetes `TokenReview`, filters `tools/list` and enforces per-`(namespace, serviceAccount)` ACLs on `tools/call`, translates upstream credentials for external SaaS MCPs, and supports TTL-bounded **`ToolGrant`** CRs for sensitive tools. You can then lock `config-validator-mcp`'s ingress `NetworkPolicy` exclusively to `mcp-gateway` via `gatewayIngress`.

---

## Next Step

Ready to speed up concurrent Go builds by 85–90% and centralize egress/usage telemetry? Continue to **[Tutorial 4: Fast Builds & Telemetry](/tutorials/04-fast-builds-and-telemetry)**.
