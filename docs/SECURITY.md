# Security Architecture & Threat Model

This document describes the security model of `github-agent-runner`: the pod and network trust boundaries, threats modeled, enforcement mechanisms (default-on and opt-in), operator configuration handles, alternative architectures, and known residual gaps.

For the full historical `EGR-00`–`EGR-19` implementation ledger and PR/issue audit trail, see [`docs/notes/security-tracking.md`](notes/security-tracking.md). For pod topology and CRD schemas, see [`docs/ARCHITECTURE.md`](ARCHITECTURE.md); for rollout instructions, see [`docs/ONBOARDING.md`](ONBOARDING.md).

**Core design constraints:**
- **Generic Kubernetes + GKE Autopilot compatible:** All controls use standard `networking.k8s.io/v1` `NetworkPolicy`, non-root containers, dropped Linux capabilities, and standard Pod/RBAC primitives — no CNI-vendor CRDs, no `CAP_NET_ADMIN`, and no privileged init containers.
- **CNI enforcement prerequisite:** Local `kind` clusters using default `kindnet` do **not** enforce `NetworkPolicy` (`agentrunner-doctor` warns on `kindnet`). Local enforcement testing requires Calico or Cilium (`disableDefaultCNI: true`).

---

## 1. Security Architecture & Trust Boundaries

An autonomous runner pod runs untrusted, prompt-driven LLM tool execution (`pi`) alongside trusted infrastructure sidecars. The security model treats the `agent` container as **potentially compromised / prompt-injected** and isolates network egress, credentials, and control-plane channels across container and CNI boundaries.

```text
+---------------------------------------------------------------------------------+
| Runner Pod (shared loopback 127.0.0.1; default-deny Ingress NetworkPolicy)      |
|                                                                                 |
|  +-----------------------------+       +-------------------------------------+  |
|  | agent (UID 1000, non-root)  |       | envoy (UID 101, RO rootfs, no K8s   |  |
|  |  - agentrunnerd + pi (RPC)  |------>|        SA token in static mode)     |  |
|  |  - NO gateway/sink/MCP      | :10000|  - :10000 forward proxy + TLS SNI   |  |
|  |    bearer tokens            | :10001|  - :10001 credential_injector (SDS) |  |
|  |  - NO egress-gate JWT       |       |  - holds egress-creds & gate JWT    |  |
|  |  - NO /tokens (--gh-broker) |       +------------------+------------------+  |
|  +--------------+--------------+                          | (UDS, dynamic mode) |
|                 | :8585 (--gh-broker)                     v                     |
|                 v                      +-------------------------------------+  |
|  +-----------------------------+       | decision-point (opt-in, UID 65532)  |  |
|  | github-auth (UID 1000)      |       |  - ext_proc over private UDS        |  |
|  |  - mints 1h repo-scoped     |       |  - mTLS + JWT -> central proctor    |  |
|  |    GitHub App tokens        |       +-------------------------------------+  |
|  |  - opt-in gh-broker (:8585) |                                                |
|  +-----------------------------+       +-------------------------------------+  |
|                                        | runner (ARC, UID 1001)              |  |
|                                        |  - git checkout & cleanup           |  |
|                                        |  - .git/config snapshot, POST /run  |  |
|                                        +-------------------------------------+  |
+-----------------------------------+---------------------------------------------+
                                    | Host CNI NetworkPolicy
                                    |  - Default: 0.0.0.0/0:443 minus IMDS/RFC1918/CGNAT
                                    |  - 1B-Gate: ONLY egress-gate + kube-dns + .svc endpoints
                                    v
                   +-----------------------------------+
                   | egress-gate (opt-in, 1B-Gate)     |
                   |  - policy-free, CRD-free          |
                   |  - verifies projected SA JWT      |
                   |  - public TCP :443 only (no IMDS/ |
                   |    RFC1918/CGNAT)                 |
                   +-----------------------------------+
```

### Container Trust & Secret Partitioning

| Container | UID / Rootfs | Holds | Explicitly Denied |
|---|---|---|---|
| `agent` (`agentrunnerd` + `pi`) | `1000`, writable `/tmp` & `$HOME`, `caps: drop ALL` | Workspace files, `run-token` (and `/tokens/token` only when `--gh-broker` is off) | Gateway/SessionSink/MCP Secrets, `egress-gate` JWT, `proctor` CA/JWT, K8s SA token, `decision-point` UDS, `/tokens/token` (when `--gh-broker` is on) |
| `envoy` (in-pod egress) | `101`, `readOnlyRootFilesystem: true`, `caps: drop ALL` | Allowlist bootstrap, Gateway/SessionSink/MCP Secrets (read-only SDS), `egress-gate` projected JWT (gated mode) | Workspace files, GitHub App private key, K8s API access |
| `decision-point` *(opt-in dynamic mode)* | `65532`, `readOnlyRootFilesystem: true`, `caps: drop ALL` | `proctor` CA + projected JWT, `EgressGrant` watch RBAC, private UDS to `envoy` | Workspace files, application bearer tokens |
| `github-auth` | `1000`, `caps: drop ALL` | GitHub App private key (Secret), mints 1h repo-scoped tokens, opt-in `gh-broker` (`127.0.0.1:8585`) | Workspace files, Gateway/SessionSink/MCP Secrets |
| `runner` (ARC) | `1001`, writable `_diag`/`/tmp`, `caps: drop ALL` | ARC runner registration, workspace checkout & `EGR-13a` `.git` snapshot/restore | Application bearer tokens, `egress-gate` JWT |

---

## 2. Threats Modeled & Enforcement Mechanisms (Addressed)

### L3/L4 Network Escape & Cloud Metadata
- **Cloud metadata (IMDS) & IPv6 bypass:** Every rendered `NetworkPolicy` excludes `169.254.169.254/32`, `169.254.170.2/32`, and `169.254.170.23/32` and never opens `::/0` (Envoy resolves `V4_ONLY`).
- **Private-network lateral movement:** `--egress-strict-private-block` defaults to `true`, blocking RFC1918 (`10/8`, `172.16/12`, `192.168/16`), link-local (`169.254/16`), and CGNAT (`100.64/10`) on the internet rule. Cluster-internal `<svc>.<ns>.svc` endpoints receive dedicated `namespaceSelector` rules for their exact port instead of opening ports globally.
- **Raw external DNS exfiltration:** TCP/UDP `53` egress is scoped to `kube-system` (`k8s-app=kube-dns`), Kubernetes NodeLocal DNSCache (`169.254.20.10/32`), and optional `--egress-dns-allow-cidrs` — never `0.0.0.0/0`.
- **Pod-to-pod ingress:** Every runner pod renders `policyTypes: ["Ingress", "Egress"]` with zero `ingress` rules (default-deny all cluster pod-to-pod ingress).
- **Cooperative-only proxy bypass (`curl --noproxy '*'` / raw `:443` sockets) & recursive DNS tunneling:** Opting into **`1B-Gate`** (`--egress-gate-*`) removes `0.0.0.0/0` from the runner pod's `NetworkPolicy` entirely (allowing only `egress-gate`, cluster DNS, and in-cluster `.svc` endpoints), proxies `runner` and `github-auth` through `127.0.0.1:10000`, authenticates in-pod Envoy to `egress-gate` via an `envoy`-only projected SA JWT (`TokenReview`), and locks pod DNS (`dnsPolicy: None`) to operator-pinned cluster DNS IPs so external hostnames resolve only at `egress-gate`.

### L7 Proxy, Port, TLS SNI & Control-Plane Integrity
- **Unified proxy enforcement:** Every deployment runs a single non-root, read-only-rootfs Envoy sidecar (`127.0.0.1:10000`) with always-on structured JSON `stdout` access logs and a `403 EGRESS_HOST_NOT_ALLOWED` fallback.
- **Port-scoped `CONNECT` & loopback DNS rebinding:** `:authority` retains the target port (no `strip_*_host_port`), restricting `CONNECT` to `:443` (+ pinned HTTPS ports). Paired with `CAP_NET_BIND_SERVICE` dropped on all containers, `127.0.0.1:443` cannot be bound in-pod. Ungated renders reject external `http://` `:80` endpoints and never open TCP `80` in `NetworkPolicy`.
- **TLS domain fronting & non-TLS tunneling:** Every allowed `CONNECT` chains through an in-process Envoy `internal_listener` running `tls_inspector` (`transport_protocol: "tls"`): static mode enforces `server_names` + `sni_dynamic_forward_proxy`; dynamic mode tunnels `%REQUESTED_SERVER_NAME%:443` into `sni_ext_proc` so `decision-point` re-validates the real SNI. Non-TLS bytes (SSH/C2) and mismatched SNIs fail closed.
- **Sidecar & control-plane isolation (dynamic mode):** `envoy → decision-point` `ext_proc` defaults to a pod-private Unix domain socket mounted only into `envoy` and `decision-point` (inaccessible to `agent`). `decision-point → proctor` uses mutually authenticated TLS pinned to `ConfigMap/proctor-ca` plus an audience-scoped projected SA JWT (`agentrunner-egress-proctor`).

### Container Hardening & Cross-Container Pivots
- **Least-privilege containers:** `agent`, `github-auth`, `runner`, `envoy`, and `decision-point` all run with `runAsNonRoot: true` (numeric UIDs), `allowPrivilegeEscalation: false`, `capabilities: { drop: ["ALL"] }`, and `seccompProfile: RuntimeDefault`.
- **No namespace Service env injection (`enableServiceLinks: false`):** Runner pods and all add-on chart Deployments set `enableServiceLinks: false`, cutting the kubelet's per-`<SVC>_SERVICE_HOST`/`<SVC>_SERVICE_PORT` env injection for every Service in the namespace out of the untrusted containers (namespace-recon surface and a collision hazard for CLI tools reading same-named env vars). The kubelet still injects `KUBERNETES_SERVICE_HOST`/`KUBERNETES_SERVICE_PORT`, so in-cluster `rest.InClusterConfig()` consumers keep working.
- **Workspace `.git` pivot defense:**
  - **Post-run (`runner` boundary):** `action/action.yml` snapshots `.git/config` into a `0700` temp dir before `agentrunnerd`, restores it and purges `.git/hooks` in an `EXIT` trap (refusing symlinked `.git`), and `save_dirty_workdir.py` neutralizes `core.hooksPath`, `core.fsmonitor`, `diff.external`, and `filter.*`.
  - **In-run (`agentrunnerd` `gitops` boundary):** `pkg/review/gitops.go` passes neutralizing git flags, strips planted `GIT_*` config/askpass/diff env vars, and validates `.git/config` fail-closed before every git mutation. Paired with Envoy egress allowlisting and `1B-Gate`, network controls also block redirecting git remotes to arbitrary external servers (removing non-allowlisted git-push exfiltration sidechannels; attacker-owned repos on `github.com` itself are bounded by `gh-broker` repo pinning in `EGR-15b` and tracked under `EGR-12`).

### Credential Boundaries & Sideband Exfiltration
- **Gateway, SessionSink, MCP & Remote Build Cache credentials (`127.0.0.1:10001`):** Any endpoint with `authSecretRef` (`spec.agent.gateway`, `spec.agent.sessionSink`, `AgenticRunnerMCPServer`, or read-write `AgenticRunnerBuildCache.spec.remote.http`) mounts its Secret read-only into **`envoy` only** (never `agent`, `runner`, or `github-auth`). `pkg/render` rewrites `config.json` (or the remote build-cache tool env — `GOCACHEPROG`, `SCCACHE_WEBDAV_ENDPOINT`, or `AGENTRUNNER_GRADLE_CACHE_URL` — for the three shipped remote build-cache protocols: `bazel-remote`/Go, `webdav`/Rust `sccache`, `http`/Java Gradle `HttpBuildCache`) to `http://127.0.0.1:10001/{gateway,session-sink,mcp/<name>,build-cache}`, drops the token env vars from `agent`, and Envoy's `credential_injector` attaches `Authorization` (`Bearer ` by default; `Basic ` or `raw` via `authScheme` for `bazel-remote`) via per-credential file-backed SDS over pinned upstream TLS (`sni` + system `trusted_ca`). The same guarantee holds for all three remote build-cache protocols: the auth Secret mounts into `envoy` only on read-write pods, and on `readOnly: true` pods `authSecretRef` is omitted completely (never mounted into `envoy`, no `:10001` hop — the client talks directly to the cache endpoint) and the protocol's read-only mode is applied (`--read-only` on `gocacheprog`, `SCCACHE_WEBDAV_RW_MODE=READ_ONLY` for sccache, `AGENTRUNNER_GRADLE_CACHE_READONLY=true` for Gradle). If you use an external credential protector (e.g. an MCP gateway, Infisical AgentVault, or mTLS), simply omit `authSecretRef` and point at its URL — `pkg/render` leaves tokenless endpoints untouched with no `:10001` rewrite and no Secret mounted. As a static-Secret alternative, the same endpoints accept `projectedToken: {audience, expirationSeconds?}` (mutually exclusive with `authSecretRef`): `pkg/render` projects a kubelet ServiceAccount token into the same envoy-only volume and Envoy attaches it as the bearer for `audience` (`expirationSeconds` must be 0 — defaulting to 3600 — or in [600, 86400]). Projected tokens identify the pod's ServiceAccount, so give each deployment a dedicated `spec.runner.serviceAccountName`; `agentrunner-doctor` WARNs (`k8s.projected_token.shared_service_account`) when projectedToken endpoints ride the unset/`default` SA (dynamic egress-mode deployments are exempt — their pods run as the per-deployment `<name>-decision-point` SA).
- **GitHub token isolation & API/git brokering (`--gh-broker`, `127.0.0.1:8585`):** Opting in via `--gh-broker` (controller) or `spec.agent.githubBroker: true` drops the `/tokens` mount from `agent` completely so `pi` never sees raw `ghs_` token bytes. `github-auth` runs `cmd/gh-broker` on `127.0.0.1:8585` (honoring `HTTPS_PROXY` behind `1B-Gate` with pinned upstream TLS), enforcing repo pinning (`<owner>/<repo>`), per-deployment capability gating (`GH_BROKER_MODE`: `read-only` / `write` / `release` / `release-draft`), server-side `EGR-15a` Camo sanitization + `EGR-17` secret redaction on outbound bodies, and repo-pinned git smart-HTTP proxying without mounting the workspace into `github-auth`. `gh-shim.sh` switches to a thin HTTP client for the bounded `gh` surface, and `agentrunnerd` routes `GhPoster`, pre-fetches, and `gitops` through the broker.
- **GitHub Camo image exfiltration:** `SanitizeOutboundMarkdown` (`goldmark` + `golang.org/x/net/html` with fail-closed post-verification) strips external Markdown/HTML images (`<img>`, `<source srcset>`, reference links, etc.) across all `GhPoster` outputs and `$GITHUB_STEP_SUMMARY`.
- **Credential redaction & cache safety:** Known credential patterns (`ghs_`, `ghp_`, `github_pat_`, `AKIA…`, plus configured tokens) are redacted in `wip.patch` artifacts, `sessionSink` archives, and `GhPoster` bodies. `agentrunner-doctor` warns on writable `AgenticRunnerBuildCache` mounts on read-only reviewers and on org-level `githubConfigUrl` paired with `githubAppSecretRef`.
- **Automated preflight verification:** `agentrunner-doctor` checks `NetworkPolicy` presence/drift, `kindnet` CNI warnings, `egress-gate` Service/endpoints/DNS lockdown, proctor CA presence, gated external credentialed endpoints, and `AgenticRunnerGitHubApp` posture for `spec.agent.githubAppRef` deployments (missing/invalid CRs, intent-vs-mode mismatch, and `status.phase` drift: `k8s.githubapp.<deployment>`).

### GitHub App verification boundary (`AgenticRunnerGitHubApp`)

`AgenticRunnerGitHubApp` (namespace-scoped, referenced from deployments via `spec.agent.githubAppRef`) declares one GitHub App per namespace together with the least-privilege security intent its live GitHub permissions are checked against. The verification pipeline is deliberately split so neither the controller nor any runner container can escalate through it:

1. **`agentrunner-controller` is out of the credential path:** its ClusterRole has zero Secret read RBAC (no `get`/`list`/`watch` on Secrets — the GitHub App private keys live in Secrets the controller only proxies by reference) and zero `api.github.com` egress. The controller only resolves the CR, launches the check Job, and patches the CR `status`.
2. **The verification Job is the only `api.github.com` caller:** when `spec.verify.enabled` is true (or the `agentrunner.wrossmorrow.org/verify-now` annotation changes), the controller creates one ephemeral hardened Job running `cmd/github-app-check` (github-auth image). The Job mounts only the single referenced App's private-key PEM Secret, runs with `automountServiceAccountToken: false` (zero Kubernetes API permissions), mints a short-lived RS256 App JWT from the mounted key, and performs exactly one read-only `GET /app/installations/{id}` call. It **never mints installation tokens** and never logs the private key, the App JWT, or the `Authorization` header.
3. **Results travel via `/dev/termination-log`:** the Job writes a compact JSON report (< 4 KiB) to its termination message; the controller reads the finished Job pod's termination message, evaluates it, folds the result into the CR `status` (`phase`, `permissions`, `excessPermissions`, `missingPermissions`, `lastVerifiedAt`), and deletes the Job. No credential material ever rides the report.

**Per-intent least-privilege permission matrices** (canonical policy reference, mirroring `EvaluateAppPermissions` in `api/v1alpha1`): permission levels are tiered `read < write`; any grant above the intent's maximum tier — or an unrecognized level string — is reported as excess (`status.excessPermissions`), and required permissions below tier are reported as missing (`status.missingPermissions`). Verification drives `status.phase`: `Ready` (matches), `OverPrivileged` (excess grants), `UnderPrivileged` (missing grants), `Suspended` (installation suspended), `Error`, or `Pending` (not yet verified). `agentrunner-doctor` FAILs on `Error`/`Suspended`/`UnderPrivileged` and WARNs on `OverPrivileged` and on never-verified `Pending` with verification enabled.

| `spec.intent` | Required permissions | Max tier (any permission) | Forbidden grants | Typical use |
|---|---|---|---|---|
| `review` | — | `read` | any `write` grant other than `pull_requests:write` (which is allowed for posting PR reviews; `contents:write`, `workflows:write`, etc. remain excess) | read-only PR reviewers |
| `author` | `contents:write`, `pull_requests:write` | `write` | `workflows:write` | write-branch authors |
| `release` | `contents:write` | `write` | `workflows:write` | release-notes jobs |
| `merge` | `contents:write`, `pull_requests:write`, `issues:write`, `actions:read` | `write` | `workflows:write` | automerge approvals |
| `controller` | `actions:read`, `administration:read` | `read` | any `write` grant | ARC scale-set plumbing |

---

## 3. Opt-In Handles & Operator Controls

| Control | Default | Flag / CRD Field | What It Enables | Notes / Caveats |
|---|---|---|---|---|
| **Strict private CIDR block** | **On** (`true`) | `--egress-strict-private-block`, `--egress-private-allow-cidrs` | Blocks RFC1918 + link-local + CGNAT on `:443`; allows explicit CIDR carve-outs for non-K8s private VPC endpoints | IMDS `/32`s are never carved out; opt-out triggers a `doctor` warning |
| **Dynamic `EgressGrant` mode** | Off (`static`) | `spec.agent.egress.mode: dynamic`, `--egress-proctor-address`, `--egress-proctor-ca-configmap`, `--kubernetes-api-egress-cidrs` | Adds `decision-point` sidecar (`ext_proc` over UDS) for runtime allowlist escalations via `/egress-request` | Set `--kubernetes-api-egress-cidrs` under strict private block; UDS can be opted out via `extProcUnixSocket: false` |
| **Hard L3/L4 egress gating (`1B-Gate`)** | Off | `--egress-gate-address`, `--egress-gate-ca-configmap`, `--egress-gate-dns-servers` | Removes `0.0.0.0/0` from runner pods; forces all external `:443` through `addons/egress-gate` with JWT auth + pod DNS lockdown | External credentialed endpoints fail render under gating (move in-cluster or run ungated); requires `charts/egress-gate` |
| **Envoy credential injection** | Automatic when `authSecretRef` or `projectedToken` is set | `spec.agent.{gateway,sessionSink}.{authSecretRef,projectedToken}`, `AgenticRunnerMCPServer.spec.{authSecretRef,projectedToken}` | Moves bearer tokens out of `agent` into Envoy `:10001` SDS `credential_injector` (static Secret or projected SA token for `audience`) | Tokenless endpoints stay byte-identical; keeps external auth setups unopinionated. `projectedToken` endpoints sharing the default SA WARN in doctor — use a dedicated SA per deployment |
| **GitHub API & git broker (`gh-broker`)** | Off (opt-in) | `--gh-broker`, `spec.agent.githubBroker: true` | Drops `/tokens/token` from `agent`; routes `gh`, `GhPoster`, and `git` smart-HTTP through policy-gated `gh-broker` (`127.0.0.1:8585`) in `github-auth` | Requires repo-level `spec.runner.githubConfigUrl` (`owner/repo`); compatible with `1B-Gate`; verified by `agentrunner-doctor --gh-broker` |
| **Centralized ALS egress audit logs** | Off (stdout JSON always on) | `--egress-sink-address`, `--egress-sink-namespace` | Streams Envoy `AccessLogService` (gRPC/h2c) records to `addons/egress-sink` or any ALS collector | Fail-open (sink outage never blocks egress); per-deployment attribution (tamper-proof per-pod attribution rides `egress-gate`) |
| **Preflight security audit** | Manual / CI | `agentrunner-doctor --repo <org>/<repo> --strict` | Verifies GitHub rulesets, separation of powers, `NetworkPolicy`, CNI, proctor CA, and `egress-gate` posture | Pass mirror controller flags (`--egress-gate-*`, `--egress-proctor-*`, `--egress-sink-*`) |

---

## 4. Known Gaps & Residual Risks (Not Yet Addressed)

| Gap | Severity | Current Reality | Planned Mitigation / Workaround |
|---|---|---|---|
| **GitHub token in `agent` when `--gh-broker` is off (default) & same-pod loopback broker reach (`EGR-14b`/`EGR-15b` residual)** | **Medium** *(off)* / **Low** *(on)* | With `--gh-broker` off (current default for rollout safety), `agent` still mounts `/tokens/token` (`GH_TOKEN`). With `--gh-broker` on, `agent` never sees raw token bytes, though `127.0.0.1:8585` is reachable by all containers in the pod `netns` (including `pi` on write deployments). | Enable `--gh-broker` / `spec.agent.githubBroker: true` on repo-scoped deployments. When enabled, `gh-broker` enforces repo pinning, `GH_BROKER_MODE` (`read-only` blocks pushes/PR creation), and server-side `EGR-15a`/`EGR-17` sanitization; GitHub branch rulesets and App permission ceilings (`workflows: none`, no self-approval) remain the hard backstop. |
| **Allowlisted multi-tenant "living off the land" (`EGR-12`)** | **High** | Unconditional `CONNECT :443` to multi-tenant hosts (`github.com`, `api.github.com`, `storage.googleapis.com`) allows a prompt-injected agent to push/POST to attacker-owned repos, Gists, or buckets using attacker-supplied credentials. | Optional TLS-terminating / API-aware L7 proxy scoping repo paths, restricting package buckets to `GET`/`HEAD`, and overriding caller `Authorization` headers. |
| **Same-UID `.git/` writes during `write-branch` runs (`EGR-13b` residual)** | **Medium** | `EGR-13a` protects post-run `runner` steps and `EGR-13b` hardens `agentrunnerd`'s `gitops` invocations, but `pi` and `agentrunnerd` share UID `1000` so `.git/` cannot be mode-separated between them. | Keep `isForbiddenChangedPath` + GitHub branch rulesets + App permission ceilings (`workflows: none`) as the hard backstop; attacker-repo pushes on `github.com` are tracked under `EGR-12`. |
| **Org-level runner scale-set token scoping (`EGR-16b`)** | **Medium** | When `githubConfigUrl` targets an entire GitHub organization, static `GITHUB_REPO_NAME` at pod boot cannot scope tokens per job. | Prefer repo-scoped `AgenticRunnerDeployment`s today (`agentrunner-doctor` warns on org-level URLs); per-job token minting via `github-auth` IPC is open. |
| **Cluster `kube-dns` upstream forwarding (`EGR-03` residual)** | **Low–Medium** | Under `1B-Gate`, pod `dnsConfig` is locked to cluster DNS, but `kube-dns` itself still forwards external FQDNs unless restricted at the cluster layer. | Cluster operators needing strict DNS isolation can configure a `cluster.local`-only CoreDNS view for runner namespaces (see [`docs/ONBOARDING.md`](ONBOARDING.md)). |
| **External credentialed endpoints under `1B-Gate`** | **Low** | `egress-gate` carries raw `CONNECT` tunnels and cannot carry the per-request `Authorization` header injected by `:10001`. | Fail-loud at render time + `agentrunner-doctor` check (`k8s.egress_gate.credentialed_external_endpoint`). Host credentialed gateways/MCPs in-cluster (covered by `EGR-06` rules) or run ungated. |

---

## 5. Alternative Architectures & Trade-Offs

### Proxy Enforcement Architecture Comparison (`EGR-01`)

| Dimension | **1A: In-Pod `iptables` (`--uid-owner`)** | **1B-Per-Deployment: Dedicated Out-of-Pod Proxy** | **1B-Gate (Implemented): Smart Per-Pod Envoy → Dumb JWT-Verifying `egress-gate`** |
|---|---|---|---|
| **Enforcement boundary** | Pod Linux `netns` (`netfilter` UID match). | Host kernel CNI on runner pod `veth` (zero `0.0.0.0/0`). | Host kernel CNI on runner pod `veth` (only `egress-gate` + `kube-dns`). |
| **Where host / `EgressGrant` policy lives** | Per-pod Envoy (+ opt-in `decision-point`). | Out-of-pod per-deployment proxy pod. | **Stays per-pod** in Envoy (+ opt-in `decision-point`); `egress-gate` is 100% policy-free and CRD-free. |
| **Survives `agent` → `runner` pivot or root LPE?** | **No** (pivoting to UID `1001` or root bypasses UID `1000` rule). | **Yes** (whole pod confined by host CNI). | **Yes** (whole pod confined by host CNI; neither `agent` nor `runner` mounts the `egress-gate` JWT). |
| **GKE Autopilot & generic K8s compatible?** | **No** (`CAP_NET_ADMIN` rejected on Autopilot). | **Yes** (`NetworkPolicy` + `Deployment`). | **Yes** (`NetworkPolicy` + projected SA JWT + K8s `TokenReview`). |
| **Caller identity & confused-deputy safety** | 1:1 via `127.0.0.1:10000`. | 1:1 via dedicated proxy `Service` + `podSelector`. | Unforgeable projected K8s SA JWT (`audience: agentrunner-egress-gate`) mounted only in `envoy`. |
| **Rollout / scale-to-zero cost** | **Zero** (single pod, `minRunners: 0`). | **High** (cold-start races, proxy rollouts sever active `CONNECT` tunnels, breaks `minRunners: 0`). | **Minimal** (`egress-gate` is stateless standing infra that never reloads on deployment/allowlist edits; runner pods keep `minRunners: 0`). |

### External Credential & MCP Auth Alternatives
In-pod Envoy credential injection (`127.0.0.1:10001`) is strictly opt-in via `authSecretRef`. Endpoints without `authSecretRef` keep their original URLs untouched, so operators can adopt external credential boundaries instead — such as an in-cluster MCP gateway, Infisical AgentVault, mTLS / service-mesh identity, or tokenless internal services (like `config-validator-mcp`) — without fighting the controller.

### Egress Audit Telemetry Alternatives
- **Cloud / cluster log aggregation (default):** Envoy emits structured JSON access logs to `stdout` in every mode with zero extra components.
- **Self-hosted ALS collector (`addons/egress-sink`):** Opt-in gRPC/h2c `AccessLogService` collector for environments without a cloud log pipeline (fail-open, per-deployment attribution).
- **Tamper-proof per-pod outer logs (`addons/egress-gate`):** Under `1B-Gate`, `egress-gate` logs every tunnel against the K8s API-signed SA/pod JWT claims.

---

## 6. Operational Invariants & Caveats

1. **Keep `:authority` ports visible on `:10000`:** Static Envoy bootstraps must **never** set `strip_matching_host_port` or `strip_any_host_port`; port visibility is what makes `:443`-only `CONNECT` enforcement (`EGR-10a`) work.
2. **Writable rootfs on `agent` and `runner`:** Do **not** set `readOnlyRootFilesystem: true` on `agent` (writes `/tmp/agentrunner-pi-*`, `$HOME`) or `runner` (writes `/home/runner/_diag`, `/tmp`). Sidecars (`envoy`, `decision-point`) keep `readOnlyRootFilesystem: true`.
3. **SNI inspection constraints:** IP-literal HTTPS (`https://1.2.3.4`) through `:10000` is rejected (RFC 6066 omits SNI for IP literals); denied SNIs surface as closed tunnels / TLS handshake errors rather than HTTP `403` bodies; static-mode `sni_dynamic_forward_proxy` dials `:443`.
4. **Envoy parity tests:** [`pkg/render/testdata/envoy-bootstrap.yaml`](../pkg/render/testdata/envoy-bootstrap.yaml) is guarded by `TestEnvoyBootstrapParity` and `TestEnvoyBootstrapParityWithInRepoTemplate` against [`pkg/egresswire`](../pkg/egresswire/), and `TestEnvoyServerOptionsParity` guards `egresswire.DecisionPointServerOptionsForTCP`.
