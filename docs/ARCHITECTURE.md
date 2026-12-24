# Architecture & CRDs

This note covers the security/isolation boundary, the five CRD schemas, the
v0.0.x → v0.1.0 CRD migration path, the token/credential separation model, and a
compact troubleshooting table. See [README.md](../README.md) for the platform
overview and [ONBOARDING.md](ONBOARDING.md) for the step-by-step checklist.

## Security / isolation boundary

`AgenticRunnerDeployment` compiles into an ARC v2 `AutoscalingRunnerSet`. The
stock `ghcr.io/actions/actions-runner` image stays unmodified; the toolchain and
its security boundary are Kubernetes 1.29+ native sidecars (initContainers with
`restartPolicy: Always`). Internal hosts (loopback, cluster-local DNS, `.svc`,
`.svc.cluster.local`, `.internal`, private/loopback IPs) are excluded from the
proxy via `NO_PROXY`; everything else is routed through a local Envoy egress
proxy that allowlists only the configured domains.

```text
+----------------------------------------------------------------------+
| Ephemeral ARC v2 Runner Pod (NetworkPolicy enforces egress)          |
|                                                                      |
|  runner (stock) ──────────── same netns via 127.0.0.1 ────────────┐ │
|    /home/runner/run.sh    (MOUNT: work emptyDir)                   │ │
|                                                                    │ │
|  initContainers (restartPolicy: Always)                            │ │
|                                                                    │ │
|  envoy (sidecar)                                                    | |
|    allowlist: cluster + toolchain + deployment + MCP +             │ │
|    gateway/session-sink endpoint hosts (static mode: enforced      │ │
|    in the generated route config; dynamic mode: delegated to the  │ │
|    decision-point ext_proc sidecar)                                │ │
|    loopback forward proxy at 127.0.0.1:10000                       │ │
|    NO_PROXY: localhost, 127.0.0.1, ::1 + in-cluster hosts only     │ │
|                                                                    │ │
|  github-auth (sidecar)  ──► writes repo-scoped token               │ │
|    /run/secrets/gh-app (RO mount)                                  │ │
|    only into tmpfs /tokens (Memory emptyDir, RO into agent)        │ │
|                                                                    │ │
|  agent (AgenticRunnerToolchain image)                              │ │
|    agentrunnerd + pi --mode rpc  /tokens (RO tmpfs)                │ │
|    HTTP_PROXY=http://127.0.0.1:10000 (agent sidecar only)           │ │
|    /etc/agentrunner (RO ConfigMap: config.json + prompt fragments) │ │
|    repo checkout in $HOME (from work volume)                        │ │
+----------------------------------------------------------------------+
  node network: NetworkPolicy allows port 53 (DNS) + port 443 and the
  configured endpoint ports; the runner pod never receives the GitHub App key.
```

| Component | Trust | Notes |
|---|---|---|
| `runner` (stock) | trusted-ish (runs thin `uses: ./action`) | Never holds agent credentials; `work` volume only; no mounted token files, except the optional `spec.agent.runAuthSecretRef` bearer token (`/etc/agentrunner/run-token`, read-only) when run-token auth is enabled. |
| `agent` sidecar | least trusted (runs LLM tool execution) | Reads `/etc/agentrunner/config.json` (RO), repo checkout from `work`, and (unless `--gh-broker` is enabled) tmpfs `/tokens` (RO); never mounts Gateway/SessionSink/MCP/remote-build-cache Secrets (injected by `envoy` `:10001`); `NO_PROXY` scoped to in-cluster hosts only. |
| `github-auth` sidecar | trusted (holds App key) | Runs only in the pod; mints short-lived repo-scoped tokens via `images/github-auth/github-token.sh` and (with `--gh-broker`) serves the policy-gated `cmd/gh-broker` on `127.0.0.1:8585`; never writes key material into the repo checkout or the stock runner. |
| `envoy` sidecar | trusted (holds allowlist & endpoint creds) | Enforces the egress allowlist + TLS SNI on `:10000` (static mode, or dynamic `decision-point` `ext_proc`) and injects `authSecretRef` credentials via file-backed SDS on `:10001`. Under default ungated renders only `agent` is proxied; under `1B-Gate` (`--egress-gate-address`), `runner` and `github-auth` also proxy through `:10000` -> `egress-gate`. |

Isolation properties:

- `gh-token` tmpfs is a `Memory` `emptyDir` mounted read-only into `agent` by default — or **dropped from `agent` completely** when `--gh-broker` / `spec.agent.githubBroker: true` is enabled (`EGR-14b`/`EGR-15b`); `agent` never mounts the stock runner's filesystem.
- The stock runner container never opens a connection to the model gateway or the session sink — only the `agent` sidecar does (via `envoy`).
- Credentialed gateway, session-sink, MCP, and remote build-cache Secrets (`authSecretRef`) mount into `envoy` only (`EGR-14a`): `models.json` and `mcp.json` written into `$PI_CODING_AGENT_DIR` (`0600`) contain rewritten `http://127.0.0.1:10001/...` URLs with no bearer tokens.
- The in-namespace `*-arc-manager` Role (rendered by the renderer for the ARC controller's service account) grants: pods create/delete/get, pods/status get, secrets create/delete/get/list/patch/update, serviceaccounts create/delete/get/patch/update, roles/rolebindings create/delete/get/list/patch/update/watch in the runner namespace (`render.ARCManagerRoleRules` is the single source of truth for that rule set).
- The controller does **not** apply that Role as itself. The controller ClusterRole holds no secrets read verbs (invariant above), and Kubernetes' RBAC privilege-escalation check rejects both Create and Update of a Role granting verbs its creator lacks — so applying it directly fails every reconcile with `attempting to grant RBAC permissions not currently held: secrets [get list]` (the v0.12.0 regression, issue #428). Instead the chart installs an **RBAC-delegator identity**: a `ServiceAccount` `<fullname>-rbac-delegator` (override with `rbac.delegatorServiceAccountName`) plus a `ClusterRole` `<fullname>-rbac-delegator` holding exactly the arc-manager rule set and nothing else, and a **namespace-scoped `Role`/`RoleBinding`** `<fullname>-rbac-impersonator` in the controller's own namespace granting the controller ServiceAccount `impersonate` on the **core-group** `serviceaccounts` resource (`apiGroups: [""]`) **scoped by `resourceNames` to the delegator** (issue #433: ServiceAccounts are a namespaced resource, so a Role in the controller namespace suffices — `resourceNames` still applies — keeping the impersonate privilege inside the chart's namespace boundary instead of cluster-wide), and the matching `--rbac-impersonate-as=system:serviceaccount:<namespace>:<delegator>` Deployment arg. The controller builds a second client that impersonates the delegator and routes only the bundle's **arc-manager `Role`/`RoleBinding`** (name suffix `-arc-manager`) through it — the decision-point `Role`/`RoleBinding` (dynamic egress mode) grants `egressgrants get/list/watch`, which the delegator does NOT hold, so it stays on the controller's own identity; every other object is applied as the controller's own ServiceAccount. `pkg/controller/clusterrole_arcmanager_test.go` is the drift gate: it fails if the rendered arc-manager rules grow a verb the delegator ClusterRole lacks (in either manifest copy), if the two copies diverge, or if the secrets-read invariant or the `resourceNames` scoping regresses.
  - **Residual risk**: a compromised controller pod can impersonate the delegator and use the full arc-manager rule set **cluster-wide** — the delegator holds a ClusterRole bound cluster-wide, so impersonation reaches secrets get/list/create/patch/update/delete and roles/rolebindings management in *every* namespace (e.g. `agentrunner-system`), not only runner namespaces; it can also create+bind namespaced Roles anywhere (it holds the verbs those Roles grant). What delegation actually buys: the verbs stay off the controller ServiceAccount's standing token, impersonated requests are attributed to the delegator principal in audit logs (`act as`/user), and the delegation is revocable without widening the controller's own ClusterRole. The audit trail and this revocability are the mitigation, not namespace scoping — do not treat the delegator as bounded to runner namespaces.
- The `agentrunner-controller` chart's ClusterRole grants the agentrunner controller: read on all CRDs (including get/list/watch on `agenticrunnergithubapps` with `agenticrunnergithubapps/status` update/patch for the referenced GitHub App CRs, issue #417), status update, RW on configmaps/networkpolicies/roles/rolebindings/autoscalingrunnersets (create/delete/get/list/patch/update/watch), create/get/list/watch on persistentvolumeclaims (for controller-managed build caches), create/delete/get/list on pods (plus pods/status get; list reads the ephemeral verification Job pod termination messages, issue #419), get/list/watch/create/delete on batch jobs (the ephemeral `github-app-check` verification Jobs owned by `AgenticRunnerGitHubApp` CRs — a finished Job is deleted once its report is folded into the CR status, with `ttlSecondsAfterFinished` as a crash backstop), create/delete/patch/update on secrets (deliberately no get/list/watch: the controller ClusterRole never reads Secret contents — the arc-manager Role is applied through the RBAC-delegator identity instead), create/delete/get/patch/update on serviceaccounts, read-only on Deployments. The `impersonate` privilege on the core-group `serviceaccounts` resource (scoped by `resourceNames` to the RBAC-delegator ServiceAccount) is NOT part of the ClusterRole: it lives in a namespace-scoped `Role`/`RoleBinding` in the controller namespace (issue #433). When `spec.verify.enabled` is true (or the `agentrunner.wrossmorrow.org/verify-now` annotation changes), the controller launches one hardened, token-less, read-only-rootfs Job running `/usr/local/bin/github-app-check` from the github-auth image — the only component that dials `api.github.com` — and folds the Job pod's termination-message JSON report into the CR's `status` via `EvaluateAppPermissions`.

> **Upgrade note (v0.12.x arc-manager RBAC regression, issue #428)**: v0.12.0 removed
> `get`/`list` from the controller ClusterRole's secrets verbs while the renderer still
> produced the arc-manager `Role` granting them, so Kubernetes' privilege-escalation check
> rejected the apply and **every** `AgenticRunnerDeployment` failed with `ApplyFailed:
> attempting to grant RBAC permissions not currently held: secrets [get list]`. Recovery on a
> cluster stuck in that state:
>
> 1. Apply the new chart RBAC objects **before** rolling the new controller image —
>    `helm upgrade` the `agentrunner-controller` chart (installs the RBAC-delegator
>    `ServiceAccount` + `ClusterRole`, the `resourceNames`-scoped impersonate grant, and the
>    `--rbac-impersonate-as` arg), or apply the equivalent documents from
>    `config/controller/deployment.yaml` on the dev path. The impersonate grant is applied by
>    the admin identity, so the escalation check is satisfied at install time.
>    **BYO-RBAC installs (`rbac.create=false`)**: the chart renders no RBAC objects, but it
>    still passes `--rbac-impersonate-as` (the delegator name, pinned via
>    `rbac.delegatorServiceAccountName` or the derived `<fullname>-rbac-delegator`), so you
>    must hand-wire the four delegator objects the chart would otherwise install — the
>    delegator `ServiceAccount`, the ClusterRole holding the arc-manager rule set and its
>    `ClusterRoleBinding`, and the `resourceNames`-scoped impersonate `Role` with its
>    `RoleBinding` in the controller namespace (issue #433 moved the grant from a
>    ClusterRole/ClusterRoleBinding to namespace-scoped Role/RoleBinding)
>    (`charts/agentrunner-controller/templates/rbac.yaml` and
>    `config/controller/deployment.yaml` show the exact documents). Without the impersonate
>    grant the controller's Role applies keep failing (now on the impersonate call instead of
>    the escalation check).
> 2. Roll the new controller image (it must carry `--rbac-impersonate-as`; without the arg the
>    controller still applies the arc-manager `Role` as itself and fails the same way).
> 3. No manual cleanup: the rejected apply is atomic, so the failed creates left no partial
>    `Role`/`RoleBinding` objects. Existing `ApplyFailed` deployments reconcile on the next
>    resync (or touch an annotation to force an immediate resync) and flip back to
>    `Ready=True` with the arc-manager `Role` + `RoleBinding` in place.
> 4. **Impersonator grant narrowing (issue #433)**: the `<fullname>-rbac-impersonator`
>    grant is now a namespace-scoped `Role`/`RoleBinding` in the controller namespace
>    instead of a `ClusterRole`/`ClusterRoleBinding`. Helm users will see the old
>    ClusterRole/ClusterRoleBinding **deleted** and the (same-named) Role/RoleBinding
>    **created** on the next `helm upgrade` — one-time churn, no name changes, and no
>    controller-image change required (the impersonate call itself is unchanged).

## Egress modes

Envoy is the **always-on in-pod egress proxy** in every mode (EGR-00: Squid was
removed). Each deployment selects one of two enforcement modes via
`spec.agent.egress.mode` (`static` | `dynamic`; default `static`). The
deprecated `spec.agent.egress.backend` field remains as an alias: `envoy`
means `dynamic`, and `backend: squid` is rejected at validation with a
migration hint.

### Static mode (default, `spec.agent.egress.mode: static`)

The pod carries exactly one enforcement native sidecar: Envoy running a
**generated per-deployment bootstrap** (`<dep>-envoy-bootstrap` ConfigMap).
The merged allowlist (cluster defaults + toolchain + deployment + MCP +
gateway/session-sink endpoint hosts) is enforced inside Envoy's route config:
one `virtual_host` per allowlisted host plus a catch-all `domains: ["*"]`
virtual host that returns the ratified 403 `EGRESS_HOST_NOT_ALLOWED`
direct_response (carrying the `x-agentrunner-egress-reason` header). There is
no ext_proc filter, no decision-point sidecar, no `EgressGrant` CRD, and no
external dependency — the pod runs with
`automountServiceAccountToken: false` and no Kubernetes API access at all.
CONNECT targets are port-scoped (`:443` plus any explicit external HTTPS
endpoint port): the bootstrap keeps the `CONNECT` target port in `:authority`
(no `strip_any_host_port`), so every other port — and any port-less `CONNECT`
— falls through to the `403` deny route.

### Dynamic mode (`spec.agent.egress.mode: dynamic`)

Dynamic mode adds the **decision-point sidecar** to the Envoy sidecar pair
(both Kubernetes native sidecars, decision-point first):

- Envoy is an **explicit forward proxy at `127.0.0.1:10000`**: the runner/agent
  container points `HTTP_PROXY`/`HTTPS_PROXY` at the loopback listener (no
  `iptables` init container, no `NET_ADMIN`). HTTPS clients tunnel with
  `CONNECT <host>:443`; the ext_proc filter evaluates the CONNECT `:authority`,
  and upstreams go through Envoy's `dynamic_forward_proxy` (Envoy resolves the
  checked host itself and dials the resolved address). There is **no TLS
  interception** — no MITM certificates, no baked static SNI fallback list:
  the bootstrap carries no host policy.
- The CONNECT route never dials the upstream directly — the claimed CONNECT
  `:authority` is only what the client *claims*, so allowed tunnels hop into a
  `tls_inspect` internal listener (tls_inspector, single
  `transport_protocol: "tls"` chain, enabled by the
  `envoy.bootstrap.internal_listener` bootstrap extension) whose tcp_proxy
  re-presents the sniffed TLS SNI as a fresh CONNECT `:authority` into a
  `sni_ext_proc` internal listener, where the *same* ext_proc →
  dynamic_forward_proxy → router chain re-runs the full policy against the
  **real** SNI before any upstream dial. This defeats domain fronting (a
  `CONNECT` to an allowed host cannot smuggle a TLS session with a different
  SNI) and non-TLS smuggling: fail-closed corners are that a tunnel whose
  payload isn't TLS (SSH/C2) matches no filter chain in `tls_inspect` and the
  connection closes, and a missing/empty SNI expands Envoy's
  `%REQUESTED_SERVER_NAME%` substitution to `-`, which the decision-point
  denies as `EGRESS_HOST_INVALID`. Because the tunnel destination is
  rewritten to `<SNI>:443`, the CONNECT target port is effectively unused.
- The **decision-point** (the ext_proc server, now maintained in-repo as
  [`addons/egress-proctor`](../addons/egress-proctor/README.md), originally from
  the sibling [`wrossmorrow/agentrunner-envoyegress`](https://github.com/wrossmorrow/agentrunner-envoyegress)
  repo) is the only host-policy evaluator: a static `--allow` allowlist plus an
  in-pod informer watch on `EgressGrant` CRs, scoped to the pod's
  `{namespace, serviceAccount}` identity. The render gives each deployment a
  dedicated, deployment-name-prefixed ServiceAccount + namespaced read-only
  Role/RoleBinding (`get/list/watch` on `egressgrants.agentrunner.wrossmorrow.org`)
  with the projected-token trio mounted only in the decision-point container,
  so multiple dynamic-mode deployments can coexist in one namespace — and the
  grant-scope identity `{namespace, serviceAccount}` is per deployment (each
  deployment gets its own distinct identity in proctor escalations and
  `EgressGrant` specs).
- **Fail-closed**: Envoy's ext_proc filter uses `failure_mode_allow: false`, so
  an ext_proc failure fails the stream rather than allowing traffic through.
- **Ext_proc transport (default UDS, TCP explicit opt-out)**: the
  dynamic-mode decision-point serves ext_proc on the pod-private Unix socket
  `/var/run/decision-point/extproc.sock` (shared emptyDir: decision-point
  writable, envoy read-only, no other container), and the bootstrap's
  ext_proc cluster targets `pipe: {path: …}` — the verbatim vendored upstream
  payload since agentrunner-envoyegress v0.1.0+ (STATIC + h2c kept). There
  is no `grpc-extproc` containerPort, and envoy is gated on the
  decision-point's `httpGet /healthz` (in socket mode the binary binds the
  socket **before** `/healthz`, so a green health check is a valid cold-start
  gate). That keeps the unauthenticated ext_proc surface off the pod network
  and away from the `agent` container on loopback (EGR-07b posture). Setting
  `spec.agent.egress.extProcUnixSocket: false` explicitly opts back into the
  legacy loopback TCP listener `127.0.0.1:8443`: the decision-point renders
  without `--extproc-unix-socket` (plus the `grpc-extproc` containerPort and
  a tcpSocket startupProbe on it), and the bootstrap's ext_proc cluster
  endpoint is swapped to `socket_address 127.0.0.1:8443` at render time. That
  listener is shielded from other pods by the default-deny ingress
  NetworkPolicy, but it remains reachable by any process in the pod itself
  (unauthenticated h2c on `localhost:8443`). Any explicit value (true or
  false) requires dynamic mode (static renders are rejected). The socket
  stays at the binary's `0666` default so envoy (uid 101) reaches it without a pod
  fsGroup, and `options.yaml`'s `extproc_port` is ignored in socket mode (it
  only configures the SDK TCP path).

> **Upgrade note (rc3)**: the four decision-point resources (server-options
> ConfigMap, SA, Role, RoleBinding) are now deployment-name-prefixed, so
> multiple dynamic-mode deployments can share a namespace. After upgrading the
> controller, previously-applied **un-prefixed** resources
> (`decision-point-server-options`, `agentrunner-envoyegress-decision-point`
> Role/RoleBinding, `decision-point` SA) are no longer in the desired bundle
> and must be deleted manually — the controller does not prune stale objects.
> If the deployment is deleted and recreated anyway, deleting the deployment
> garbage-collects the owned resources via owner references. Also re-issue or re-scope any
> existing EgressGrants (and pending escalations) whose serviceAccount selector is the old
> `decision-point`: grant scope is `{namespace, serviceAccount}`, and the decision-point pods now
> run as `<deployment>-decision-point`, so grants naming the old SA stop matching and those hosts
> fail closed (`EGRESS_GRANT_SCOPE_MISMATCH`) until re-granted. Delete the stale un-prefixed SA
> promptly — until then, any pod in the namespace that sets `serviceAccountName: decision-point`
> keeps `get/list/watch` access on egressgrants.

> **Upgrade note (ext_proc transport, default UDS)**: the dynamic-mode ext_proc
> transport now defaults to the pod-private Unix socket (the former opt-in);
> existing dynamic deployments flip transport at their next pod roll — envoy
> and the decision-point roll together in the same pod spec, so there is no
> mixed-transport window. EgressGrants and grant-scope identities are
> unaffected (the transport is pod-local). Deployments that must keep the
> legacy loopback TCP listener set
> `spec.agent.egress.extProcUnixSocket: false` explicitly.

> **Upgrade note (EgressGrant API-group rename)**: the dynamic-mode `EgressGrant`
> CRD group changed from `egress.agentrunner.dev/v1alpha1` (the group shipped by
> the external sibling `agentrunner-envoyegress` proctor with v0.7.0) to
> `agentrunner.wrossmorrow.org/v1alpha1`. The controller, the doctor
> `k8s.egress_grant_crd` check, the render package's grant-watch Role/RoleBinding,
> and the in-repo proctor + decision-point (`addons/egress-proctor`,
> `charts/agentrunner-egress-proctor`) all target **only** the new group now — the
> old string appears nowhere in the code or templates. Kubernetes treats CRDs in
> different API groups as distinct resource types (no conversion webhook), so any
> deployment that followed the v0.7.0-era dynamic-mode docs (sibling-repo proctor
> with `egress.agentrunner.dev/v1alpha1` EgressGrant CRs) **silently breaks on
> upgrade**: the old-group CRD/grants stop matching, the decision-points' grant
> watch sees zero grants, and covered hosts **fail closed**
> (`EGRESS_HOST_NOT_ALLOWED` / `EGRESS_GRANT_SCOPE_MISMATCH` denials) until the
> migration completes; `agentrunner doctor` FAILs `k8s.egress_grant_crd` (the
> old-group CRD does not count). Migration steps:
>
> 1. **Detect** old-group resources: `kubectl get crd | grep egressgrants` — if
>    `egressgrants.egress.agentrunner.dev` exists and
>    `egressgrants.agentrunner.wrossmorrow.org` does not, migration is required.
>    Inventory the old grants first: `kubectl get -A egressgrants.egress.agentrunner.dev -o yaml > egressgrants-inventory.yaml`.
> 2. **Install the new-group CRD**:
>    `kubectl apply -f charts/agentrunner-egress-proctor/crds/egressgrants.yaml`
>    (byte-identical to `config/crd/egressgrants.yaml`), or via the
>    `charts/agentrunner-egress-proctor` Helm install (which ships the same CRD).
> 3. **Re-issue the grants** under the new group: recreate each inventoried
>    `EgressGrant` with
>    `apiVersion: agentrunner.wrossmorrow.org/v1alpha1` (or re-approve via the
>    proctor escalation / `/egress-request` comment intake). Grant-scope semantics
>    (`{namespace, serviceAccount}`) are unchanged, so the selectors carry over
>    as-is — subject to the rc3 SA-prefix rename above if that migration is still
>    pending.
> 4. **Confirm the proctor + decision-point identities match the in-repo values**
>    — group `agentrunner.wrossmorrow.org/v1alpha1` and decision-point image
>    `ghcr.io/wrossmorrow/agentrunner-egress-decision-point` (the former
>    sibling `agentrunner-envoyegress-decision-point` artifact). If you are still
>    running the **sibling** `agentrunner-envoyegress` proctor, its own group
>    migration is an external dependency this repo cannot verify: check its
>    release notes and confirm it writes `agentrunner.wrossmorrow.org/v1alpha1`
>    CRs and publishes the matching image names **before** upgrading, or move to
>    the in-repo `charts/agentrunner-egress-proctor` so both sides are pinned in
>    one place.
> 5. **Roll the dynamic-mode deployments and re-verify**: `agentrunner doctor`
>    passes `k8s.egress_grant_crd` and the decision-points resolve grants again
>    (403s stop). Only then delete the old CRD
>    `kubectl delete crd egressgrants.egress.agentrunner.dev` — that garbage-
>    collects the stale old-group grants.

### External proctor prerequisite (dynamic mode only)

Dynamic mode requires a deployed **proctor and the `EgressGrant` CRD
(`agentrunner.wrossmorrow.org/v1alpha1`) in the `agentrunner-egress`
namespace**. The supported install path is the in-repo chart
[`charts/agentrunner-egress-proctor`](../charts/agentrunner-egress-proctor/README.md)
(`oci://ghcr.io/wrossmorrow/charts/agentrunner-egress-proctor`): it ships the
new-group CRD, the mandatory TLS + TokenReview configuration, and the CA
distribution hook (`tlsDistributionNamespaces`). The sibling repo
[`wrossmorrow/agentrunner-envoyegress`](https://github.com/wrossmorrow/agentrunner-envoyegress)
remains a **legacy/external** source — its `deploy/README.md` /
`deploy/install-proctor.sh` still works, but the sibling system's own
`agentrunner.wrossmorrow.org` group migration is external to this repo (see the
API-group upgrade note above), so prefer the in-repo chart for new installs and
upgrade off the sibling path. Either way the controller's
`--egress-proctor-address` (default
`agentrunner-envoyegress.agentrunner-egress.svc.cluster.local:8443`) must point
at the proctor Service. Division of labor:

- The **decision-point** sidecar only *watches* `EgressGrant` CRs in its own
  namespace (fail closed when the CRD is missing or the grant source errors).
- The **proctor** owns all CR writes: the admin approval path (`proctor approve`)
  and the `/egress-request` comment intake (`proctor watch-comments`).
- **agentrunner never reads EgressGrant itself** — coupling to the sibling
  system is by address/config only (no CRD handling in the agentrunner
  controller; the render package's Go import of the in-repo `pkg/egresswire`
  module — vendored from the sibling repo — is the static bootstrap
  *renderer* — no client/config coupling).

**Authenticated decision-point → proctor channel (agentrunner-envoyegress ≥
v0.2.0).** The decision-point dials the proctor over TLS with a pinned CA —
`ConfigMap/proctor-ca` (key `ca.crt`, mounted `--proctor-ca`) — plus a
projected ServiceAccount bearer scoped to the audience
`agentrunner-egress-proctor` (mounted `--proctor-token`, TokenReview auth,
`--auth-mode=required` on the proctor). Both flags are **required**: v0.2.0
removed the plaintext fallback, and the decision-point fails at startup without
the pair. The proctor install distributes the CA per caller namespace via
`tlsDistributionNamespaces` in `charts/agentrunner-egress-proctor` (or
`TLS_DISTRIBUTION_NAMESPACES` in the legacy sibling repo's
`deploy/install-proctor.sh`, or a trust-manager Bundle) — every runner namespace must be in that list (the
doctor's `k8s.egress_proctor_ca` check FAILs otherwise).

The two credential mounts (`proctor-ca`, `proctor-token`) exist **only** in
the decision-point container — token separation: a leaked proctor token cannot
authenticate to the Kubernetes API, and vice versa (the kube-api-token
projection is decision-point-only for the same reason). No NetworkPolicy rule
backs the TLS channel: it rides the existing namespace-scoped proctor `:8443`
rule, and the projected token is issued by the kubelet (no Kubernetes API
egress).

**Rollout order (plaintext → v0.2.0 migration).** The authenticated channel is
a hard cutover — there is no dual-stack period:

1. Install cert-manager (PKI for the proctor serving certificate; the
   `charts/envoyegress-proctor` chart renders the same manifest).
2. Upgrade the proctor to **v0.2.0** (TLS + `--auth-mode=required`, no opt-out)
   and distribute the `proctor-ca` ConfigMap to every runner namespace.
3. Roll the `agentrunner-controller` (new render emits the
   `--proctor-ca`/`--proctor-token` args and the volumes), then restart runner
   pods to pick up the new sidecar args.

**Migration hazard:** the cutover fails closed in both directions — an old
(plaintext) render pointed at the already-upgraded v0.2.0 proctor cannot
complete the TLS handshake, and a new (TLS-required) render pointed at a
not-yet-upgraded v0.1.0 proctor cannot either. Dynamic grants and escalations
degrade to fail-closed denials until both sides run v0.2.0. Roll the proctor
upgrade and the controller + runner-pod rollout in one maintenance window;
never leave the two sides mismatched for longer than that.

**Port contract (v0.2.0).** The proctor's `:8443` listener is gRPC-only;
health/metrics moved to `--health-addr` (default `:8080`). Update any proctor
probes or Prometheus scrape configs that targeted `:8443`.

### Denial convention (ratified)

The authoritative definition lives in the sibling repo's
`docs/ARCHITECTURE.md` ("Egress denial convention (ratified)"); this section is
the agentrunner-side restatement so agent instructions can point runners at it.
The client of every denial 403 is an LLM agent, so the body is actionable and
greppable, not a bare proxy error.

**403 body** — plain text, one logical line:

```
<REASON_CODE>: <host>. <guidance>.
```

`<REASON_CODE>` is a stable machine-readable token — a wire-visible contract
agents grep for (new codes are additive; existing codes are never redefined or
removed). Example plain denial:

```
EGRESS_HOST_NOT_ALLOWED: wrossmorrowart.com. To request temporary access, post an /egress-request comment (see the agentrunner egress documentation for the channel and required fields).
```

Denial reason codes:

| Code | Meaning |
|---|---|
| `EGRESS_HOST_NOT_ALLOWED` | Host is valid but not allowlisted and not covered by a grant. |
| `EGRESS_HOST_INVALID` | Host string could not be normalized (empty or unparseable). |
| `EGRESS_REQUEST_INVALID` | Request itself was missing identity data (namespace or service account). |
| `EGRESS_GRANT_REQUIRED` | No static match and no covering grant at all. |
| `EGRESS_GRANT_EXPIRED` | A grant covers the host for this scope, but its expiry has passed. |
| `EGRESS_GRANT_SCOPE_MISMATCH` | A grant covers the host, but its namespace/serviceAccount selectors don't match. |
| `EGRESS_GRANT_MALFORMED` | Only malformed cache entries were present for the host. |
| `EGRESS_GRANT_SOURCE_ERROR` | Grant source failed or is not configured (fail-closed). |

(`EGRESS_ALLOWED_STATIC`, `EGRESS_ALLOWED_GRANT`, `EGRESS_ALLOWED_ESCALATION`,
and `EGRESS_ALLOWED_ESCALATION_APPROVED` are allow-path tokens and never appear
in a 403 body.)

**Denial headers** — decision-point (dynamic-mode) denials also carry a
compact response-header suite under the project-owned `x-agentrunner-`
prefix:

| Header | Value | Omit rule |
|---|---|---|
| `x-agentrunner-egress-reason` | the reason code (same token as the body) | never — present on every 403 |
| `x-agentrunner-egress-host` | the normalized denied host | omitted when the host is empty or does not normalize cleanly |
| `x-agentrunner-egress-escalation` | the escalation / denied CR ref (`namespace/name`) | omitted unless the escalation was recorded |
| `x-agentrunner-egress-guidance` | the single-line guidance string | never — present on every 403 |

**Static-mode scope** — this header suite (and the
`<REASON_CODE>: <host>. <guidance>.` body shape above) describes the
decision-point's denials. The
static-mode bootstrap's own 403s are fixed `direct_response` replies: they
carry only the `x-agentrunner-egress-reason: EGRESS_HOST_NOT_ALLOWED` header
plus the compact `EGRESS_HOST_NOT_ALLOWED` body token (no host, escalation,
or guidance headers — static mode has no escalation flow and no per-host
guidance source). Agents hitting a static-mode 403 should treat
`EGRESS_HOST_NOT_ALLOWED` as "this host is not in this deployment's static
allowlist; ask an operator to add it".

**CONNECT caveat** — denied HTTPS requests fail at the `CONNECT` stage, and
standard HTTPS clients (`curl`, `git`, Go `net/http`, Python
`urllib3`/`requests`) **discard the 403 response body**, surfacing only e.g.
`Received HTTP code 403 from proxy after CONNECT`. The header suite is the only
client-observable denial signal on the CONNECT path: `curl -v` on a CONNECT
denial shows the reason, host, escalation ref (when recorded), and guidance in
the response headers. One exception in dynamic mode: a `CONNECT` whose claimed host is allowed but
whose tunneled TLS SNI is *not* is denied inside the tunnel — the client sees
the CONNECT succeed and then the tunnel close (or a TLS failure), not a proxy
403. That SNI-layer denial is auditable: the `sni_ext_proc` hop re-runs the
policy chain on the real SNI and its render-time-injected stdout access log
records the denial (see [Egress access logs](#egress-access-logs) below).

**Escalation hold** — when the decision-point can't decide (no static match, no
covering grant, no user directive), it holds the request ~30s while it asks the
proctor (`Resolve`). The hold is a blocking wait **on denials only**, so with a
proctor configured, expect ~30s of extra latency on denials (never on allows).
Escalations are recorded as a pending `EgressGrant` CR (empty `spec.approvedBy`,
which is never enforceable); approval is a human flipping that field via
`proctor approve`. The 403 guidance for an escalated denial tells the agent to
**back off and retry shortly** — each retry re-holds for another ~30s.

**`/egress-request` comment flow** — agents request temporary access by posting
a comment on the repo that owns the agent workflow:

```
/egress-request <host> <ttl> <reason>
```

One host per comment. `<ttl>` is a Go duration string (`30m`, `48h`) capped at
**168h (7 days)** by the EgressGrant CRD's CEL validation — there are no
"no expiry" grants. `<reason>` is a required human-readable justification. The
proctor's comment intake either commits a **pending** `EgressGrant` CR (awaiting
human approval) or replies with an actionable rejection; a comment request can
never allow egress on its own.

### Vendored configuration

The egresswire Go module is vendored in-repo as
[`pkg/egresswire/`](../pkg/egresswire/) (issue #333, vendored from
[`wrossmorrow/agentrunner-envoyegress`](https://github.com/wrossmorrow/agentrunner-envoyegress));
`pkg/render` imports it from there (issue #334). The dynamic-mode render
input stays a verbatim copy from the same upstream repo in
[`pkg/render/testdata/`](../pkg/render/testdata/) (go:embed).

The vendored module is **not** wholly upstream-owned: since issue #335 it
carries an intentional, documented in-repo divergence — the EGR-14a
credential-injection bootstrap builder (`credentialproxy.go` +
`credentialproxy_test.go`, the `credential-injection-static.yaml` /
`credential-sds-gateway.yaml` / `credential-sds-mcp-docs.yaml` goldens —
one per-credential one-resource SDS document per fixture since issue
#347 — and a three-entry addition to
`dynamic_test.go`'s `goldenVariants`), moved from `pkg/render` before any
upstream counterpart existed. The authoritative divergence list and the
re-sync rule (preserve/re-apply these files rather than taking the
upstream version wholesale) live in [`pkg/egresswire/NOTICE`](../pkg/egresswire/NOTICE);
the same files are the candidate set for upstreaming and re-pinning the
NOTICE once upstream contains them.

The static-mode Envoy bootstrap is **not** vendored: since
agentrunner-envoyegress v0.2.2 it is rendered by the `pkg/egresswire` Go
module (`RenderStaticBootstrap`) — in-repo since issue #333 — the single
source of truth shared across consumer repos (issue #306).

That render is **fail-closed**: `RenderStaticBootstrap` validates every
allowlist domain and endpoint pin key and rejects anything that is not a
clean DNS-label hostname. Unusual-but-possibly-in-use endpoint spellings
such as `http://my_host/` (underscores), `http://[::1]:8080/` (IP
literals), or a trailing-dot FQDN (`gw.ns.svc.cluster.local.`) therefore
hard-fail `Render` with an error (blocking the Deployment) instead of
producing a bootstrap Envoy would reject or silently mis-route — drop the
offending character(s) from the endpoint/allowlist spelling.

| Vendored file | Upstream source | Guarded by |
|---|---|---|
| `envoy-bootstrap.yaml` | `deploy/envoy/proctor-bootstrap.yaml` (`envoy.yaml` payload) | `TestEnvoyBootstrapParity` |

Since issue #307 the `decision-point` server-options payload is no longer
vendored: the render source is `egresswire.DecisionPointServerOptionsForTCP`
(the in-repo `pkg/egresswire` module, vendored from `agentrunner-envoyegress`;
it mirrors the
upstream `deploy/decision-point.yaml` `options.yaml` payload), and
`TestEnvoyServerOptionsParity` pins its invariants (`extproc_port: 8443`,
all SDK `ServerOptions` fields spelled out).

The parity tests pin the load-bearing invariants (loopback listener at
`127.0.0.1:10000`, ext_proc against the local decision-point over the
pod-private Unix socket `pipe:` endpoint, no host
policy, the `tls_inspect`/`sni_ext_proc` SNI re-check topology — CONNECT route
on `tls_inspect_cluster`, no `default_filter_chain` on `tls_inspect` —,
`extproc_port: 8443`, all SDK `ServerOptions` fields spelled out).
The vendored copies correspond to upstream commit
`65c64d53376abc153d0da4104723d079d73e1808` (v0.2.0) — use that SHA (or a newer verified
one) as the sync reference when upstream changes these manifests (the
`pkg/egresswire` module copy drifts with them via the module's own parity
tests).

The vendored `envoy-bootstrap.yaml` is nonetheless **modified at render time**:
`buildEnvoyBootstrapConfigMap` unmarshals the embedded YAML, sets an
`access_log` node on both HttpConnectionManager `typed_config`s — the outer
`egress` listener and the `sni_ext_proc` SNI re-check hop, which evaluates the
real TLS SNI and logs its denials to the same stdout audit trail — and
re-marshals (`injectEnvoyAccessLog` in `pkg/render`). The default (UDS) top
ology renders the verbatim pipe bootstrap; only the explicit
`extProcUnixSocket: false` TCP opt-out additionally swaps the decision-point
ext_proc cluster endpoint to the loopback `socket_address 127.0.0.1:8443`
(`switchExtProcEndpointToSocket`, fail-closed on any shape it does not
recognize). The file on disk stays
verbatim, so `TestEnvoyBootstrapParity` still guards the upstream payload
unchanged, and `TestDynamicEnvoyAccessLogInjection` pins that the rendered
dynamic `envoy.yaml` equals the vendored payload plus exactly those
`access_log` additions. The
static-mode bootstrap is generated by the in-repo `pkg/egresswire`
builder, so its `access_log` block is emitted directly by the in-repo
renderer instead of being injected.

### Egress access logs

Both egress modes emit **structured JSON access logs on Envoy's stdout**
(EGR-00 item 3, `docs/SECURITY.md`): one JSON line per proxied request. Stdout
is the deliberate sink — no extra clusters in `static_resources`, no new
container ports, no new NetworkPolicy rules, no volume mounts, and the envoy
sidecar keeps `readOnlyRootFilesystem: true` (logs never touch the filesystem).
GKE Autopilot ships container stdout to Cloud Logging automatically, even after
ephemeral runner pods terminate (see [ONBOARDING.md](ONBOARDING.md) §6a for how
to find the logs).

Per-request fields (`log_format.json_format` on the HttpConnectionManager's
`envoy.access_loggers.stdout` entry):

| Field | Substitution | Meaning |
|---|---|---|
| `method` | `%REQ(:METHOD)%` | Request method (e.g. `CONNECT` for HTTPS tunnels, `GET`/`POST` for absolute-form plain HTTP). |
| `authority` | `%REQ(:AUTHORITY)%` | The `:authority` the client dialed (`host`, or `host:port` for CONNECT targets). |
| `response_code` | `%RESPONSE_CODE%` | Response status (`200` for tunneled/proxied requests, `403` for denials). |
| `response_flags` | `%RESPONSE_FLAGS%` | Envoy response flags (`-` when none; denials via `direct_response` carry flags such as `NR`). |
| `bytes_received` / `bytes_sent` | `%BYTES_RECEIVED%` / `%BYTES_SENT%` | Byte counts for the request/response. |
| `duration` | `%DURATION%` | Total request duration in milliseconds. |
| `upstream_host` | `%UPSTREAM_HOST%` | The upstream host Envoy dialed. With no upstream (e.g. a `403` denial via `direct_response`), an absent value renders as JSON `null` in `json_format`, so denials emit `"upstream_host":null` — not `-`. |
| `egress` | `%DYNAMIC_METADATA(egress)%` | **Dynamic mode only** — see below. |

Sample line (dynamic mode):

```json
{"authority":"api.github.com:443","bytes_received":0,"bytes_sent":1042,"duration":183,"egress":{"namespace":"actions-runners","service_account":"go-reviewer-decision-point"},"method":"CONNECT","response_code":200,"response_flags":"-","upstream_host":"140.82.121.6:443"}
```

Reading the `egress` field: in dynamic mode the decision-point sidecar attaches
its caller-identity dynamic metadata under the `egress` namespace, and the
rendered `access_log` emits it via `%DYNAMIC_METADATA(egress)%` — the vendored
bootstrap's ext_proc filter already accepts that namespace
(`metadata_options.receiving_namespaces.untyped: [egress]`), so the metadata
survives to the log. The object's keys are whatever caller identity the
decision-point attaches (sample above is illustrative). `json_format` always
emits a parseable JSON line: when the decision-point attached no metadata, the
field renders as JSON `null` (an attached-but-empty struct renders as `{}`)
instead of breaking the line. Static mode omits the `egress` field
entirely — the decision-point never runs there. Static-mode denials are the
audit trail on their own: a denied host produces a `403` line with
`EGRESS_HOST_NOT_ALLOWED` semantics and `"upstream_host":null`.

In dynamic mode the injection lands on **two** HttpConnectionManagers (see
[Vendored configuration](#vendored-configuration) above): the outer `egress`
listener and the `sni_ext_proc` SNI re-check hop. The outer listener logs the
`CONNECT` for the *claimed* `:authority`; the `sni_ext_proc` hop logs the
re-check request for the *real* SNI (`:authority = <real SNI>:443`), so a
SNI-layer denial — which never reaches the client as a 403 (the `CONNECT`
already succeeded; see the **CONNECT caveat** above) — still produces a `403`
line in the stdout audit trail, alongside the decision-point logs. When a
client sends no SNI the hop receives `:authority = -:443`, denied as
`EGRESS_HOST_INVALID` and logged the same way.

## CRD schema summaries

All five CRDs live in group `agentrunner.wrossmorrow.org/v1alpha1` (storage version
`v1alpha1`) and are declared in [`config/crd/`](../config/crd/). The bundled
chart CRDs ([`charts/agentrunner-controller/crds/`](../charts/agentrunner-controller/crds/))
are kept byte-identical to `config/crd/` via `scripts/sync-chart-crds.sh`
(`just sync-chart-crds`).

### AgenticRunnerToolchain (cluster-scoped, `artc`)

Shared image + resources + instructions for one toolchain. Referenced from
Deployments by name.

| Field | Required | Default | Purpose |
|---|---|---|---|
| `spec.image` | yes | — | Container image for the agent sidecar (`agentrunnerd` + `pi`). |
| `spec.resources.requests` | no | — | Arbitrary key/value map (e.g. `cpu: 2`, `memory: 4Gi`, `ephemeral-storage: 8Gi`). |
| `spec.resources.limits` | no | — | Arbitrary key/value map (e.g. `cpu: 4`, `memory: 8Gi`). |
| `spec.egressAllowlist` | no | `[]` (+ cluster default) | Extra egress hosts for the Envoy allowlist/NetworkPolicy (e.g. `proxy.golang.org`, `sum.golang.org`). |
| `spec.agentsMd` | no | — | AGENTS.md-style guidance appended as `15-toolchain-crd.md` to the agent prompt.

`spec.resources` sizes the **agent sidecar only**. When it is omitted, the
agent renders with no `resources` block and GKE Autopilot's platform defaults
(500m CPU / 2Gi memory / 1Gi ephemeral-storage) apply — so toolchain resources
are effectively required on Autopilot (see the sizing guidance in
[ONBOARDING.md](ONBOARDING.md)). The helper sidecars (`envoy`,
`decision-point` (dynamic mode only), `github-auth`) and the stock `runner`
container (which
only waits for jobs and runs the thin `uses: ./action` step) instead get fixed,
intentionally small, non-configurable resources blocks from `pkg/render` —
build/toolchain headroom is sized via the toolchain, not these containers.

### AgenticRunnerDeployment (namespaced, `ard`; status subresource)

One runner scale set. Compiles to an `AutoscalingRunnerSet` + agent/egress
ConfigMaps + ARC controller Role/Binding + NetworkPolicy.

| Field | Required | Default | Purpose |
|---|---|---|---|
| `spec.runner.githubConfigUrl` | yes | — | GitHub repo URL (e.g. `https://github.com/<org>/<repo>`). |
| `spec.runner.githubConfigSecret` | no | — | Secret name holding ARC registration auth (`github_token` PAT or `github_app_*` keys). |
| `spec.runner.runnerScaleSetName` | yes | — | ARC runner scale-set name; the caller workflow uses it as `runs-on:`. |
| `spec.runner.minRunners` / `maxRunners` | no | 0 / 0 (no schema defaults; unset renders as 0) | Autoscaling bounds. |
| `spec.runner.runnerImage` | no | stock `actions-runner` | Override for the stock container; usually left empty. |
| `spec.runner.serviceAccountName` | no | — | Dedicated SA for the pod. **Recommended: give every deployment its own SA** when any `projectedToken` auth is in play — projected tokens identify the pod's ServiceAccount, so deployments sharing `default` are indistinguishable to the upstream and per-deployment identity/ACL collapses to one shared principal (`agentrunner-doctor` WARNs as `k8s.projected_token.shared_service_account`). |
| `spec.toolchainRef.name` | yes | — | Name of an `AgenticRunnerToolchain`. |
| `spec.buildCacheRef` | no | — | Optional `AgenticRunnerBuildCache` reference (`name`, optional `subPath`, optional `readOnly` override) mounted at `/home/runner/_work/_cache` on `agent`. |
| `spec.agent.harness` | no | `pi` | Agent harness (pi). |
| `spec.agent.mode` | no | `read-only` | `read-only` (suggest) or `write-branch` (or unspecified = read-only). |
| `spec.agent.provider` | no | — | Provider override for harness selection. |
| `spec.agent.model` | yes | — | Model id (e.g. `claude-sonnet-4-5`). |
| `spec.agent.allowedModels` | no | `[]` | Overrideable model allowlist passed to the harness (supports per-run overrides). |
| `spec.agent.gateway.endpoint` | yes | — | Model gateway endpoint (OpenAI-compatible). |
| `spec.agent.gateway.authSecretRef.name` | no | — | Secret carrying the gateway bearer token (required only for gateways that require auth). EGR-14a: the Secret is mounted read-only into the `envoy` sidecar only — Envoy's `credential_injector` adds the bearer at the loopback credential proxy (`http://127.0.0.1:10001/gateway/...`), which the agent's gateway endpoint is rewritten to; no `AGENT_GATEWAY_TOKEN` env ever reaches `agent`. |
| `spec.agent.gateway.projectedToken` | no | — | Alternative to `authSecretRef` (mutually exclusive with it): authenticate the gateway with a kubelet-projected ServiceAccount token instead of a static Secret. `audience` required (non-empty, no whitespace); `expirationSeconds` must be 0 (3600s default at render time) or within [600, 86400]. The token rides the same :10001 credential proxy as an `authSecretRef` bearer. See [MCP Gateway (optional)](#mcp-gateway-optional) for the per-deployment SA caveat. |
| `spec.agent.limits` | no | — | `maxTurns`, `maxDuration` (e.g. `15m`), `maxCostUsd`, `contextWindow`, `maxTokens`, `maxTransportRetries`. |
| `spec.agent.protectedBranches` | no | `[main, master, HEAD]` | Branches the agent must never push to in `write-branch` mode. |
| `spec.agent.mcpServerRefs` | no | `[]` | Names of `AgenticRunnerMCPServer` resources (resolved by controller). |
| `spec.agent.mcpServers` | no | `[]` | Inline MCP server declarations (same shape as `spec`). |
| `spec.agent.egress.mode` | no | `static` | Egress enforcement mode: `static` (default; Envoy enforces the merged allowlist in its generated route config — no external dependency) or `dynamic` (Envoy + decision-point sidecar pair; requires the external proctor + `EgressGrant` CRD — see [Egress modes](#egress-modes)). |
| `spec.agent.egress.backend` | no | — | **Deprecated** (EGR-00). `envoy` is an alias for `mode: dynamic`; `squid` is rejected (Squid was removed). |
| `spec.agent.egress.extProcUnixSocket` | no | `true` | Selects the Envoy ↔ decision-point ext_proc transport: default (unset) is the pod-private Unix-socket (`/var/run/decision-point/extproc.sock`); only an explicit `false` opts back into the legacy loopback TCP `127.0.0.1:8443` listener. Any explicit value requires dynamic mode (static renders are rejected). See [Egress modes](#egress-modes). |
| `spec.agent.sessionSink` | no | — | Fail-open session transcript archival (`endpoint` + `authSecretRef`, or `projectedToken` — same `audience`/`expirationSeconds` semantics and `authSecretRef` mutual exclusion as the gateway row above). |
| `spec.agent.runAuthSecretRef` | no | `key: token` | Optional shared bearer token (`name` + `key`; `key` defaults to `token` when omitted) that `agentrunnerd` requires on `POST /run` / `POST /review` (`AGENTRUNNER_RUN_TOKEN_FILE`, mounted read-only into `agent` and `runner`; the composite action presents it automatically). When unset, the endpoints rely on the `127.0.0.1` bind and the pod network boundary. |
| `spec.agent.systemPromptRef` | no | — | `configMapName` + `key` for the base prompt (e.g. `00-base.md`). |
| `spec.agent.agentsMd` | no | — | Extra AGENTS.md-style instructions appended as `20-deployment.md`. |
| `spec.agent.githubAppSecretRef` / `githubAppConfigMapRef` | no | — | Repo-scoped GitHub App App-side wiring (private key, app id / installation id). |
| `spec.agent.githubAppId` / `githubAppInstallationId` | no | — | Inline App id / installation id (else read from secret/configMap ref). |
| `spec.agent.githubAppRef` | no | — | Name of a namespace-scoped `AgenticRunnerGitHubApp` carrying the App identity + least-privilege intent (mutually exclusive with the inline `githubApp*` fields above); the controller resolves the CR at render time. See [AgenticRunnerGitHubApp](#agenticrunnergithubapp-namespaced-argapp-status-subresource). |
| `status` | no | — | `Ready` condition. |

### AgenticRunnerGitHubApp (namespaced, `argapp`; status subresource)

Declares one GitHub App per namespace: the App private-key PEM Secret reference,
the App/Installation identifiers, convenience URLs, and the least-privilege
security intent (`spec.intent`) the App's live GitHub permissions are
re-verified against. `AgenticRunnerDeployment` resources reference it via
`spec.agent.githubAppRef` (same namespace only) instead of repeating the inline
`spec.agent.githubApp*` credential fields.

| Field | Required | Default | Purpose |
|---|---|---|---|
| `spec.intent` | yes | — | Least-privilege security intent: `review`, `author`, `release`, `merge`, or `controller` (the per-intent permission matrices are documented in [SECURITY.md](SECURITY.md) and enforced by `EvaluateAppPermissions`). Must be compatible with the referencing deployment's `spec.agent.mode` — read-only deployments reject write-intent Apps (`author`/`merge`) and write-branch deployments reject read-intent Apps (`review`); `controller` and `release` intents pass in both modes (this is the matrix enforced at render time and by `agentrunner-doctor`, `ValidateGitHubAppIntentMode`). |
| `spec.appId` / `spec.appIdRef` | one of | — | Numeric GitHub App ID, as a literal or a ConfigMap key reference (mutually exclusive). |
| `spec.installationId` / `spec.installationIdRef` | one of | — | GitHub App installation ID, as a literal or a ConfigMap key reference (mutually exclusive). |
| `spec.privateKeySecretRef` | yes | — | Secret in the same namespace carrying the App private-key PEM (`key` optional, defaults to `private-key.pem`). Mounted only into the `github-auth` sidecar of referencing pods and the ephemeral verification Job; the controller never reads it. |
| `spec.clientId` / `spec.clientIdRef` | no | — | Optional OAuth client ID (literal or ConfigMap key reference; convenience). |
| `spec.urls.settings` / `spec.urls.installation` | no | — | Convenience GitHub settings / installation-selection URLs. |
| `spec.verify.enabled` / `spec.verify.interval` | no | `false` / `24h` (minimum `5m`) | Live-permission re-verification cadence; the `agentrunner.wrossmorrow.org/verify-now` annotation forces an immediate check. |
| `status.phase` | — | — | `Pending`, `Ready`, `OverPrivileged`, `UnderPrivileged`, `Suspended`, or `Error`, plus the reported `permissions`, `excessPermissions`/`missingPermissions`, and `lastVerifiedAt`. `agentrunner-doctor` FAILs on `Error`/`Suspended`/`UnderPrivileged`, WARNs on `OverPrivileged` or on a `Pending` phase with verification enabled but never verified (`k8s.githubapp.<deployment>` checks). |

**Check-Job architecture.** The controller (`GitHubAppVerifyReconciler`) never
dials `api.github.com` and never reads Secret contents: when
`spec.verify.enabled` is true (or the `verify-now` annotation changes), it
creates one ephemeral batch Job running `/usr/local/bin/github-app-check`
(from the github-auth image). The controller creates the Job → the Job calls
GitHub (exactly one read-only `GET /app/installations/<id>` with an App JWT)
→ the result travels back via the Job pod's termination message (< 4 KiB
JSON) → the controller folds the report into the CR `status` via
`EvaluateAppPermissions` and deletes the Job (`ttlSecondsAfterFinished` as a
crash backstop). The Job mounts only the single referenced App's PEM Secret and
runs with `automountServiceAccountToken: false` (zero Kubernetes API
permissions). The security-boundary write-up and per-intent permission
matrices live in [SECURITY.md](SECURITY.md); quickstart in
[ONBOARDING.md](ONBOARDING.md).

### AgenticRunnerMCPServer (namespaced, `armcp`)

One MCP server connection for the `agent` sidecar. Referenced from
Deployments either by name (`mcpServerRefs`) or inline (`mcpServers[]`).

| Field | Required | Default | Purpose |
|---|---|---|---|
| `spec.url` | one of `url`/`command` | — | Remote MCP server URL. |
| `spec.command` | one of `url`/`command` | — | Local subprocess command (e.g. `npx`). |
| `spec.args` / `spec.headers` | no | — | Extra subprocess args; per-request headers. |
| `spec.authSecretRef` | no | — | Secret carrying the bearer token for the MCP server (EGR-14a: mounted read-only into `envoy` only; bearer injected by Envoy `credential_injector` at `http://127.0.0.1:10001/mcp/<name>/...`, the URL rewritten into `config.json`; no `AGENTRUNNER_MCP_TOKEN_<NAME>` env reaches `agent`). |
| `spec.projectedToken` | no | — | Alternative to `authSecretRef` (mutually exclusive; valid only with `url`): authenticate the MCP endpoint with a kubelet-projected ServiceAccount token — `audience` required, `expirationSeconds` 0 (3600s default) or [600, 86400]. The token rides the same :10001 credential proxy (`http://127.0.0.1:10001/mcp/<name>/...`). Inline `spec.agent.mcpServers[]` entries share this exact shape, as do deployments' `spec.agent.gateway` / `spec.agent.sessionSink` (`projectedToken` is fully supported on all three; static `authSecretRef` remains fully supported everywhere). Give each deployment its own `spec.runner.serviceAccountName` — see `k8s.projected_token.shared_service_account` in [MCP Gateway (optional)](#mcp-gateway-optional). |
| `spec.egressAllowlist` | no | — | Extra egress hosts for the Envoy allowlist/NetworkPolicy (e.g. the MCP host). |
| `spec.agentsMd` | no | — | MCP-server-specific `18-mcp-<name>.md` prompt guidance. |

### AgenticRunnerBuildCache (namespaced, `arbc`)

Shared Kubernetes build/dependency cache mounted at `/home/runner/_work/_cache`
inside the `agent` sidecar only (when omitted, `/home/runner/_work/_cache` stays
on the pod's ephemeral `work` `emptyDir`). Runner pods always set
`fsGroupChangePolicy: OnRootMismatch` so warm PVCs do not incur recursive
`chown` overhead on pod startup. Go modules (`GOMODCACHE`), Python
(`PIP_CACHE_DIR`, `UV_CACHE_DIR`), Node (`npm_config_cache`, `PNPM_STORE_DIR`),
Java (`GRADLE_USER_HOME`, `MAVEN_OPTS`), and Cargo registry (`CARGO_HOME`) stay
on the shared cache; Go build/lint caches (`GOCACHE=/home/runner/_work/_go_build`,
`GOLANGCI_LINT_CACHE=/home/runner/_work/_golangci_lint`) and Rust
`CARGO_TARGET_DIR` (`/home/runner/_work/_cargo_target`) stay pod-local to avoid
lock contention and small-file NFS latency across concurrent pods.

| Field | Required | Default | Purpose |
|---|---|---|---|
| `spec.persistentVolumeClaim.claimName` | one backend | — | Bind an existing PVC in the same namespace (mutually exclusive with `size`). |
| `spec.persistentVolumeClaim.size` | one backend | — | Controller-managed PVC size (e.g. `20Gi`, created once and owned by `AgenticRunnerBuildCache`; subsequent edits do not mutate the PVC — resize or recreate the PVC directly). |
| `spec.persistentVolumeClaim.storageClassName` | no | cluster default | StorageClass for a controller-managed PVC (`ReadWriteMany` recommended when `maxRunners > 1`). |
| `spec.persistentVolumeClaim.accessModes` | no | `[ReadWriteMany]` | Access modes for a controller-managed PVC. |
| `spec.hostPath.path` / `type` | one backend | `DirectoryOrCreate` | Node-local directory backend (for dedicated single-tenant / kind / pinned runner pools). |
| `spec.subPath` | no | `""` | Optional base relative subPath within the cache volume (joined with `spec.buildCacheRef.subPath`). |
| `spec.readOnly` | no | `false` | Mount the cache read-only (for example on read-only reviewers sharing an author cache); when `spec.remote.http` is configured, also omits `authSecretRef` and applies the protocol's read-only mode (`--read-only` for bazel-remote, `SCCACHE_WEBDAV_RW_MODE=READ_ONLY` for webdav, `AGENTRUNNER_GRADLE_CACHE_READONLY=true` for http). |
| `spec.remote.http.endpoint` | optional remote backend | — | Base HTTP(S) URL of the remote cache — a `bazel-remote`-compatible CAS/AC endpoint for `protocol: bazel-remote`, a WebDAV endpoint for `protocol: webdav`, or the `HttpBuildCache` base URL for `protocol: http` (pure-remote or hybrid alongside a PVC/hostPath). Injects the selected protocol's toolchain env (`GOCACHEPROG` / `SCCACHE_WEBDAV_*` / Gradle init-script env) on `agent` and wires `NetworkPolicy` + `NO_PROXY` automatically. |
| `spec.remote.http.prefix` | no | deployment repo / name | Optional key namespace prefix mixed into remote action IDs (joined with `spec.buildCacheRef.subPath`). |
| `spec.remote.http.protocol` | no | `bazel-remote` | Selects which toolchain env injection `spec.remote.http` applies: `bazel-remote` (or unset) injects Go `GOCACHEPROG`; `webdav` injects Rust `RUSTC_WRAPPER=/usr/local/bin/sccache` + `SCCACHE_WEBDAV_ENDPOINT`/`SCCACHE_WEBDAV_KEY_PREFIX` (+ `SCCACHE_WEBDAV_RW_MODE=READ_ONLY` when read-only — sccache's documented read-only switch for the WebDAV backend); `http` injects Java/Gradle `AGENTRUNNER_GRADLE_CACHE_URL`/`AGENTRUNNER_GRADLE_CACHE_READONLY` — the fail-open init script (`/opt/agentrunner/gradle-init/cache.init.gradle`) is baked into the image and installed into `$GRADLE_HOME/init.d/`, which the baked `gradle` binary auto-loads without `GRADLE_OPTS` (the gradle/gradlew launchers pass `GRADLE_OPTS` straight to the JVM as JVM arguments, so it cannot carry `-I`). Caveat: the `./gradlew` wrapper resolves its own distribution and does not read `$GRADLE_HOME/init.d`, and `/home/runner/_work` is mounted at runtime on every pod, so nothing is baked under `$GRADLE_USER_HOME`; wrapper-based jobs must pass the script via `-I /opt/agentrunner/gradle-init/cache.init.gradle`. All three reuse the same Envoy `:10001` credential-proxy, Secret-mount, EGR-06, and `NO_PROXY` boundary. |
| `spec.remote.http.authSecretRef` | no | — | Optional Secret in the same namespace for write/auth credentials. Mounted into `envoy` only (`127.0.0.1:10001/build-cache`) on read-write deployments; **omitted completely** on `readOnly: true` deployments (reads must be allowed anonymously or via a separate read-only cache resource). |
| `spec.remote.http.authScheme` | no | `bearer` | Authorization header scheme injected by Envoy when `authSecretRef` is set: `bearer` (`Bearer `), `basic` (`Basic `, for `bazel-remote --htpasswd_file`), or `raw` (no prefix). |

> **Security & lifecycle notes:** Because `hostPath` grants the `agent` sidecar read/write access to an arbitrary directory on the scheduled node, avoid enabling `hostPath` `AgenticRunnerBuildCache` creation (or restrict `AgenticRunnerBuildCache` RBAC and node pools) in multi-tenant clusters — prefer namespace-scoped RWX PVCs instead. For controller-managed PVCs (`spec.persistentVolumeClaim.size`), the PVC is created once and left untouched so storage changes never loop; patch the PVC spec or recreate it if you need to grow capacity.

## MCP Gateway (optional)

All runner MCP traffic can instead route through a single in-cluster MCP gateway add-on
([`addons/mcp-gateway`](../addons/mcp-gateway/README.md), installable via the
[`charts/agentrunner-mcp-gateway`](../charts/agentrunner-mcp-gateway/README.md) Helm chart — which also
ships the `ToolGrant` CRD, `config/crd/toolgrants.yaml`, kept in the chart's `crds/` directory by
`just sync-chart-crds`): instead of each deployment holding its own static MCP bearer Secret
(`authSecretRef` — **still fully supported**, see [Token / credential separation](#token--credential-separation)),
runners present a kubelet-projected ServiceAccount token:

- **Authentication — `TokenReview`, fail closed:** callers present a projected `serviceAccountToken`
  (audience `agentrunner-mcp-gateway`); every request is verified through a cached Kubernetes
  `TokenReview` before any routing. A missing, invalid, expired, or denied token never proceeds
  unauthenticated.
- **ACL filtering (static rules):** upstream tools are aggregated as `<server>__<tool>`; `tools/list`
  shows only the tools matching the verified `(namespace, serviceAccount)` caller's ACL globs (no
  matching rule ⇒ empty list, fail closed) and `tools/call` re-checks the ACL before forwarding.
  ACL identities are `(namespace, serviceAccount)` pairs where the `serviceAccount` selector may be a
  `path.Match` glob (e.g. `arc-runner-*`) and the `namespace` selector is one exact namespace or the
  literal `"*"` opt-in for cross-namespace reach; any other namespace glob is rejected at load time, so a
  rule can never be silently dead.
- **Dynamic grants (`ToolGrant`):** tools an upstream marks `requireGrantTools` additionally require an
  approved, in-TTL `ToolGrant` CR (`agentrunner.wrossmorrow.org/v1alpha1`). A denied call records a
  pending `ToolGrant` carrying the caller's provenance (`system:serviceaccount:<ns>:<sa>` plus the pod)
  so a human can find and approve it.
- **Audit/telemetry:** every `tools/call` (allowed or denied) emits a structured JSON audit record
  (timestamp, namespace, service account, server, tool, verdict). The caller's `Authorization` header
  is never forwarded upstream — the gateway strips it and injects the per-upstream credential it
  holds itself.

Runners wire it up like any other MCP server: an `AgenticRunnerMCPServer` (or inline
`spec.agent.mcpServers[]`) with `url` at the gateway Service and
`projectedToken: {audience: agentrunner-mcp-gateway}` instead of `authSecretRef`. Operator checks:

- **Per-deployment ServiceAccount:** the caller identity is the pod's ServiceAccount, so give every
  deployment its own `spec.runner.serviceAccountName`. A shared `default` SA makes all deployments
  indistinguishable to the gateway (and to any audience-verifying upstream), collapsing per-deployment
  ACLs to one principal — `agentrunner-doctor` WARNs on this as
  `k8s.projected_token.shared_service_account`.
- **Validator lockdown:** when every runner routes MCP traffic through the gateway, the
  [`charts/config-validator-mcp`](../charts/config-validator-mcp/README.md) chart's optional
  `gatewayIngress.{namespaceSelector,podSelector}` values restrict config-validator-mcp's NetworkPolicy
  ingress exclusively to the gateway's namespace/pods (unset = unchanged default behavior).

`projectedToken` is an alternative to static `authSecretRef` on all three credentialed endpoint types
(gateway, session sink, MCP servers), not a deprecation of it: `authSecretRef` remains the supported
path for external gateways/sinks/MCP hosts without a projected-token trust relationship.

## v0.0.x → v0.1.0 CRD migration steps

`v0.1.0` renames the CRD API group from `agentic.example.io/v1alpha1` to
`agentrunner.wrossmorrow.org/v1alpha1`. Kubernetes treats CRDs in different API
groups as distinct resource types (there is no conversion webhook), so existing
`agentic.example.io` resources become orphaned once the `v0.1.0` controller
replaces `v0.0.x` and must be recreated under the new group.

1. **Inventory existing CRs** before upgrading:
   ```sh
   kubectl get -A \
     agenticrunnertoolchains.agentic.example.io,agenticrunnerdeployments.agentic.example.io,agenticrunnermcpservers.agentic.example.io \
     -o yaml > ard-inventory.yaml
   ```
2. **Apply the new `agentrunner.wrossmorrow.org` CRDs** (Helm does not upgrade or install new CRDs on `helm upgrade`):
   ```sh
   kubectl apply -f charts/agentrunner-controller/crds/
   ```
3. **Delete old `agentic.example.io` `AgenticRunnerDeployment`s** so Kubernetes garbage-collects their owned `AutoscalingRunnerSet`s and prevents `ScaleSetNameConflict` when the new-group deployments reconcile:
   ```sh
   kubectl delete -A agenticrunnerdeployments.agentic.example.io --all
   ```
4. **Upgrade the controller and re-apply updated manifests** (`apiVersion: agentrunner.wrossmorrow.org/v1alpha1` on all `AgenticRunnerToolchain`, `AgenticRunnerMCPServer`, and `AgenticRunnerDeployment` manifests):
   ```sh
   helm upgrade --install agentrunner-controller \
     oci://ghcr.io/wrossmorrow/charts/agentrunner-controller \
     --namespace agentrunner-system --create-namespace \
     --version 0.1.0
   ```
   > Note: `v0.1.0` also updates the controller leader-election `Lease` name from `agentrunner-controller.agentic.example.io` to `agentrunner-controller.agentrunner.wrossmorrow.org` in `agentrunner-system`. During a rolling upgrade, old and new controller replicas may briefly hold separate leases while converging via idempotent Get/Create/Patch reconciliation.
5. **Verify, canary, and clean up**:
   - Confirm `kubectl get crd` lists `*.agentrunner.wrossmorrow.org`, `kubectl -n actions-runners get ard,autoscalingrunnersets` shows your runners healthy, and re-run `agentrunner-doctor`.
   - Delete the 3 old `*.agentic.example.io` CRDs (and optionally the stale `agentrunner-controller.agentic.example.io` lease in `agentrunner-system`) once the new deployments are verified:
     ```sh
     kubectl delete crd \
       agenticrunnerdeployments.agentic.example.io \
       agenticrunnertoolchains.agentic.example.io \
       agenticrunnermcpservers.agentic.example.io
     ```
6. **Rollback** (before deleting the old CRDs): delete the `agentrunner.wrossmorrow.org` Deployments, run `helm rollback agentrunner-controller`, and re-apply `ard-inventory.yaml`.

> Note: `config/crd/` and `charts/agentrunner-controller/crds/` are kept
> byte-identical (`just sync-chart-crds`). If you fork the chart, run the same
> check before bumping.

## Token / credential separation

| Actor | Where it lives | What it can / cannot access |
|---|---|---|
| `arc-github-auth` | Secret `arc-github-auth` in the runner namespace (`github_token` PAT, or `github_app_id` + `github_app_installation_id` + `github_app_private_key`). Read only by the ARC controller; never mounted in pods. | Registers/deregisters self-hosted runners on the repo; **cannot** read code, open PRs, or bypass the repo ruleset. |
| `review-bot` (Contents: Read + Pull requests: Write) | Private-key.pem Secret (`review-bot-app-key`) mounted RO into `github-auth`. | Mints short-lived repo-scoped tokens into tmpfs `/tokens` for the `agent` sidecar; the reviewer cannot push commits or push to protected branches. |
| `author-bot` (Contents: R/W + Pull requests: R/W, no Workflows) | Same wiring as review-bot (private-key Secret + App id/installation). Used by **write-branch** author deployments. | Implements and pushes to non-protected branches; relies on `protectedBranches` + ruleset (default `[main, master, HEAD]`) — cannot merge on its own. |
| `merge-bot` (optional, Contents: R/W + Pull requests: R/W + Issues: R/W) | Actions var `MERGE_BOT_APP_ID` + secret `MERGE_BOT_PRIVATE_KEY` — **not** a Kubernetes object. Used only by `reusable-automerge.yml` merge job (approves and enables native auto-merge). | Approves PRs via the API and performs native auto-merge (closing linked `Closes #N` issues); never present in the runner pod. |
| Metrics telemetry | `AGENTRUNNER_METRICS_ENABLED` (default on; `0/false/no/off` disables) + `AGENTRUNNER_METRICS_INTERVAL_SECONDS` (default 5, clamped 1–60). Env-only: read at runtime by `agentrunnerd` with no CRD field, so these apply only where the agent container env is directly controllable (bare agentrunnerd / manual ARC override), not per AgenticRunnerDeployment. | `agentrunnerd` samples the job container's cgroup/pid-namespace/statfs on a ticker (`pkg/telemetry`) and appends flat versioned `metrics.jsonl` records (`v: 1`, RFC3339 `ts`) to the workspace; `Stop` writes a final sample for short runs. The telemetry file is a collector artifact — it never counts as a workspace edit or a dirty-patch input. |
| Metrics upload (optional) | Same sink bridge family as the session sink token; `sessions/<id>/metrics.jsonl.gz` | Fail-open job-end upload of the gzip-JSONL sample history to the session-hub internal objects endpoint (`<hub base>/internal/sessions/<id>/objects/metrics.jsonl.gz`, bearer from the session sink authSecretRef — see EGR-14a note below), cursor advances only on success, 32 MiB cap with 128-sample even thinning, `resource_summary` roll-up in metadata.json. Any failure is logged and never fails the job. |
| Session sink bearer (EGR-14a) | `spec.agent.sessionSink.authSecretRef` → Secret mounted read-only into the `envoy` sidecar only; Envoy `credential_injector` adds `Authorization: Bearer <token>` at the loopback credential proxy, and the sink endpoint in `config.json` is rewritten to `http://127.0.0.1:10001/session-sink/<base-path>`. No `SESSION_SINK_TOKEN` env reaches `agent`; tokenless sinks (`authSecretRef` unset) keep the original endpoint and render byte-identically. | Posts session archives (`metadata.json` + gzipped `transcript.jsonl.gz`) to the configured sink endpoint — an initial `status="active"` snapshot, incremental gzipped transcript flushes (default ~5s, tunable per deployment via `spec.agent.sessionSink.flushIntervalSeconds`, clamped 1–60) as the pi JSONL session file grows, and a final `status="closed"` upload on completion/error/timeout; fail-open (errors logged, run never loses the result). |
| Session sink flush interval | `spec.agent.sessionSink.flushIntervalSeconds` (default 5, clamped 1–60) → rendered by pkg/render as agent container env `AGENTRUNNER_SESSION_SINK_FLUSH_INTERVAL_SECONDS`, read at runtime by `agentrunnerd` | Per-deployment knob for the active `status="active"` transcript flush cadence, set via the CRD and picked up on the next reconcile/re-render; unset falls back to the 5s default. |
| Repo-scoped RO MCP bearer (EGR-14a) | `spec.agent.mcpServers[]` / `mcpServerRefs[].authSecretRef` → Secret mounted read-only into `envoy` only; bearer injected by Envoy `credential_injector` at `http://127.0.0.1:10001/mcp/<name>/...` and the MCP URL is rewritten in `config.json`. No `AGENTRUNNER_MCP_TOKEN_<NAME>` env reaches `agent`. | Authenticates an MCP server (e.g. read-only issue/PR lookup); no write scope; the raw token never lands in the agent container's env, `/proc/1/environ`, or pi config dir. |
| Agent run token (optional) | `spec.agent.runAuthSecretRef` → Secret mounted read-only at `/etc/agentrunner/run-token` in **both** the `agent` and `runner` containers, pointed to by `AGENTRUNNER_RUN_TOKEN_FILE` (Secret `key` defaults to `token`). | Authenticates the composite action's `POST /run` / `POST /review` calls to `agentrunnerd` with a constant-time bearer check; when unset, the endpoints stay unauthenticated and no file is mounted. |

## Session hub internal API

The session-hub sink accepts two internal endpoints (both bearer-authenticated — see the session sink bearer row above; with `authSecretRef` set, EGR-14a has Envoy inject the bearer at the loopback credential proxy so the raw token never reaches `agent`):

| Endpoint | Semantics |
|---|---|
| `POST /internal/archive` | Whole-archive multipart upload (`metadata.json` + optional gzipped `transcript.jsonl.gz` + optional patch). The initial `status="active"` snapshot and repeated full active snapshots **replace** the stored transcript; the final `status="closed"` upload is authoritative and never reopened. The transcript part is capped at 64 MiB raw and post-decompression. `metadata.json` may also carry `pod_requests` (`{cpu_millis, mem_bytes, ephemeral_bytes}`): the totals of `resources.requests` summed across **all runner-pod containers** of the rendered ARC runner pod (the main `runner` container plus every native sidecar in the pod spec — agent, github-auth, Envoy in **both** egress modes, and decision-point in dynamic-egress mode), following the Kubernetes/Autopilot `max(steady_state_sum, max_one_shot_init)` scheduling math. The object is omitted entirely when unknown (local runs, GitHub-hosted runners, or any in-scope container without explicit requests) or when all three sub-fields are 0; sinks fall back to per-kind defaults (e.g. `cost_rates`) when it is absent. |
| `POST /internal/sessions/{sessionID}/events` | Optional incremental transcript delta endpoint. JSON body `{offset, turns?, resource_summary?, chunk}` (optional `Content-Encoding: gzip`, capped at 8 MiB). `offset` is the UTF-8 byte length of the stored transcript the chunk follows: a matching offset appends `chunk` (validated well-formed JSONL/UTF-8) and returns `{"next_offset": size+len(chunk)}`; replaying the same chunk (`offset+len(chunk) == size`) is an idempotent no-op 200; any other offset returns `409 {"expected_offset": size}` so the client can rewind/resync. An empty `chunk` is a quiet telemetry tick that only updates `turns`/`resource_summary`. Sessions never initialized by an active archive return `404` (client falls back to `POST /internal/archive`); deltas against a closed session are clean no-op 200s and never reopen it. Closed session records are evicted from hub memory after a retention window (1 h by default). Each session's stored transcript is also capped cumulatively at 64 MiB by default (configurable via `Server.MaxSessionTranscriptBytes`); a delta append that would exceed the cap is rejected with `413` so the client falls back to `POST /internal/archive` full-resync semantics. |

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `github-auth` exits 422 / token request fails | Repo missing from the App installation's repo list | Install the App on the repo (or adjust the installation list) and re-roll the pod. |
| Agent run ends with Envoy HTTP 403 on a host it needs (e.g. `storage.googleapis.com`) | The allowlist is missing the host | Add the host to the toolchain/deployment/MCP `egressAllowlist`, re-render, and re-roll. This also covers `proxy.golang.org` redirects to `storage.googleapis.com`. |
| Agent pod evicted / exit 130 (or evicted on ephemeral storage) | `ephemeral-storage` (or `memory`) request too low for the toolchain | Raise `resources.requests.ephemeral-storage` (≥ 8Gi) and `memory` (≥ 4Gi) in the toolchain/deployment for compiled toolchains (Go/Rust/Java); verify on the pod status page. |
| `pi` says the agent "couldn't write enough" / no workspace changes | Reasoning truncation — budget for continuation was spent on reasoning | Raise `spec.agent.limits.maxTokens` (e.g. 32768) and keep `limits.maxDuration` generous (e.g. 15m) for write-branch author deployments. |
| Automerge step says "review approval does not match current HEAD" / "no current-HEAD approval" | Stale approval — the HEAD moved since the review | Re-run the loop after a fresh review; the reusable workflow requires a current-HEAD approval. |
| Automerge step says "unresolved blocking review thread" | An unresolved human review thread requires eyes | Resolve or reply to the human thread; bot threads may remain unresolved when the bot approved. |
