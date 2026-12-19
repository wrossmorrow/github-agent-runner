# Design Notes: Build & Dependency Caching Architecture

> Status: **v0.2.0 shipped (`AgenticRunnerBuildCache` volumes)** + **Exploratory notes (`spec.remote` platform-injected remote blob store)**.

## 1. What We Shipped (`v0.2.0`: Shared Root + `AgenticRunnerBuildCache`)

Instead of coupling build caching to GitHub Actions workflows, PR #142 and PR #146 split caching cleanly across the **toolchain image layer** and a **Kubernetes-native CRD**:

### Shared Cache Root in Toolchain Images (`images/toolchains/Dockerfile`)

All language stages redirect their cache directories under `/home/runner/_work/_cache`:

| Stage | Environment Variables | Notes |
| :--- | :--- | :--- |
| `agent` | `AGENTRUNNER_CACHE_DIR`, `npm_config_cache`, `PNPM_STORE_DIR` | Node/npm/pnpm store |
| `python` | `PIP_CACHE_DIR`, `UV_CACHE_DIR` | pip + uv wheels/archives |
| `golang` | `GOMODCACHE=/home/runner/_work/_cache/go-mod` | Go module zip/mod cache (`GOCACHE` and `GOLANGCI_LINT_CACHE` stay pod-local at `/home/runner/_work/_go_build` and `/home/runner/_work/_golangci_lint`) |
| `rust` | `CARGO_HOME=/home/runner/_work/_cache/cargo` | Registry index & crate tarballs (`CARGO_TARGET_DIR` stays pod-local at `/home/runner/_work/_cargo_target`) |
| `java` | `GRADLE_USER_HOME`, `MAVEN_OPTS` (`-Dmaven.repo.local=...`) | Gradle user home & Maven local repository |

Keeping `CARGO_TARGET_DIR`, `GOCACHE`, and `GOLANGCI_LINT_CACHE` on the ephemeral pod `work` volume prevents concurrent pods (`maxRunners > 1`) from contending on locks or hitting small-file NFS metadata latency when sharing `/home/runner/_work/_cache`.

### Kubernetes CRD (`AgenticRunnerBuildCache` + `spec.buildCacheRef`)

- **CRD:** namespace-scoped `AgenticRunnerBuildCache` (`shortNames: [arbc]`) in [`config/crd/agenticrunnerbuildcaches.yaml`](../../config/crd/agenticrunnerbuildcaches.yaml).
- **Backends supported today:**
  1. **Bring-your-own PVC** (`spec.persistentVolumeClaim.claimName`): binds an existing PVC (typically `ReadWriteMany` over NFS / Filestore / EFS / CephFS / Longhorn).
  2. **Controller-managed PVC** (`spec.persistentVolumeClaim.size` + optional `storageClassName`, `accessModes` defaulting to `["ReadWriteMany"]`): created once by [`DeploymentReconciler.ensureBuildCachePVC`](../../pkg/controller/reconciler.go) and owned by `AgenticRunnerBuildCache` (not `AgenticRunnerDeployment`) so the cache survives deployment recreates and avoids immutable-PVC reconcile loops.
  3. **Node-local directory** (`spec.hostPath.path` + `type` defaulting to `DirectoryOrCreate`): zero network overhead for single-node clusters, `kind`, or dedicated single-tenant NVMe runner pools.
- **Per-deployment scoping (`spec.buildCacheRef`):** references a cache in the same namespace with optional relative `subPath` composition (`<cache.subPath>/<ref.subPath>`) and per-deployment `readOnly` override (for example, `read-only` review runners reading from an `author`-warmed cache without mutating it).
- **Pod wiring (`pkg/render/render.go`):**
  - Mounted into the **`agent` sidecar only** at `/home/runner/_work/_cache` (the stock `runner` container never sees it).
  - Always sets `podSpec.securityContext.fsGroupChangePolicy: OnRootMismatch` alongside `fsGroup: 1001` so kubelet does not recursively `chown` 100k+ warm cache files on every pod startup.
  - When `spec.buildCacheRef` is omitted, `/home/runner/_work/_cache` falls back cleanly to the pod's ephemeral `work` `emptyDir`.

### Strengths & Operational Limits

- **0s restore / 0s save:** Build tools read and write directly against the mounted volume (`os.Environ()` passes all cache env vars through `buildChildEnv` in [`pkg/review/runner.go`](../../pkg/review/runner.go) straight into `pi` and child commands).
- **Zero workflow boilerplate & no `actions: write`:** Completely transparent to callers and `reusable-*.yml` workflows.
- **Operational trade-offs:**
  - **RWX storage dependency for `maxRunners > 1` multi-node:** RWO cloud disks cannot attach to two nodes at once, and NFS/Filestore adds small-file metadata latency vs local NVMe (most noticeable on tiny files like Go `GOCACHE` / `node_modules`).
  - **No automatic eviction/GC yet:** Operator manages PVC capacity / cleanup (or periodic cron prune) manually.
  - **Rust `CARGO_TARGET_DIR` stays cold per pod:** Shared `CARGO_HOME` avoids re-downloading crates, but `rustc` still recompiles dependencies cleanly in `/home/runner/_work/_cargo_target` unless a compiler wrapper (`sccache`) is injected.

---

## 2. Why Not GitHub Actions Cache (`actions/cache@v4`)?

We prototyped and benchmarked `actions/cache@v4` over `/home/runner/_work/_cache` in PR #143 (reverted in PR #145) against real Go `-race` runs on `interactive-coding-kubernetes` (~20m CPU cold compiles). What actually happened in production:

1. **Permission friction across every caller repo:**
   GitHub Actions Cache v2 silently runs in **`Cache mode: read`** whenever a job declares explicit `permissions:` with `actions: read`. Every write-branch reusable workflow **and** every caller repository's `agent-solve-issue.yml`, `agent-fix-pr.yml`, and `agent-sync-prs.yml` would have needed `actions: write` (because GitHub intersects caller and callee permissions), rejecting saves with `Cache reservation failed: cache write denied: token has no writable scopes`.
2. **Large archive/network tax on every job:**
   Before even attempting the upload, `actions/cache@v4`'s post-job hook spent **1m42s** single-threaded gzip-tarring `/home/runner/_work/_cache`. Every run pays that tar/untar + WAN Azure Blob transfer cost for the entire multi-language directory — even when only 5% of packages changed.
3. **10 GB per-repository eviction limit:**
   Multi-language caches (`GOCACHE` with `-race` + `GOMODCACHE` + Rust + Gradle + pnpm) quickly exceed 10 GB per repo and evict hot entries across unrelated CI workflows.
4. **In-cluster `actions/cache` server (`gha-cache-server`, explored in #144):**
   Running a self-hosted `actions/cache` v2 Twirp server fixes the WAN speed and 10 GB limits, **but** still pays the tar/untar overhead per run and requires working around `actions/runner` overwriting `ACTIONS_CACHE_URL` / `ACTIONS_RESULTS_URL` per step from the GitHub job payload.

---

## 3. Platform-Level Remote Blob Store Caching (`spec.remote.http` — Implemented for Go, Rust, and Java)

> **Status:** `AgenticRunnerBuildCache.spec.remote.http` is implemented for opt-in remote compiled-object caching across three protocols selected by `spec.remote.http.protocol` (`bazel-remote` | `webdav` | `http`, default `bazel-remote`): Go `GOCACHEPROG` against `bazel-remote`-compatible HTTP CAS/AC caches (`cmd/gocacheprog`, baked into the `golang` image), Rust `RUSTC_WRAPPER=/usr/local/bin/sccache` + `SCCACHE_WEBDAV_*` against a WebDAV endpoint, and Java/Gradle `AGENTRUNNER_GRADLE_CACHE_URL` + `AGENTRUNNER_GRADLE_CACHE_READONLY` against an HTTP `HttpBuildCache` namespace (the fail-open init script is baked into the `java` image at `/opt/agentrunner/gradle-init/cache.init.gradle` and installed into `$GRADLE_HOME/init.d/`, which the baked `gradle` binary auto-loads; `GRADLE_OPTS` goes straight to the JVM via gradle/gradlew, so it cannot carry `-I`. Caveat: the `./gradlew` wrapper resolves its own distribution and does not read `$GRADLE_HOME/init.d`, and `/home/runner/_work` is mounted at runtime, so nothing is baked under `$GRADLE_USER_HOME` — wrapper-based repos need the script passed via `-I /opt/agentrunner/gradle-init/cache.init.gradle`). All three are pure-remote or hybrid alongside a PVC/hostPath volume, route `authSecretRef` + `authScheme: bearer|basic|raw` via Envoy `:10001` on read-write pods, and omit the credential entirely on `readOnly: true` pods (read-only env flags: `--read-only` / `SCCACHE_WEBDAV_RW_MODE=READ_ONLY` / `AGENTRUNNER_GRADLE_CACHE_READONLY=true`). GCS/S3 backends remain future work below.)

To get **multi-node scaling without RWX NFS/Filestore**, **no PVC provisioning/GC**, **Rust `rustc` object reuse**, and **sub-second incremental fetches**, the next evolutionary step is injecting **native tool-level remote blob store caches** directly at the platform layer (`AgenticRunnerToolchain` + `AgenticRunnerBuildCache`).

The key architectural property stays the same as `v0.2.0`: **repositories and `.github/workflows/*.yml` stay completely unaware of caching.** Everything — binaries, env vars, wrapper configs, credentials, and network egress rules — is injected into the `agent` sidecar by the controller/renderer and toolchain images.

### Why Native Remote Blob Caches Beat Directory-Level Sync

| Tool | Mechanism | What Gets Cached | Platform Injection Surface (Zero Repo Changes) |
| :--- | :--- | :--- | :--- |
| **Go (1.24+)** | `GOCACHEPROG` | Exact content-addressed `actionID` → compiled `.a` / test results (including `-race`) | `cmd/gocacheprog` client baked into the `golang` image (shipped: HTTP `bazel-remote` CAS/AC; GCS/S3 direct backends remain future work); controller sets `GOCACHEPROG="/usr/local/bin/gocacheprog ..."` on `agent` sidecar. Local fallback remains instant via `$GOCACHE` disk/RAM. |
| **Rust (+ C/C++)** | `sccache` | Individual crate / `.rmeta` / `.o` artifacts keyed by compiler hash | Bake `sccache` into `rust` image; controller injects `RUSTC_WRAPPER=/usr/local/bin/sccache` + `SCCACHE_WEBDAV_ENDPOINT`/`SCCACHE_WEBDAV_KEY_PREFIX` (shipped via `spec.remote.http.protocol: webdav`). Keeps `CARGO_TARGET_DIR` pod-local so concurrent runners never race! |
| **Java / Kotlin (Gradle)** | Gradle Remote Build Cache | Task outputs across subprojects | Controller sets `AGENTRUNNER_GRADLE_CACHE_URL`-style env vars; the fail-open init script (`/opt/agentrunner/gradle-init/cache.init.gradle`, installed into `$GRADLE_HOME/init.d/` so the baked `gradle` binary auto-loads it — with the `./gradlew` caveat in §3) enables `settings.buildCache { remote(HttpBuildCache) }` from those env vars without touching any repo's `settings.gradle`. |
| **Bazel** | Remote HTTP/gRPC Cache | CAS blobs + ActionCache results | Mount or append `/etc/bazel.bazelrc` (`common --remote_cache=https://...`, `--remote_upload_local_results=true/false`, auth helper/token). Bazel reads `/etc/bazel.bazelrc` automatically without repo changes. |
| **Node / JS monorepos** | Turborepo / Nx Remote Cache | Task outputs + hashes | Controller sets `TURBO_API` + `TURBO_TOKEN` + `TURBO_TEAM` (or `NX_CLOUD_API`) env vars when configured. |

Notice how **file-level dependency stores** (`GOMODCACHE`, `CARGO_HOME`, `PNPM_STORE_DIR`, `UV_CACHE_DIR`) and **compilation object caches** (`GOCACHEPROG`, `sccache`, Gradle/Bazel remote cache) compose cleanly:

- **Pure remote blob store:** Ephemeral pod `emptyDir` + `GOCACHEPROG` / `sccache` — works on any multi-node cluster with zero PVCs (`ReadWriteMany` not needed).
- **Hybrid (best performance):** Keep an in-cluster volume (`hostPath` or modest RWX PVC) for largely append-only package downloads (`GOMODCACHE`, `CARGO_HOME`, `pnpm`, `uv`), and pair it with GCS/S3 `GOCACHEPROG` + `sccache` for compiled build/test objects.

### Trust Boundary, Credentials & Poisoning Prevention

Platform-injected remote caching has one critical security property that filesystem caches already benefit from via `readOnly: true`, which must be preserved in `spec.remote`:

1. **Read-only (`review` / `security-audit`) vs. read-write (`author`) credentials:**
   A compromised or untrusted PR in a `read-only` review run must **never** hold write permissions to the shared GCS/S3 build cache bucket (otherwise a malicious `build.rs`, `go:generate`, or macro could poison a compiled artifact later pulled by an `author` or release build).
   - **Rule:** `readOnly: true` on `AgenticRunnerBuildCache` (or `spec.buildCacheRef.readOnly: true` for `review` deployments) **must translate into read-only mode + read-only credentials** (`SCCACHE_GCS_RW_MODE=READ_ONLY`, `GOCACHEPROG` read-only flag, `readOnly` GCS IAM service account / scoped S3/HTTP token — never merely client-side opt-out flags).
   - **Ideal isolation:** Separate cache prefixes/buckets by trust tier or branch (`main` baseline cache readable by all, branch caches scoped per deployment/mode).
2. **Credential injection without exposing keys to `runner`:**
   - **GCP Workload Identity / AWS IRSA:** Preferred — bind a read-only K8s `ServiceAccount` (`spec.runner.serviceAccountName`) for `review` runner pods and a read-write `ServiceAccount` for `author` runner pods (note: metadata server access vs the Envoy allowlist/NetworkPolicy must be carefully scoped so only cache endpoints/ADC tokens work and nothing leaks cross-service).
   - **Scoped `authSecretRef` / in-cluster cache proxy (cleanest allowlist-compatible model):** Run a tiny authenticated cache proxy in the cluster (or mount a short-lived/bucket-scoped token Secret on the `agent` sidecar), or route GCS/S3 HTTP requests through the Envoy egress proxy with `storage.googleapis.com` / bucket host added automatically to the Envoy allowlist and `NetworkPolicy` — keeping IAM/GCP metadata endpoints completely blocked from the pod.

### Exploratory `AgenticRunnerBuildCache` `spec.remote` Shape

Because PR #146 separated cache configuration into its own `AgenticRunnerBuildCache` CRD, remote blob-store support can be added cleanly as another backend (or companion `remote` block alongside a volume backend for hybrid mode):

```yaml
apiVersion: agentrunner.wrossmorrow.org/v1alpha1
kind: AgenticRunnerBuildCache
metadata:
  name: gcs-hybrid-cache
  namespace: actions-runners
spec:
  # Optional local/PVC tier for dependency downloads (hybrid mode); omit for pure remote.
  persistentVolumeClaim:
    claimName: deps-cache-pvc
  # Future remote blob-store tier injected into toolchain clients inside agent sidecar:
  remote:
    gcs:
      bucket: my-org-agentrunner-build-cache
      prefix: default
    # OR s3: { bucket: ..., region: ..., endpoint: https://minio.infra.svc:9000 }
    # OR http: { endpoint: https://build-cache.infra.svc:8080 }
    authSecretRef:
      name: build-cache-rw-credentials # or omitted when using Workload Identity / IRSA
    readOnly: false # review deployments can still override to true via spec.buildCacheRef.readOnly
```

Notice how `reconciler.go` + `render.go` already resolve `AgenticRunnerBuildCache` before rendering: adding `spec.remote` automatically lets the renderer append the remote cache host (e.g. `storage.googleapis.com` or `minio.infra.svc`) to the Envoy allowlist + `NetworkPolicy` port list and inject the tool env vars/secrets into the `agent` sidecar in one place.

---

## 4. Comparison Matrix

| Dimension | `actions/cache@v4` (Reverted) | `AgenticRunnerBuildCache` Volume (`v0.2.0`) | Platform-Injected Remote Blob Store (`spec.remote.http`: `bazel-remote`/`webdav`/`http` shipped; GCS/S3 future) |
| :--- | :--- | :--- | :--- |
| **Save / restore overhead** | ~1–2m gzip tar + WAN transfer | **0s** (direct POSIX mount) | **Sub-second** per compiled unit (lazy fetch + async put) |
| **Multi-node `maxRunners > 1`** | Isolated per pod | Needs RWX PVC (NFS/Filestore/EFS) or single-node `hostPath` | **Native** (any node, ephemeral `emptyDir` only) |
| **Rust `rustc` object cache** | Slow tar of `target/` | `CARGO_HOME` only (`CARGO_TARGET_DIR` pod-local) | **Full** via injected `sccache` (`RUSTC_WRAPPER` + `SCCACHE_WEBDAV_*`, shipped via `protocol: webdav`) |
| **Go `-race` `GOCACHE`** | Slow tar/untar | Pod-local (`/home/runner/_work/_go_build`) | **Fast & scalable** via Go 1.24+ `GOCACHEPROG` (`cmd/gocacheprog` + `bazel-remote`, shipped in `v0.7.0`) |
| **Java/Gradle build cache** | Slow tar of `~/.gradle/caches` + `build/` | `GRADLE_USER_HOME` only | **Full** via injected Gradle `HttpBuildCache` (`AGENTRUNNER_GRADLE_CACHE_URL`, shipped via `protocol: http`) |
| **GC / Retention** | 10 GB / 7-day GitHub eviction | Manual / external PVC lifecycle | LRU `--max_size` (`bazel-remote`) or bucket lifecycle rules |
| **Workflow & permission impact** | Needs workflow steps + `actions: write` | **Zero** (`actions: read` stays intact) | **Zero** (`actions: read` stays intact) |
| **Cache poisoning defense** | Branch-scoped keys | `readOnly: true` mount for reviewers | Envoy `:10001` write-cred injection omitted on `readOnly: true` pods + protocol read-only flag (`--read-only` / `SCCACHE_WEBDAV_RW_MODE=READ_ONLY` / `AGENTRUNNER_GRADLE_CACHE_READONLY=true`) |

---

## 5. Settled Decisions & Remaining Future `spec.remote` Work

- **Settled in `v0.7.0` (`#368`, `#369`):**
  - **Go `GOCACHEPROG` binary:** shipped as a zero-dep pure-Go `cmd/gocacheprog` baked into the `golang` toolchain image (`/usr/local/bin/gocacheprog`), speaking `bazel-remote` HTTP CAS/AC with SHA-256 verification and fail-open semantics.
  - **Hybrid vs. pure-remote validation:** `AgenticRunnerBuildCache` supports both pure-remote (`spec.remote.http` alone) and hybrid (PVC/`hostPath` + `spec.remote.http`).
  - **Per-repo namespace isolation:** `--prefix` is derived from `spec.remote.http.prefix` + `spec.buildCacheRef.subPath` (falling back to the deployment's repo / `<ns>/<name>`).
- **Settled later (`#443`/`#448`) — Rust `sccache` & Gradle remote cache injection (delivered):** Reuse the same `spec.remote.http` surface via `spec.remote.http.protocol` (pointing `sccache` / Gradle `HttpBuildCache` at the same endpoint):
  - `webdav` injects `RUSTC_WRAPPER=/usr/local/bin/sccache` + `SCCACHE_WEBDAV_ENDPOINT`/`SCCACHE_WEBDAV_KEY_PREFIX` (+ `SCCACHE_WEBDAV_RW_MODE=READ_ONLY` when read-only — sccache's documented read-only switch for the WebDAV backend).
  - `http` injects `AGENTRUNNER_GRADLE_CACHE_URL`/`AGENTRUNNER_GRADLE_CACHE_READONLY` so the fail-open init script — baked into the `java` image and installed into `$GRADLE_HOME/init.d/`, which the baked `gradle` binary auto-loads — configures `HttpBuildCache` from those env vars. Caveat: the `./gradlew` wrapper resolves its own distribution and does not read `$GRADLE_HOME/init.d`, and `/home/runner/_work` (which backs `$GRADLE_USER_HOME`) is mounted at runtime on every ARC pod, so nothing is baked under `$GRADLE_USER_HOME`; wrapper-based jobs must pass the script via `-I /opt/agentrunner/gradle-init/cache.init.gradle`. No `GRADLE_OPTS` is set: the gradle/gradlew launchers pass it straight to the JVM as JVM arguments (where `-I` is fatal), and Gradle has no env-var-based init-script discovery.
- **Remaining future work:**
  1. **Direct GCS / S3 backends (`spec.remote.gcs` / `spec.remote.s3`):** Native cloud-bucket auth (Workload Identity / IRSA vs in-cluster cache proxy) without exposing cloud credentials to untrusted `agent` pods.
