# Tutorial 4: Fast Builds & Telemetry

**Goal:** Speed up builds across concurrent runner pods with `AgenticRunnerBuildCache`, and optionally add centralized egress access logs (`egress-sink`) and LLM token/cost telemetry (`usage-sink`).

**Prerequisite:** Complete [Tutorial 1](/tutorials/01-first-review-bot) (and optionally Tutorials 2–3).

> **Not just for Go:** `AgenticRunnerBuildCache` supports every built-in toolchain out of the box. Mounting a shared PVC or `hostPath` volume automatically caches dependency stores for **Python** (`PIP_CACHE_DIR`, `UV_CACHE_DIR`), **Node** (`npm_config_cache`, `PNPM_STORE_DIR`), **Java** (`GRADLE_USER_HOME`, `MAVEN_OPTS`), **Rust** (`CARGO_HOME`), and **Go** (`GOMODCACHE`) with zero repo changes. Part 1 below focuses on `spec.remote.http` (`bazel-remote` + `GOCACHEPROG`), which adds remote compiled-object caching for Go, Rust (`spec.remote.http.protocol: webdav` + `sccache`), and Java/Gradle (`protocol: http` + `HttpBuildCache`) by selecting `spec.remote.http.protocol`.

---

## Part 1: Fast Concurrent Builds With `bazel-remote` (`GOCACHEPROG` for Go; `sccache` and Gradle `HttpBuildCache` for Rust/Java)

Sharing Go's compiled build cache (`GOCACHE`) over NFS across concurrent runner pods causes heavy small-file metadata latency and contention. In `agentrunner`, `GOCACHE` (`/home/runner/_work/_go_build`) and `GOLANGCI_LINT_CACHE` (`/home/runner/_work/_golangci_lint`) stay pod-local while the `golang` toolchain image ships `/usr/local/bin/gocacheprog` — a zero-dependency, fail-open Go 1.24+ `GOCACHEPROG` client speaking `bazel-remote`'s HTTP CAS/AC API.

### Step 1.1: Deploy `bazel-remote` in Your Cluster

Deploy a single-replica, air-gapped `bazel-remote` StatefulSet backed by a fast **RWO SSD PVC** (no RWX/NFS required, and `--max_size` handles LRU eviction automatically).

> **Three required flags/settings for Kubernetes + `GOCACHEPROG`:**
> - `enableServiceLinks: false` on the PodSpec — without it, Kubernetes injects `BAZEL_REMOTE_PORT=tcp://<ip>:8080` for the `bazel-remote` Service, which collides with `bazel-remote`'s deprecated `[$BAZEL_REMOTE_PORT]` integer flag and causes an immediate `CrashLoopBackOff`.
> - `--grpc_address=none` — disables the unused gRPC listener (there is no `--disable_grpc` flag).
> - `--disable_http_ac_validation` — required so `bazel-remote` accepts `GOCACHEPROG`'s JSON `/ac/` action records rather than requiring Bazel protobuf `ActionResult` payloads.

```yaml
# bazel-remote.yaml
apiVersion: v1
kind: Namespace
metadata:
  name: build-cache
---
apiVersion: v1
kind: Service
metadata:
  name: bazel-remote
  namespace: build-cache
spec:
  selector:
    app: bazel-remote
  ports:
    - name: http
      port: 8080
      targetPort: 8080
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: bazel-remote
  namespace: build-cache
spec:
  podSelector:
    matchLabels:
      app: bazel-remote
  policyTypes: [Ingress, Egress]
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: actions-runners
      ports:
        - protocol: TCP
          port: 8080
  egress: []
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: bazel-remote
  namespace: build-cache
spec:
  serviceName: bazel-remote
  replicas: 1
  selector:
    matchLabels:
      app: bazel-remote
  template:
    metadata:
      labels:
        app: bazel-remote
    spec:
      enableServiceLinks: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
        runAsGroup: 1000
        fsGroup: 1000
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: bazel-remote
          image: buchgr/bazel-remote-cache:v2.6.4
          args:
            - --dir=/data
            - --max_size=20
            - --http_address=:8080
            - --grpc_address=none
            - --disable_http_ac_validation
          ports:
            - containerPort: 8080
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          livenessProbe:
            httpGet:
              path: /status
              port: 8080
          readinessProbe:
            httpGet:
              path: /status
              port: 8080
          resources:
            requests:
              cpu: 100m
              memory: 256Mi
            limits:
              cpu: "1"
              memory: 1Gi
          volumeMounts:
            - name: data
              mountPath: /data
  volumeClaimTemplates:
    - metadata:
        name: data
      spec:
        accessModes: [ReadWriteOnce]
        resources:
          requests:
            storage: 25Gi
```

Apply and wait for it to be ready:

```bash
kubectl apply -f bazel-remote.yaml
kubectl -n build-cache rollout status statefulset/bazel-remote
```

### Step 1.2: Create an `AgenticRunnerBuildCache`

You can run **pure-remote** (no PVC/NFS at all) or **hybrid** (keep a PVC for `GOMODCACHE`/`CARGO_HOME` downloads alongside `bazel-remote` for `GOCACHEPROG` — if your hybrid PVC is backed by NFSv4, adding `nocto` and `actimeo=300` to the PV/StorageClass `mountOptions` avoids NFS attribute-revalidation drag on `GOMODCACHE`):

```yaml
# build-cache-go.yaml
apiVersion: agentrunner.wrossmorrow.org/v1alpha1
kind: AgenticRunnerBuildCache
metadata:
  name: go-bazel-remote
  namespace: actions-runners
spec:
  # Optional: keep a PVC for GOMODCACHE/CARGO_HOME (hybrid mode),
  # or omit persistentVolumeClaim for pure remote caching.
  # persistentVolumeClaim:
  #   claimName: deps-cache-pvc
  remote:
    http:
      endpoint: http://bazel-remote.build-cache.svc:8080
      prefix: go-v1
      # Optional: if bazel-remote uses --htpasswd_file, ALSO pass
      # --allow_unauthenticated_reads to bazel-remote so readOnly: true
      # review pods (which omit authSecretRef) do not receive 401 on GET.
      # Store base64(user:pass) in a Secret and let Envoy inject "Basic " on
      # read-write pods only:
      # authSecretRef:
      #   name: bazel-remote-rw
      #   key: basic
      # authScheme: basic
```

Reference it from your `AgenticRunnerDeployment`s:
- On **author (`write-branch`)** deployments (populates + reads cache):
  ```yaml
  spec:
    buildCacheRef:
      name: go-bazel-remote
  ```
- On **review (`read-only`)** deployments (reads cache, skips all `PUT`s, and never mounts `authSecretRef`):
  ```yaml
  spec:
    buildCacheRef:
      name: go-bazel-remote
      readOnly: true
  ```

`agentrunner-controller` automatically adds the `NetworkPolicy` rule to `build-cache:8080`, adds `bazel-remote.build-cache.svc` to `NO_PROXY`, and injects `GOCACHEPROG` on `agent`.

::: warning Restricting writes from untrusted PR code
Without `--htpasswd_file`, `bazel-remote` accepts unauthenticated `PUT`s from any pod in `actions-runners` — including `readOnly: true` review pods executing untrusted PR code (`--read-only` on `gocacheprog` only stops the Go cache client itself from writing, not arbitrary code in the pod from sending a `PUT` directly to `bazel-remote` to poison action-cache entries). In production, enable `--htpasswd_file` together with `--allow_unauthenticated_reads` on `bazel-remote` and configure `authSecretRef` + `authScheme: basic` above: review pods keep unauthenticated `GET` access, while writes are confined to read-write author pods whose credentials are injected exclusively by Envoy (`:10001`).
:::

### Step 1.3: Rust & Java — Same `spec.remote` Surface (`webdav` / `http` Protocols)

The same `AgenticRunnerBuildCache` CR drives Rust and Gradle remote caches — only `spec.remote.http.protocol` changes which toolchain env the controller injects on the `agent` sidecar.

**Rust** (`protocol: webdav`): the controller injects `RUSTC_WRAPPER=/usr/local/bin/sccache` + `SCCACHE_WEBDAV_ENDPOINT`/`SCCACHE_WEBDAV_KEY_PREFIX` (the `rust` toolchain image ships `sccache`), pointing `sccache` at any WebDAV endpoint (e.g. Rclone or Wojie backed by S3):

```yaml
# build-cache-rust.yaml
apiVersion: agentrunner.wrossmorrow.org/v1alpha1
kind: AgenticRunnerBuildCache
metadata:
  name: rust-sccache-webdav
  namespace: actions-runners
spec:
  remote:
    http:
      protocol: webdav
      endpoint: http://webdav.build-cache.svc:8080/cache
      prefix: rust-v1
      # Same credential model as the Go example: Envoy injects the
      # authSecretRef credential at 127.0.0.1:10001 on read-write
      # (author) pods only; readOnly review pods talk to the endpoint
      # directly and get SCCACHE_WEBDAV_RW_MODE=READ_ONLY.
      # authSecretRef:
      #   name: webdav-rw
      # authScheme: basic
```

**Java/Gradle** (`protocol: http`): the controller injects `AGENTRUNNER_GRADLE_CACHE_URL`/`AGENTRUNNER_GRADLE_CACHE_READONLY`, and the fail-open init script baked into the `java` toolchain image (`/opt/agentrunner/gradle-init/cache.init.gradle`, auto-loaded from `$GRADLE_HOME/init.d/` by the baked `gradle` binary) configures `HttpBuildCache` from those env vars:

```yaml
# build-cache-java.yaml
apiVersion: agentrunner.wrossmorrow.org/v1alpha1
kind: AgenticRunnerBuildCache
metadata:
  name: java-gradle-http-cache
  namespace: actions-runners
spec:
  remote:
    http:
      protocol: http
      endpoint: http://build-cache.build-cache.svc:8080
      prefix: java-v1
      # authSecretRef / authScheme behave exactly as in the Go example.
```

> **`./gradlew` caveat:** the Gradle wrapper resolves its own distribution and does not read `$GRADLE_HOME/init.d`, so wrapper-based repos must pass the init script explicitly: `-I /opt/agentrunner/gradle-init/cache.init.gradle`.

Both caches share the Go example's read-only/review-pod behavior: on `readOnly: true` builds the `authSecretRef` is never mounted (no `:10001` hop — the client talks to the endpoint directly) and the cache client runs in its protocol's read-only mode (`SCCACHE_WEBDAV_RW_MODE=READ_ONLY` for sccache, `AGENTRUNNER_GRADLE_CACHE_READONLY=true` for Gradle), so untrusted PR code can never poison compiled artifacts pulled by author builds.

### Step 1.4: Check Cache Hit Rates

Port-forward `:8080` and inspect `/status` after a couple of runs:

```bash
kubectl -n build-cache port-forward svc/bazel-remote 8080:8080
curl -s http://127.0.0.1:8080/status | jq .
```

You should see warm Go builds hitting 85–90%+ on `/ac/` and `/cas/` with zero NFS contention.

---

## Part 2: Optional Centralized Egress Logs (`egress-sink`)

Every runner pod already logs structured JSON Envoy access logs to `stdout` (which cloud logging agents pick up automatically). If you want a self-hosted Envoy `AccessLogService` (ALS) collector:

```bash
helm upgrade --install egress-sink \
  oci://ghcr.io/wrossmorrow/charts/egress-sink \
  --namespace egress-sink \
  --create-namespace

helm upgrade agentrunner-controller \
  oci://ghcr.io/wrossmorrow/charts/agentrunner-controller \
  --namespace agentrunner-system \
  --reuse-values \
  --set controller.egressSinkAddress=egress-sink.egress-sink.svc:50051
```

`egress-sink` is **fail-open** — if the sink is unavailable, Envoy drops log batches and never blocks runner egress.

---

## Part 3: Optional Token & Cost Telemetry (`usage-sink`)

If you run an Envoy-based AI gateway (like [Agent Router](https://theagentrouter.ai/)) that emits usage headers/logs via Envoy ALS, you can also install `charts/usage-sink` to track per-deployment LLM token usage and cost (optionally flushing to DuckDB / MotherDuck):

```bash
helm upgrade --install usage-sink \
  oci://ghcr.io/wrossmorrow/charts/usage-sink \
  --namespace usage-sink \
  --create-namespace
```

See [ONBOARDING.md](/docs/ONBOARDING) and [ARCHITECTURE.md](/docs/ARCHITECTURE) for full configuration tables and production tuning.
