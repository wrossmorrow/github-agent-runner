ARG TARGETARCH

ARG NODE_TAG=22-bookworm
ARG PI_VERSION=1.6.1
ARG JUST_VERSION=1.59.0
ARG GH_VERSION=2.105.0
ARG HELM_VERSION=3.22.2

ARG SHELLCHECK_VERSION=v0.10.0
ARG HADOLINT_VERSION=v2.12.0
ARG ACTIONLINT_VERSION=1.7.12
ARG YQ_VERSION=4.54.3

ARG UV_VERSION=0.13.10
ARG PYTHON_VERSION=3.13.18
ARG GO_VERSION=1.27.4
ARG GOLANGCI_LINT_VERSION=2.15.0
ARG RUST_VERSION=1.99.1
ARG SCCACHE_VERSION=0.21.0
ARG JAVA_VERSION=21

ARG PROTOC_VERSION=36.2
ARG BUF_VERSION=1.75.0
ARG PROTOC_GEN_GO_VERSION=1.36.12
ARG PROTOC_GEN_GO_GRPC_VERSION=1.6.2
ARG PROTOC_GEN_CONNECT_GO_VERSION=1.21.1

# Gradle 8.14 is a Java-21-compatible 8.x release (also supports Java 17),
# so the java-17/java-21 toolchain stages can compile Gradle init scripts.
ARG GRADLE_VERSION=8.14

# # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # #

# Pinned multi-arch helper stages (BuildKit fetches only stages used by the requested target)
FROM bufbuild/buf:${BUF_VERSION} AS buf
FROM koalaman/shellcheck:${SHELLCHECK_VERSION} AS shellcheck
FROM hadolint/hadolint:${HADOLINT_VERSION} AS hadolint
FROM rhysd/actionlint:${ACTIONLINT_VERSION} AS actionlint
FROM mikefarah/yq:${YQ_VERSION} AS yq
FROM ghcr.io/astral-sh/uv:${UV_VERSION} AS uv
FROM golang:${GO_VERSION}-bookworm AS go-dist

# # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # #

# Build agentrunnerd (Go HTTP/SSE daemon that spawns `pi --mode rpc`).
# Baked into the base agent image below so every derived toolchain stage ships with it.
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS agentrunnerd-build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
COPY api/ ./api/
COPY pkg/ ./pkg/
COPY cmd/agentrunnerd/ ./cmd/agentrunnerd/
# Verify cross-compiled target OS/arch and static linkage (CGO_ENABLED=0) without QEMU execution.
RUN os="${TARGETOS:-linux}" arch="${TARGETARCH:-$(go env GOARCH)}" \
    && CGO_ENABLED=0 GOOS="${os}" GOARCH="${arch}" go build -o /agentrunnerd ./cmd/agentrunnerd \
    && meta="$(go version -m /agentrunnerd)" \
    && printf '%s\n' "${meta}" | grep -q "CGO_ENABLED=0" \
    && printf '%s\n' "${meta}" | grep -q "GOOS=${os}" \
    && printf '%s\n' "${meta}" | grep -q "GOARCH=${arch}"

# Build gocacheprog (Go 1.24+ GOCACHEPROG client for bazel-remote HTTP CAS/AC).
# Baked into the golang toolchain stage below (zero external deps, CGO_ENABLED=0).
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS gocacheprog-build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
COPY pkg/egresswire/ ./pkg/egresswire/
COPY cmd/gocacheprog/ ./cmd/gocacheprog/
RUN os="${TARGETOS:-linux}" arch="${TARGETARCH:-$(go env GOARCH)}" \
    && CGO_ENABLED=0 GOOS="${os}" GOARCH="${arch}" go build -trimpath -ldflags="-s -w" -o /gocacheprog ./cmd/gocacheprog \
    && meta="$(go version -m /gocacheprog)" \
    && printf '%s\n' "${meta}" | grep -q "CGO_ENABLED=0" \
    && printf '%s\n' "${meta}" | grep -q "GOOS=${os}" \
    && printf '%s\n' "${meta}" | grep -q "GOARCH=${arch}"

# # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # #

# Main agent base container stage
FROM node:${NODE_TAG} AS agent
LABEL org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.title="agentrunner-agent" \
      org.opencontainers.image.description="Base agentrunner sidecar with agentrunnerd and pi"

ENV PAGER=cat GIT_PAGER=cat LESS=-FRX GIT_TERMINAL_PROMPT=0 DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8
SHELL ["/bin/bash", "-o", "pipefail", "-c"]

ARG TARGETARCH
ARG PROTOC_VERSION
ARG JUST_VERSION
ARG GH_VERSION
ARG PI_VERSION

# Base CLI tools, protoc, and multi-arch just
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ripgrep curl wget fd-find unzip jq ca-certificates \
    && ln -s /usr/bin/fdfind /usr/local/bin/fd \
    && rm -rf /var/lib/apt/lists/* \
    && case "${TARGETARCH}" in \
        arm64) PARCH=aarch_64; JARCH=aarch64 ;; \
        amd64) PARCH=x86_64;  JARCH=x86_64 ;; \
        *) echo "unsupported arch ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
    && curl -fsSL -o /tmp/protoc.zip \
        "https://github.com/protocolbuffers/protobuf/releases/download/v${PROTOC_VERSION}/protoc-${PROTOC_VERSION}-linux-${PARCH}.zip" \
    && unzip -q /tmp/protoc.zip -d /usr/local bin/protoc 'include/*' \
    && chmod 755 /usr/local/bin/protoc \
    && rm /tmp/protoc.zip \
    && curl -fsSL "https://github.com/casey/just/releases/download/${JUST_VERSION}/just-${JUST_VERSION}-${JARCH}-unknown-linux-musl.tar.gz" -o /tmp/just.tar.gz \
    && tar -xzf /tmp/just.tar.gz -C /tmp \
    && mv /tmp/just /usr/local/bin/just \
    && rm -rf /tmp/just.tar.gz

COPY --from=buf /usr/local/bin/buf /usr/local/bin/buf
COPY --from=shellcheck /bin/shellcheck /usr/local/bin/shellcheck
COPY --from=hadolint /bin/hadolint /usr/local/bin/hadolint
COPY --from=actionlint /usr/local/bin/actionlint /usr/local/bin/actionlint
COPY --from=yq /usr/bin/yq /usr/local/bin/yq

RUN mkdir -p /usr/local/lib/gh \
    && curl -fsSL "https://github.com/cli/cli/releases/download/v${GH_VERSION}/gh_${GH_VERSION}_linux_${TARGETARCH}.tar.gz" \
        | tar -xz -C /tmp \
    && mv "/tmp/gh_${GH_VERSION}_linux_${TARGETARCH}/bin/gh" /usr/local/lib/gh/gh \
    && rm -rf /tmp/gh_*

COPY --chmod=755 images/toolchains/gh-shim.sh /usr/local/bin/gh

RUN npm install -g "@earendil-works/pi-coding-agent@${PI_VERSION}" \
    && npm cache clean --force

# Shared, pod-scoped cache root (mounted as emptyDir at runtime alongside /home/runner/_work).
ENV AGENTRUNNER_CACHE_DIR=/home/runner/_work/_cache \
    npm_config_cache=/home/runner/_work/_cache/npm \
    PNPM_STORE_DIR=/home/runner/_work/_cache/pnpm

# Allow git inside the node (UID 1000) sidecar to inspect workspaces checked out by ARC's runner (UID 1001).
RUN git config --system --add safe.directory '*' \
    && mkdir -p /home/node/.pi /opt/agents /home/runner/_work \
    && chown node:node /home/node/.pi /home/runner/_work

COPY --from=agentrunnerd-build /agentrunnerd /usr/local/bin/agentrunnerd

USER node
WORKDIR /home/runner/_work

ENTRYPOINT ["/usr/local/bin/agentrunnerd"]

# # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # #

# Python toolchain: derives from the agent image and installs the pinned Python minor via uv.
FROM agent AS python
USER root
SHELL ["/bin/bash", "-o", "pipefail", "-c"]

ARG PYTHON_VERSION
LABEL io.agentrunner.toolchain="python-${PYTHON_VERSION}"

COPY --from=uv /uv /uvx /usr/local/bin/

ENV UV_PYTHON_INSTALL_DIR=/usr/local/python
RUN uv python install --managed-python "${PYTHON_VERSION}" \
    && pybin="$(uv python find --managed-python "${PYTHON_VERSION}")" \
    && ln -sf "${pybin}" /usr/local/bin/python3 \
    && ln -sf /usr/local/bin/python3 /usr/local/bin/python \
    && chmod -R a+rX /usr/local/python
ENV UV_PYTHON_DOWNLOADS=never

ENV PIP_CACHE_DIR=/home/runner/_work/_cache/pip \
    UV_CACHE_DIR=/home/runner/_work/_cache/uv

USER node
WORKDIR /home/runner/_work

# # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # #

# Go toolchain: derives from the agent image and adds the pinned Go distribution + protoc plugins.
FROM agent AS golang
USER root
SHELL ["/bin/bash", "-o", "pipefail", "-c"]

ARG TARGETARCH
ARG GO_VERSION
ARG GOLANGCI_LINT_VERSION
ARG PROTOC_GEN_GO_VERSION
ARG PROTOC_GEN_GO_GRPC_VERSION
ARG PROTOC_GEN_CONNECT_GO_VERSION
ARG HELM_VERSION
LABEL io.agentrunner.toolchain="golang-${GO_VERSION}"

COPY --from=go-dist /usr/local/go /usr/local/go
RUN ln -s /usr/local/go/bin/go /usr/local/bin/go \
    && ln -s /usr/local/go/bin/gofmt /usr/local/bin/gofmt

ENV GOTOOLCHAIN=local

RUN GOBIN=/usr/local/bin go install "google.golang.org/protobuf/cmd/protoc-gen-go@v${PROTOC_GEN_GO_VERSION}" \
    && GOBIN=/usr/local/bin go install "google.golang.org/grpc/cmd/protoc-gen-go-grpc@v${PROTOC_GEN_GO_GRPC_VERSION}" \
    && GOBIN=/usr/local/bin go install "connectrpc.com/connect/cmd/protoc-gen-connect-go@v${PROTOC_GEN_CONNECT_GO_VERSION}" \
    && GOBIN=/usr/local/bin go install "github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v${GOLANGCI_LINT_VERSION}" \
    && rm -rf /root/go /root/.cache/go-build

RUN curl -fsSL "https://get.helm.sh/helm-v${HELM_VERSION}-linux-${TARGETARCH}.tar.gz" -o /tmp/helm.tar.gz \
    && tar -xzf /tmp/helm.tar.gz -C /tmp \
    && mv "/tmp/linux-${TARGETARCH}/helm" /usr/local/bin/helm \
    && rm -rf /tmp/helm.tar.gz "/tmp/linux-${TARGETARCH}"

COPY --from=gocacheprog-build --chmod=755 /gocacheprog /usr/local/bin/gocacheprog

# Shared module download cache under /home/runner/_work/_cache; keep GOCACHE and
# GOLANGCI_LINT_CACHE pod-local (like CARGO_TARGET_DIR) so small-file build/lint
# caches avoid lock contention and NFS metadata latency on shared RWX volumes.
ENV GOCACHE=/home/runner/_work/_go_build \
    GOMODCACHE=/home/runner/_work/_cache/go-mod \
    GOLANGCI_LINT_CACHE=/home/runner/_work/_golangci_lint

USER node
WORKDIR /home/runner/_work

# # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # #

# Rust toolchain: derives from the agent image and adds the pinned Rust toolchain on top.
FROM agent AS rust
USER root
SHELL ["/bin/bash", "-o", "pipefail", "-c"]

ARG TARGETARCH
ARG RUST_VERSION
ARG SCCACHE_VERSION
LABEL io.agentrunner.toolchain="rust-${RUST_VERSION}"

ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH="/usr/local/cargo/bin:/usr/local/rustup/bin:${PATH}"
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain "${RUST_VERSION}" --profile minimal \
    && rustup component add rustfmt clippy \
    && chown -R node:node /usr/local/cargo /usr/local/rustup \
    && printf 'export RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/home/runner/_work/_cache/cargo\nexport CARGO_TARGET_DIR=/home/runner/_work/_cargo_target\nexport PATH="/usr/local/cargo/bin:/usr/local/rustup/bin:${PATH}"\n' > /etc/profile.d/rust.sh \
    && chmod 644 /etc/profile.d/rust.sh

# Pinned sccache compiler-wrapper cache client for the platform's future
# spec.remote.http injection (RUSTC_WRAPPER). Inert unless RUSTC_WRAPPER is set:
# no RUSTC_WRAPPER or SCCACHE_* env var is baked into the image.
RUN case "${TARGETARCH}" in \
      amd64) export SCCACHE_TRIPLE=x86_64-unknown-linux-musl ;; \
      arm64) export SCCACHE_TRIPLE=aarch64-unknown-linux-musl ;; \
      *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
    && curl -fsSL "https://github.com/mozilla/sccache/releases/download/v${SCCACHE_VERSION}/sccache-v${SCCACHE_VERSION}-${SCCACHE_TRIPLE}.tar.gz" \
        -o /tmp/sccache.tar.gz \
    && tar -xzf /tmp/sccache.tar.gz -C /tmp \
    && mv "/tmp/sccache-v${SCCACHE_VERSION}-${SCCACHE_TRIPLE}/sccache" /usr/local/bin/sccache \
    && chmod 755 /usr/local/bin/sccache \
    && rm -rf /tmp/sccache.tar.gz "/tmp/sccache-v${SCCACHE_VERSION}-${SCCACHE_TRIPLE}"

# Shared crate/index cache under /home/runner/_work/_cache; keep CARGO_TARGET_DIR pod-local so concurrent Rust runners never lock-contend.
ENV CARGO_HOME=/home/runner/_work/_cache/cargo \
    CARGO_TARGET_DIR=/home/runner/_work/_cargo_target

ENV PROTOC=/usr/local/bin/protoc

USER node
WORKDIR /home/runner/_work

# # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # #

# Java toolchain: derives from the agent image and adds a parameterized Adoptium JDK + Gradle on top.
FROM agent AS java
USER root
SHELL ["/bin/bash", "-o", "pipefail", "-c"]

ARG TARGETARCH
ARG JAVA_VERSION
ARG GRADLE_VERSION
LABEL io.agentrunner.toolchain="java-${JAVA_VERSION}"

RUN case "${TARGETARCH}" in \
      amd64) export JDK_ARCH=x64 ;; \
      arm64) export JDK_ARCH=aarch64 ;; \
      *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
    && curl -fsSL "https://api.adoptium.net/v3/binary/latest/${JAVA_VERSION}/ga/linux/${JDK_ARCH}/jdk/hotspot/normal/eclipse" \
        -o /tmp/jdk.tar.gz \
    && mkdir -p /opt/jdk \
    && tar -xzf /tmp/jdk.tar.gz -C /opt/jdk --strip-components=1 \
    && rm -rf /tmp/jdk.tar.gz

ENV JAVA_HOME=/opt/jdk \
    PATH="/opt/jdk/bin:${PATH}"

# Gradle binary distribution so the gradle wrapper can resolve locally when offline
RUN curl -fsSL "https://services.gradle.org/distributions/gradle-${GRADLE_VERSION}-bin.zip" -o /tmp/gradle.zip \
    && unzip -q /tmp/gradle.zip -d /opt \
    && ln -s "/opt/gradle-${GRADLE_VERSION}/bin/gradle" /usr/local/bin/gradle \
    && rm -f /tmp/gradle.zip

ENV GRADLE_HOME=/opt/gradle-${GRADLE_VERSION} \
    PATH="/opt/gradle-${GRADLE_VERSION}/bin:${PATH}"

ENV GRADLE_USER_HOME=/home/runner/_work/_cache/gradle \
    MAVEN_OPTS="-Dmaven.repo.local=/home/runner/_work/_cache/m2"

RUN printf 'export JAVA_HOME=/opt/jdk GRADLE_HOME=/opt/gradle-%s\nexport PATH="/opt/jdk/bin:/opt/gradle-%s/bin:${PATH}"\n' "${GRADLE_VERSION}" "${GRADLE_VERSION}" > /etc/profile.d/java.sh \
    && chmod 644 /etc/profile.d/java.sh

# Fail-open Gradle remote build cache init script for the platform's future
# spec.remote.http injection: inert unless the controller sets
# AGENTRUNNER_GRADLE_CACHE_URL (read-only mode via AGENTRUNNER_GRADLE_CACHE_READONLY).
# Gradle auto-loads init scripts only from $GRADLE_HOME/init.d/ or
# $GRADLE_USER_HOME/init.d/, so the script is installed into both below.
# Caveats: only the baked `gradle` binary reads $GRADLE_HOME/init.d; the
# `./gradlew` wrapper resolves its own distribution under
# $GRADLE_USER_HOME/wrapper/dists and honors only $GRADLE_USER_HOME/init.d,
# which is shadowed when a pod mounts the shared cache volume at
# /home/runner/_work/_cache. On wrapper-based repos with that mount the
# hook is inert (fail-open) unless the job installs the script itself
# (e.g. `gradle -I /opt/agentrunner/gradle-init/cache.init.gradle`).
# GRADLE_OPTS cannot be used to pass "-I": the gradle/gradlew launchers hand
# GRADLE_OPTS straight to the JVM as JVM arguments, where "-I" is fatal
# ("Unrecognized option: -I").
RUN <<'AGENTRUNNER_GRADLE_INIT_EOF'
set -eu
mkdir -p /opt/agentrunner/gradle-init
cat > /opt/agentrunner/gradle-init/cache.init.gradle <<'AGENTRUNNER_GRADLE_INIT_SCRIPT_EOF'
// agentrunner: remote Gradle build cache hook (inert without controller injection).
// Enabled only when AGENTRUNNER_GRADLE_CACHE_URL is set; fails open on any error
// so an unsupported Gradle API can never fail the build (like cmd/gocacheprog).
// Both error paths are guarded: the outer try/catch covers evaluation and
// beforeSettings registration, and the inner try/catch covers the callback body,
// which Gradle invokes later during settings evaluation (outside the outer
// catch's scope). NOTE: this file only runs when Gradle loads it (auto-discovered
// from $GRADLE_HOME/init.d/ or $GRADLE_USER_HOME/init.d/, or passed via -I);
// Gradle has no env-var-based init-script discovery.
try {
    String cacheUrl = System.getenv("AGENTRUNNER_GRADLE_CACHE_URL")
    if (cacheUrl != null && !cacheUrl.isEmpty()) {
        boolean readOnly = "true".equals(System.getenv("AGENTRUNNER_GRADLE_CACHE_READONLY"))
        gradle.startParameter.buildCacheEnabled = true
        gradle.beforeSettings { settings ->
            try {
                settings.buildCache {
                    remote(org.gradle.caching.http.HttpBuildCache) {
                        url = cacheUrl
                        allowInsecureProtocol = cacheUrl.startsWith("http://")
                        push = !readOnly
                    }
                }
            } catch (Throwable t) {
                System.err.println("agentrunner: gradle remote build cache config skipped: " + t)
            }
        }
    }
} catch (Throwable t) {
    System.err.println("agentrunner: gradle remote build cache init script skipped: " + t)
}
AGENTRUNNER_GRADLE_INIT_SCRIPT_EOF
chmod 0644 /opt/agentrunner/gradle-init/cache.init.gradle
mkdir -p "${GRADLE_HOME}/init.d"
cp /opt/agentrunner/gradle-init/cache.init.gradle "${GRADLE_HOME}/init.d/agentrunner-cache.init.gradle"
# Also install into $GRADLE_USER_HOME/init.d so the `./gradlew` wrapper path
# (own distribution under wrapper/dists) auto-loads the hook when the cache
# volume is not mounted over $GRADLE_USER_HOME. node-owned so the directory
# stays usable by the node user, and chowned so the created _cache tree is
# not root-owned.
mkdir -p "${GRADLE_USER_HOME}/init.d"
install -o node -g node -m 0644 /opt/agentrunner/gradle-init/cache.init.gradle "${GRADLE_USER_HOME}/init.d/agentrunner-cache.init.gradle"
chown -R node:node "${GRADLE_USER_HOME}"
AGENTRUNNER_GRADLE_INIT_EOF

USER node
WORKDIR /home/runner/_work

# # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # #

# Final stage: the full agent image (default build target for bare docker build).
FROM agent AS final
USER node
WORKDIR /home/runner/_work
