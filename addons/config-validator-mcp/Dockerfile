# syntax=docker/dockerfile:1
# Build context must be the repository root (CRDs are baked into /schemas):
#   docker build -f addons/config-validator-mcp/Dockerfile .
#
# Pin validator binaries here; bump deliberately alongside upstream releases.

FROM golang:1.26 AS build
WORKDIR /src
COPY addons/config-validator-mcp/go.mod addons/config-validator-mcp/go.sum ./addons/config-validator-mcp/
RUN cd addons/config-validator-mcp && go mod download
COPY addons/config-validator-mcp ./addons/config-validator-mcp
RUN cd addons/config-validator-mcp && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /bin/config-validator-mcp ./cmd/config-validator-mcp && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /bin/crd2jsonschema ./cmd/crd2jsonschema

# Bake kubeconform schemas from the repo's CRDs.
FROM debian:bookworm-slim AS schemas
COPY --from=build /bin/crd2jsonschema /usr/local/bin/crd2jsonschema
COPY config/crd /build/crd
RUN mkdir -p /schemas && crd2jsonschema -out /schemas /build/crd/*.yaml

# Bake core Kubernetes schemas (kubernetes-json-schema standalone trees)
# pinned to K8S_SCHEMA_VERSION; the runtime default
# CONFIG_VALIDATOR_K8S_VERSION must match this pin.
FROM golang:1.26 AS core-schemas
ARG K8S_SCHEMA_VERSION=1.31.0
RUN git clone --depth 1 --filter=blob:none --sparse \
        https://github.com/yannh/kubernetes-json-schema /kjs && \
    cd /kjs && \
    git sparse-checkout set "v${K8S_SCHEMA_VERSION}-standalone" "v${K8S_SCHEMA_VERSION}-standalone-strict" && \
    mkdir -p /out/core && \
    cp -a "v${K8S_SCHEMA_VERSION}-standalone" "v${K8S_SCHEMA_VERSION}-standalone-strict" /out/core/

# Runtime base: NOT statically linked. envoy is a C++ binary dynamically
# linked against glibc (ld-linux-x86-64.so.2) plus libstdc++/libgcc_s, so a
# static base (distroless/static, scratch) yields a boot failure
# ("exec ... no such file or directory" from the missing dynamic linker).
# debian:bookworm-slim + libstdc++6 mirrors addons/usage-sink/Dockerfile;
# gcr.io/distroless/cc-debian12:nonroot is an acceptable alternative.
FROM debian:bookworm-slim
LABEL org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.title="agentrunner-config-validator-mcp" \
      org.opencontainers.image.description="Air-gapped config-validator MCP server (envoy/kubeconform/helm/actionlint)"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libstdc++6 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -u 65532 -r -s /usr/sbin/nologin nonroot

COPY --from=build /bin/config-validator-mcp /usr/local/bin/config-validator-mcp
COPY --from=schemas /schemas /schemas
# Core schemas live under /schemas/core/<vX.Y.Z>-standalone[-strict]/ and are
# found via the core -schema-location template in internal/validators/k8s.go.
COPY --from=core-schemas /out/core /schemas/core
# Pinned validator binaries.
# Envoy: multiple pinned lines are baked so validate_envoy_bootstrap can
# validate against the Envoy line teams actually run (supported window,
# e.g. 1.37/1.38/1.39 while 1.40 is newest). /usr/local/bin/envoy is the
# default = newest; versioned copies follow the envoy-<major.minor> naming
# consumed by the optional `version` input. Each extra binary costs roughly
# 100 MB of image size.
COPY --from=envoyproxy/envoy:v1.40.2 /usr/local/bin/envoy /usr/local/bin/envoy
COPY --from=envoyproxy/envoy:v1.40.2 /usr/local/bin/envoy /usr/local/bin/envoy-1.40
COPY --from=envoyproxy/envoy:v1.38.1 /usr/local/bin/envoy /usr/local/bin/envoy-1.38
COPY --from=envoyproxy/envoy:v1.37.2 /usr/local/bin/envoy /usr/local/bin/envoy-1.37
COPY --from=ghcr.io/yannh/kubeconform:v0.6.7 /kubeconform /usr/local/bin/kubeconform
COPY --from=alpine/helm:3.17.1 /usr/bin/helm /usr/local/bin/helm
COPY --from=rhysd/actionlint:1.7.7 /usr/local/bin/actionlint /usr/local/bin/actionlint

# Fail the build (not the pod boot) if the runtime base cannot execute any of
# the copied validator binaries (e.g. dynamically linked envoy or mismatched
# libc). Every baked envoy copy gets a smoke check so an incompatible binary
# fails the build.
RUN /usr/local/bin/envoy --version \
    && /usr/local/bin/envoy-1.40 --version \
    && /usr/local/bin/envoy-1.38 --version \
    && /usr/local/bin/envoy-1.37 --version \
    && /usr/local/bin/kubeconform -v \
    && /usr/local/bin/helm version --short \
    && /usr/local/bin/actionlint -version

# Must match K8S_SCHEMA_VERSION in the core-schemas stage above.
ARG K8S_SCHEMA_VERSION=1.31.0
ENV CONFIG_VALIDATOR_K8S_VERSION=v${K8S_SCHEMA_VERSION}

ENV HOME=/tmp
EXPOSE 8080 9090
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/config-validator-mcp"]