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

FROM debian:bookworm-slim
COPY --from=build /bin/config-validator-mcp /usr/local/bin/config-validator-mcp
COPY --from=schemas /schemas /schemas
# Core schemas live under /schemas/core/<vX.Y.Z>-standalone[-strict]/ and are
# found via the core -schema-location template in internal/validators/k8s.go.
COPY --from=core-schemas /out/core /schemas/core
# Pinned validator binaries.
COPY --from=envoyproxy/envoy:v1.32.2 /usr/local/bin/envoy /usr/local/bin/envoy
COPY --from=ghcr.io/yannh/kubeconform:v0.6.7 /kubeconform /usr/local/bin/kubeconform
COPY --from=alpine/helm:3.17.1 /usr/bin/helm /usr/local/bin/helm
COPY --from=rhysd/actionlint:1.7.7 /actionlint /usr/local/bin/actionlint

# Must match K8S_SCHEMA_VERSION in the core-schemas stage above.
ARG K8S_SCHEMA_VERSION=1.31.0
ENV CONFIG_VALIDATOR_K8S_VERSION=v${K8S_SCHEMA_VERSION}

EXPOSE 8080 9090
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/config-validator-mcp"]