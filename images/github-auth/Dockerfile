ARG ALPINE_TAG=3.22
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS builder
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
# The root go.mod replaces the in-repo pkg/egresswire module with
# ./pkg/egresswire, so its go.mod/go.sum must exist before go mod download.
COPY pkg/egresswire/ ./pkg/egresswire/
RUN go mod download
COPY api/ ./api/
COPY pkg/ ./pkg/
COPY cmd/gh-broker/ ./cmd/gh-broker/
COPY cmd/github-app-check/ ./cmd/github-app-check/
# Verify cross-compiled target OS/arch and static linkage (CGO_ENABLED=0) without QEMU execution.
RUN os="${TARGETOS:-linux}" arch="${TARGETARCH:-$(go env GOARCH)}" \
    && CGO_ENABLED=0 GOOS="${os}" GOARCH="${arch}" go build -trimpath -ldflags="-s -w" -o /gh-broker ./cmd/gh-broker \
    && meta="$(go version -m /gh-broker)" \
    && printf '%s\n' "${meta}" | grep -q "CGO_ENABLED=0" \
    && printf '%s\n' "${meta}" | grep -q "GOOS=${os}" \
    && printf '%s\n' "${meta}" | grep -q "GOARCH=${arch}" \
    && CGO_ENABLED=0 GOOS="${os}" GOARCH="${arch}" go build -trimpath -ldflags="-s -w" -o /github-app-check ./cmd/github-app-check \
    && meta="$(go version -m /github-app-check)" \
    && printf '%s\n' "${meta}" | grep -q "CGO_ENABLED=0" \
    && printf '%s\n' "${meta}" | grep -q "GOOS=${os}" \
    && printf '%s\n' "${meta}" | grep -q "GOARCH=${arch}"

FROM alpine:${ALPINE_TAG}
LABEL org.opencontainers.image.licenses="Apache-2.0"

RUN apk add --no-cache bash openssl curl jq ca-certificates \
    && adduser -D -u 1000 minter

COPY --from=builder --chmod=755 /gh-broker /usr/local/bin/gh-broker
COPY --from=builder --chmod=755 /github-app-check /usr/local/bin/github-app-check
COPY --chmod=755 images/github-auth/github-token.sh images/github-auth/refresh.sh /usr/local/bin/

USER minter
ENTRYPOINT ["/usr/local/bin/refresh.sh"]
