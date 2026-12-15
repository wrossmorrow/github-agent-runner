# Multi-stage build for the mcp-gateway add-on binary:
#   golang:1.26-bookworm builder → distroless static, non-root.
#
# Pinned base images, static binary, numeric non-root UID/GID (65532),
# only the binary is copied into the final stage.
FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS build
ARG TARGETOS
ARG TARGETARCH

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY internal/ internal/
COPY cmd/ cmd/
RUN CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${TARGETARCH:-$(go env GOARCH)}" \
    go build -trimpath -ldflags="-s -w" -o /out/mcp-gateway ./cmd/mcp-gateway

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/mcp-gateway /mcp-gateway
# 65532 is the distroless "nonroot" uid/gid; spell it numerically so the
# kubelet can verify non-root under runAsNonRoot: true.
USER 65532:65532
ENTRYPOINT ["/mcp-gateway"]