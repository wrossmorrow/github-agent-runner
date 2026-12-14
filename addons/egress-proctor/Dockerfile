# Multi-stage build for the egress-proctor add-on binaries:
#   --target proctor         central proctor control plane (cmd/proctor)
#   --target decision-point  per-runner Envoy ext_proc sidecar (cmd/decision-point)
#
# Pinned base images, static binaries, numeric non-root UID/GID (65532), no
# package manager in the final stages.
FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS build
ARG TARGETOS
ARG TARGETARCH

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY internal/ internal/
COPY cmd/ cmd/
COPY gen/ gen/
RUN CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${TARGETARCH:-$(go env GOARCH)}" \
    go build -trimpath -ldflags="-s -w" -o /out/proctor ./cmd/proctor
RUN CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${TARGETARCH:-$(go env GOARCH)}" \
    go build -trimpath -ldflags="-s -w" -o /out/decision-point ./cmd/decision-point

FROM gcr.io/distroless/static-debian12:nonroot AS proctor
COPY --from=build /out/proctor /proctor
# 65532 is the distroless "nonroot" uid/gid; spell it numerically so the
# kubelet can verify non-root under runAsNonRoot: true.
USER 65532:65532
ENTRYPOINT ["/proctor"]

FROM gcr.io/distroless/static-debian12:nonroot AS decision-point
COPY --from=build /out/decision-point /decision-point
USER 65532:65532
ENTRYPOINT ["/decision-point"]
