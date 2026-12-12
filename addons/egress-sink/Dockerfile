FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/
# Cross-compile for the target platform (module is CGO_ENABLED=0/pure-Go, so cross builds are free —
# no go-duckdb CGO dependency in this add-on).
RUN CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${TARGETARCH:-$(go env GOARCH)}" go build -trimpath -ldflags="-s -w" -o /egress-sink ./cmd/egress-sink

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.title="agentrunner-egress-sink" \
      org.opencontainers.image.description="Reference Envoy ALS egress audit collector: structured outbound CONNECT/HTTP records on stdout JSONL with Prometheus metrics"

COPY --from=build /egress-sink /egress-sink

USER 65532:65532

EXPOSE 50051 9090
ENTRYPOINT ["/egress-sink"]