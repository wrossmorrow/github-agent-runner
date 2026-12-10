FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/
# Cross-compile for the target platform (module is CGO_ENABLED=0/stdlib-only, so cross builds are free).
RUN CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${TARGETARCH:-$(go env GOARCH)}" go build -trimpath -ldflags="-s -w" -o /egress-gate ./cmd/egress-gate

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.title="agentrunner-egress-gate" \
      org.opencontainers.image.description="Stateless, policy-free TLS CONNECT egress gatekeeper with Kubernetes TokenReview auth (1B-Gate)"

COPY --from=build /egress-gate /egress-gate

USER 65532:65532

EXPOSE 8443 9090
ENTRYPOINT ["/egress-gate"]