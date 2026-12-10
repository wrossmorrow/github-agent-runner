FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /egress-gate ./cmd/egress-gate

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.title="agentrunner-egress-gate" \
      org.opencontainers.image.description="Stateless, policy-free TLS CONNECT egress gatekeeper with Kubernetes TokenReview auth (1B-Gate)"

COPY --from=build /egress-gate /egress-gate

USER 65532:65532

EXPOSE 8443 9090
ENTRYPOINT ["/egress-gate"]