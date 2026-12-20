FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/
# Cross-compile for the target platform (module is CGO_ENABLED=0/pure-Go, so cross builds are free —
# the SQLite store uses the pure-Go modernc.org/sqlite driver, not a CGO driver).
RUN CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${TARGETARCH:-$(go env GOARCH)}" go build -trimpath -ldflags="-s -w" -o /test-proofd ./cmd/test-proofd

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.title="agentrunner-test-proof" \
      org.opencontainers.image.description="Verifiable test-proof claims service: SQLite-backed DSSE claim store with GitHub OIDC notary, single-flight leases, and v1/claims API"

COPY --from=build /test-proofd /test-proofd

USER 65532:65532

EXPOSE 8080
ENTRYPOINT ["/test-proofd"]