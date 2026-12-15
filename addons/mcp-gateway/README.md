# MCP Gateway (`addons/mcp-gateway`)

In-cluster MCP gateway add-on for `github-agent-runner`: all runner MCP
traffic (actions-runners and interactive sandboxes) routes through this
single gateway, which authenticates callers via projected ServiceAccount
JWTs and enforces per-tool ACLs with zero static credentials.

This standalone Go module currently ships the skeleton — authentication,
configuration loading, and health/metrics plumbing (issue #382); the tool
router and ACL enforcement land in a follow-up issue.

- **`cmd/mcp-gateway`**: the gateway binary. Callers present a projected
  `serviceAccountToken` (audience `agentrunner-mcp-gateway`); every
  request is verified with a cached Kubernetes `TokenReview` before any
  routing happens. Fail closed: a missing, invalid, expired, or denied
  token never proceeds unauthenticated.
- **`internal/auth`**: cached TokenReview verifier. Allow and deny
  verdicts are cached (bounded, keyed on the SHA-256 digest of the token,
  TTL ≤ 60s and capped at 1024 live entries so unique-token floods
  cannot grow the cache or amplify TokenReview calls); API errors are
  never cached and always fail closed.
- **`internal/config`**: YAML/JSON config for upstream MCP servers
  (`name`, `url`, `authFile`, `authScheme: bearer|basic|raw`,
  `authHeader`, `timeout`, `requireGrantTools`) and ACL rules
  (`namespace` + `serviceAccount` → allowed tool globs such as
  `config-validator__*`). Validation is strict: unknown YAML/JSON fields
  are rejected, server names are unique and match
  `[a-z0-9]([a-z0-9.-]*[a-z0-9])?` (no `__`, glob metacharacters, spaces,
  or control characters — tool names are `<server>__<tool>` and ACL
  globs match those prefixes), http(s) URLs only, no userinfo in URLs,
  `authScheme` and `authFile` must be set together, and valid glob syntax
  only.
- **`internal/healthz`**: plain-HTTP operational listener serving
  `/healthz` and Prometheus `/metrics`, fully separate from the
  authenticated MCP listener.

## Usage

```bash
mcp-gateway --config /etc/mcp-gateway/config.yaml \
    [--addr :8443] [--health-addr :8080] \
    [--tls-cert tls.crt --tls-key tls.key] \
    [--auth-audience agentrunner-mcp-gateway] \
    [--kubeconfig path]
```

Plaintext HTTP on `--addr` is allowed for in-cluster dev; production
deployments pass `--tls-cert`/`--tls-key`. Shutdown is graceful: SIGTERM
or SIGINT drains both listeners within 15s.

## Development

```bash
cd addons/mcp-gateway
go test -race -shuffle=on -count=1 ./...
go vet ./...
```

Build the image:

```bash
docker build -f addons/mcp-gateway/Dockerfile addons/mcp-gateway
```