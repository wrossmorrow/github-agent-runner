# MCP Gateway (`addons/mcp-gateway`)

In-cluster MCP gateway add-on for `github-agent-runner`: all runner MCP
traffic (actions-runners and interactive sandboxes) routes through this
single gateway, which authenticates callers via projected ServiceAccount
JWTs and enforces per-tool ACLs with zero static credentials.

This standalone Go module ships the gateway's authentication, routing,
per-tool ACL enforcement, dynamic ToolGrant enforcement, configuration
loading, and health/metrics plumbing (issues #382, #383, #385).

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
  `config-validator__*`). ACL identities are `(namespace, serviceAccount)`
  pairs where `serviceAccount` may be a `path.Match` glob (e.g.
  `arc-runner-*`) and `namespace` is one exact namespace or the literal
  `"*"` opt-in for cross-namespace reach — any other namespace glob is
  rejected at load time, so a rule can never be silently dead.
  Validation
  is strict: unknown YAML/JSON fields
  are rejected, server names are unique and match
  `[a-z0-9]([a-z0-9.-]*[a-z0-9])?` (no `__`, glob metacharacters, spaces,
  or control characters — tool names are `<server>__<tool>` and ACL
  globs match those prefixes), http(s) URLs only, no userinfo in URLs,
  `authScheme` and `authFile` must be set together, and valid glob syntax
  only. Upstream credentials (`authFile`/`authScheme`/`authHeader`) are
  applied to every outbound request: the credential file is re-read on
  every use, so a rotated Infisical/Secret projection takes effect
  without a pod restart, and a missing/unreadable `authFile` fails
  closed for that server (tool calls error, `tools/list` drops its
  tools) rather than falling back to anonymous forwarding.
- **`internal/mcp`**: the JSON-RPC 2.0 / MCP Streamable HTTP router.
  `initialize`, `notifications/initialized`, `ping`, `tools/list`, and
  `tools/call` are handled; anything else is a JSON-RPC
  method-not-found error, and oversized or malformed bodies are
  rejected. Tools from all upstreams are aggregated and namespaced
  `<server>__<tool>` (per-upstream bounded-TTL cache; one unhealthy
  upstream degrades its own tools to absent — the aggregate never
  fails and never invents tools). `tools/list` shows only tools
  matching the caller's verified `(namespace, serviceAccount)` ACL
  globs — the SA selector may be a glob within one exact namespace
  (fail closed: no matching rule, or a malformed SA/tools pattern ⇒
  empty list); `tools/call`
  re-checks the ACL, verifies the tool exists upstream, and then
  enforces the `requireGrantTools` gate through
  dynamic `ToolGrant` enforcement (issue #385: a call is allowed only
  with an approved, in-TTL `ToolGrant` CR covering the tool; a denied
  call records a pending `ToolGrant` CR carrying the caller's
  provenance — `system:serviceaccount:<ns>:<sa>` plus pod — and the
  structured denial names it so a human can find and approve it;
  `--approval-wait` optionally blocks the denial for out-of-band
  approval), rewrites the name back to the bare upstream
  tool, and forwards with the caller's `Authorization` header stripped
  — the gateway never leaks caller tokens upstream; instead it injects
  the configured upstream credential. Every `tools/call` (allowed or
  denied) emits a structured JSON audit record (`ts`, `namespace`,
  `serviceAccount`, `pod`, `server`, `tool`, `decision`, `duration_ms`,
  `status`; never token values) plus Prometheus metrics
  (`mcp_tool_calls_total{server,tool,decision}`,
  `mcp_tool_call_duration_seconds`, `mcp_upstream_errors_total{server}`)
  on the healthz `/metrics` registry. Upstream responses
  are accepted as `application/json` or `text/event-stream` (the
  Streamable HTTP default for major MCP SDKs); buffered SSE bodies are
  parsed for their JSON-RPC `data:` frame and proxied as JSON, while
  `tools/call` SSE responses stream through as an unbuffered passthrough
  (long-lived streams are never cut off mid-stream), and any other
  content type is a clear error rather than a mislabeled response. The
  gateway↔upstream leg is pinned to the configured URL (redirects are
  never followed, so tool arguments can't be re-POSTed elsewhere), and
  oversized upstream responses fail explicitly instead of being
  truncated. As an MCP client, the gateway performs the Streamable
  HTTP `initialize` handshake against each upstream before
  `tools/list`/`tools/call` and resends the negotiated
  `Mcp-Session-Id` plus `MCP-Protocol-Version` on every request
  (re-initializing after a 404 signals an expired session), so
  stateful SDK servers accept the requests. A caller-supplied
  `Mcp-Session-Id` is forwarded to the upstream on `tools/call` and the
  upstream's session-id response header is echoed back to the caller. Response-bearing methods
  (`initialize`, `ping`, `tools/list`, `tools/call`) must carry a
  request id: idless notifications are rejected with
  CodeInvalidRequest rather than executed without a correlatable
  response.
- **`internal/grants`**: dynamic `ToolGrant` enforcement (issue #385).
  A cluster-scoped dynamic informer caches `ToolGrant` CRs
  (`agentrunner.wrossmorrow.org/v1alpha1`, see
  `config/crd/toolgrants.yaml`) and converts them fail closed: a grant
  matches only when `spec.state == "approved"`, `spec.approvedBy` is
  present, and `now < approvedAt + spec.ttl`, within the object's
  namespace (and optional `spec.scope.serviceAccount`). Unsynced cache,
  watch errors, malformed CRs, pending/denied/expired/deleted grants all
  deny — the cache is never an authority. Denied grant-gated calls are
  recorded as pending `ToolGrant` CRs (create-or-reuse per
  {namespace, serviceAccount, tools}; a lapsed approved CR is reopened,
  and a denial is terminal — under any name in the caller's namespace,
  wildcard globs included: a covering denied CR blocks re-escalation and
  approver re-notification), and with `--approval-wait` the denial blocks
  (polling the cache) until an approver flips the CR. Note: grant-gated
  tools are deliberately never shown in `tools/list` — even after
  approval — because listing cannot reflect live approval state;
  callers discover them through `tools/call`.
- **`internal/healthz`**: plain-HTTP operational listener serving
  `/healthz` and Prometheus `/metrics`, fully separate from the
  authenticated MCP listener.

## Usage

```bash
mcp-gateway --config /etc/mcp-gateway/config.yaml \
    [--addr :8443] [--health-addr :8080] \
    [--tls-cert tls.crt --tls-key tls.key] \
    [--auth-audience agentrunner-mcp-gateway] \
    [--kubeconfig path] [--approval-wait 25s]
```

Plaintext HTTP on `--addr` is allowed for in-cluster dev; production
deployments pass `--tls-cert`/`--tls-key`. Shutdown is graceful: SIGTERM
or SIGINT drains both listeners within 15s.

## Required RBAC

Dynamic `ToolGrant` enforcement (`internal/grants`) needs the following
verbs on `toolgrants.agentrunner.wrossmorrow.org`, cluster-wide (the
gateway serves callers from every namespace, so its informer and
escalation writes are cluster-scoped):

- `get`, `list`, `watch` — the dynamic informer that caches `ToolGrant`
  CRs, plus the pre-create reads of the caller's namespace;
- `create` — recording denied calls as pending `ToolGrant` CRs;
- `delete` — re-opening the escalation path by deleting a lapsed
  approved CR (resourceVersion-preconditioned).

`update`/`patch` are deliberately **not** required: the gateway must
never be able to approve, deny, or rewrite a grant (it only ever creates
the pending CRs it owns). This add-on ships no deployment manifests yet;
whichever deployment/Helm wiring lands must grant exactly this verb set
via a ClusterRole + ClusterRoleBinding bound to the gateway's
ServiceAccount — no more.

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