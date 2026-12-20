# `test-proof` Reference Add-on

Optional reference **verifiable test-proof claims service** implementing the service side of `docs/notes/test-proofs.md` (issue #456): a standalone Go binary (`test-proofd`) with a SQLite-backed DSSE claim store and the `v1/claims` read + pre-signed-write HTTP contract, so identical code trees (`git_tree`) are verified once and reused instead of re-running the suite 3–4x per PR.

It lives in its own Go module (`addons/test-proof/go.mod`) so its dependencies never touch the core pure-Go `agentrunner` module — and it is **CGO-free** (`CGO_ENABLED=0`/pure-Go, like [`addons/egress-sink`](../egress-sink/README.md)): the store uses the pure-Go [`modernc.org/sqlite`](https://modernc.org/sqlite) driver (not `mattn/go-sqlite3`), so builds need no C toolchain and the image is a trivial `gcr.io/distroless/static-debian12:nonroot`. Postgres is explicitly deferred (design note §5). Build locally with `just containerize-test-proof tag=<tag>`; the `v1/claims/pending` endpoint, OIDC notary mode, `testproof` CLI, Helm chart, and image-pipeline wiring are follow-ups.

---

## Configuration

Every flag has a `TESTPROOF_*` environment fallback; explicit flags win.

| Variable | Flag | Default | Description |
| :--- | :--- | :--- | :--- |
| `TESTPROOF_HTTP_ADDR` | `-http-addr` | `:8080` | HTTP listen address for `/v1/claims`, `/.well-known/test-proof-keys.json`, and `/healthz` |
| `TESTPROOF_DB_PATH` | `-db-path` | `/tmp/test-proof/claims.db` | SQLite database file path (parent directories are created) |
| `TESTPROOF_CLAIM_TTL` | `-claim-ttl` | `24h` | Default claim TTL (Go duration, e.g. `6h`) applied when a payload omits `expires_at`; expired rows always read as misses |
| `TESTPROOF_TRUSTED_KEYS` | `-trusted-keys` | *(empty)* | Comma-separated `keyid=base64(raw-ed25519-pubkey)` entries trusted for pre-signed claims. With an empty set every `POST /v1/claims` is rejected (4xx) |

---

## Endpoints

### `GET /v1/claims?repo=&git_tree=&kind=&command_hash=&toolchain=`

Lookup by the design-note §2 key `(repo, git_tree, kind, command_hash, toolchain)`. `repo` and `git_tree` are required; the other three are optional equality filters (omitted = match anything). Returns only non-expired claims, newest-first:

```json
{
  "claims": [ { "payloadType": "...", "payload": "<base64>", "signatures": [ ... ] } ],
  "pending": []
}
```

`pending` carries in-flight single-flight lease states (design note §4) and is wired but empty until the OIDC notary's `POST /v1/claims/pending` lands.

### `POST /v1/claims` (pre-signed mode)

Body is a **complete DSSE envelope** (`payloadType: application/vnd.agentrunner.claim.v1+json`, base64 payload, `signatures[]` with `keyid: "ed25519:<sha256-pubkey-prefix>"` where the prefix is the first 16 bytes of `sha256(raw-32-byte-public-key)`). Signatures cover the DSSE pre-authentication encoding (PAE) of `payloadType` + payload, so standard DSSE verifiers can verify them. The server verifies every signature against `TESTPROOF_TRUSTED_KEYS` (entries must be keyid/pubkey pairs matching their keyid, else startup fails) before storing; an invalid signature, unknown keyid, tampered payload, or invalid payload schema is rejected with **4xx and never stored**. On success:

```json
{ "id": 1, "envelope": { "payloadType": "...", "payload": "<base64>", "signatures": [ ... ] } }
```

(Notary mode — `Authorization: Bearer <github-oidc-jwt>` with the server countersigning — is a follow-up.)

### `GET /.well-known/test-proof-keys.json`

Publishes the configured `keyid → base64(raw-ed25519-pubkey)` set for offline verification:

```json
{ "keys": { "ed25519:<hex>": "<base64-pubkey>" } }
```

### `GET /healthz`

`200 ok` (same pattern as `addons/mcp-gateway/internal/healthz`).

---

## Claim payload schema

`ClaimPayload` (sealed inside the DSSE envelope) follows design note §2:

```json
{
  "subject": { "repo": "wrossmorrow/github-agent-runner", "git_tree": "9f3c2a...", "commit": "44ef213..." },
  "claim": {
    "kind": "test-pass", "command": "just check", "command_hash": "sha256:...",
    "toolchain": "go1.26.0/linux-amd64@sha256:...", "egress": "blocked", "exit_code": 0,
    "summary": { "passed": 534, "failed": 0, "skipped": 1, "duration_ms": 14200 }
  },
  "issuer": { "workflow_ref": "...ci.yml@refs/heads/main", "run_id": "50522735003", "run_url": "https://..." },
  "issued_at": "2026-12-20T15:10:00Z",
  "expires_at": "2026-12-21T15:10:00Z"
}
```

`subject.repo`, `subject.git_tree`, `claim.kind`, `claim.command_hash`, and `issued_at` are required; a zero `expires_at` gets `issued_at + TESTPROOF_CLAIM_TTL`.

---

## Trust model (design note §3, invariant 4)

**Storage is untrusted; verification is cryptographic.** This service stores DSSE envelopes verbatim — it does not re-verify or sanitize stored rows on read. Every consumer (`testproof verify`, reviewers, MCP `check_claim`) must verify the envelope signature against pinned public keys (fetchable from `/.well-known/test-proof-keys.json`) before trusting a claim; a tampered row fails verification and falls back to running the suite. The service likewise verifies signatures on pre-signed writes against its configured trusted keys, but a compromised operator with write access to the database can still substitute rows — signature verification on the consumer side is the only real control.

---

## Verification

```bash
just check-test-proof
# or manually:
cd addons/test-proof \
  && test -z "$(gofmt -l .)" && go vet ./... && go build ./... \
  && go test -race -shuffle=on -count=1 ./...
```

The module builds and tests with `CGO_ENABLED=0` (only `go test -race` itself requires cgo); the Dockerfile cross-compiles with `CGO_ENABLED=0 GOOS/GOARCH` and `-trimpath -ldflags="-s -w"`.