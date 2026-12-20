# `test-proof` Reference Add-on

Optional reference **verifiable test-proof claims service** implementing the service side of `docs/notes/test-proofs.md` (issues #456/#457/#460): a standalone Go binary (`test-proofd`) with a SQLite-backed DSSE claim store, GitHub OIDC notary write path, single-flight pending leases, the `v1/claims` read + pre-signed-write HTTP contract, and a **read-only MCP surface** (`list_verified_claims` / `check_claim`, design note §5), so identical code trees (`git_tree`) are verified once and reused instead of re-running the suite 3–4x per PR.

It lives in its own Go module (`addons/test-proof/go.mod`) so its dependencies never touch the core pure-Go `agentrunner` module — and it is **CGO-free** (`CGO_ENABLED=0`/pure-Go, like [`addons/egress-sink`](../egress-sink/README.md)): the store uses the pure-Go [`modernc.org/sqlite`](https://modernc.org/sqlite) driver (not `mattn/go-sqlite3`), so builds need no C toolchain and the image is a trivial `gcr.io/distroless/static-debian12:nonroot`. Postgres is explicitly deferred (design note §5). Build locally with `just containerize-test-proof tag=<tag>`; the `testproof` CLI ships in the same module (`addons/test-proof/cmd/testproof`, documented below), while the Helm chart and image-pipeline wiring for the CLI are follow-ups.

---

## `testproof` CLI

`addons/test-proof/cmd/testproof` is the design-note §5–§6 CLI that CI jobs call to consume (and mint) proofs. It shares the `internal/claims` contract with the service.

### `testproof verify --tree <sha> --kind <kind> --cmd <command>`

Gates the expensive verification step. Computes `command_hash = sha256:<hex(sha256(cmd))>`, fetches candidate proofs from the selected backend (`GET /v1/claims` for `http`; GitHub attestations for `github`), and **verifies every candidate cryptographically** before trusting it — DSSE envelopes against the trusted-key set published at `GET /.well-known/test-proof-keys.json` for the http backend (design note §3 invariant 4); Sigstore bundles against GitHub's trusted roots for the github backend — but that verification is **not wired in yet**: the github backend ships without a concrete `BundleVerifier`, so it **fails closed** — every attestation candidate is treated as unverified and `verify --backend github` always exits 1 (clean miss, the suite runs) until Sigstore bundle verification (go-sigstore, or `gh attestation verify` with the expected certificate identity / `job_workflow_ref`) lands. A full hit also requires lookup-key equality (including `--toolchain`, §7.3) and a non-expired `expires_at`.

| Flag | Env fallback | Description |
| :--- | :--- | :--- |
| `--tree` | — | git tree SHA (`git rev-parse HEAD^{tree}`), required |
| `--kind` | — | claim kind (e.g. `test-pass`), required |
| `--cmd` | — | verification command; hashed into `command_hash`, required |
| `--repo` | `$GITHUB_REPOSITORY` | repository |
| `--toolchain` | — | toolchain fingerprint (§7.3); must match exactly |
| `--wait` | — | poll while a lease is `pending` until it flips to `verified` (hit) or `failed`/expired (miss); default `0` = no waiting |
| `--json` | — | print a machine-readable `{"result": "hit"|"miss", ...}` object to stdout |
| `--server` | `$TESTPROOF_SERVER` | v1/claims service URL |
| `--backend` | — | `http` (v1) or `github` (Sigstore attestations + Check Runs; zero-infra standalone path, see [GitHub backend](#github-backend-sigstore-attestations--check-runs) below) |

**Exit-code contract (fail-open, §3.5):** exit **0** only on a verified, signature-valid, non-expired hit (skip the suite); exit **1** on any miss — store unreachable, store error, invalid signature, unverified Sigstore bundle (github backend, no verifier configured yet), expired TTL, `pending` timeout, or `TESTPROOF_BYPASS=1` — with the reason printed to **stderr**. Only `egress: blocked` claims (§7.4) count as hits; claims with `egress: allowed` **or no egress tag at all**, or with a non-zero `exit_code`, never skip CI.

| Env var | Description |
| :--- | :--- |
| `TESTPROOF_BYPASS=1` | Force a clean miss (fresh run) regardless of store state (§7.5 override) |

### `testproof attest --tree <sha> --kind <kind> --cmd <command>`

Mints the claim: `--tree` is **required** — the git tree SHA from `git rev-parse HEAD^{tree}`, the same key `verify` looks up; attest will not fall back to `$GITHUB_SHA` (a commit-SHA-keyed claim would never match a tree-keyed verify). With `--backend http` it assembles a `ClaimPayload` from flags plus GitHub Actions env (`$GITHUB_REPOSITORY`, `$GITHUB_SHA` (as `subject.commit`), `$GITHUB_RUN_ID`, `$GITHUB_WORKFLOW_REF`, a `$GITHUB_RUN_ID`-based `run_url`) and POSTs it to the notary endpoint (`POST /v1/claims`) with the ambient OIDC bearer token — exchanged from `$ACTIONS_ID_TOKEN_REQUEST_URL`/`$ACTIONS_ID_TOKEN_REQUEST_TOKEN` per the GitHub Actions contract (`--audience`, default `sts.amazonaws.com`) — and prints the returned envelope + id. With `--backend github`, minting is **not implemented yet** and fails fast with an explicit not-implemented error (no request is sent to GitHub): GitHub's attestations API (`POST /repos/{owner}/{repo}/attestations`) requires a fully-formed Sigstore bundle produced by the Fulcio/Rekor signing flow (what `actions/attest` does), which this CLI cannot construct locally — until that lands, mint via `actions/attest` or use `--backend http`. For local runs, supply the bearer via `$TESTPROOF_TOKEN` (preferred: keeps the token off argv) or `--token` (visible in `/proc/*/cmdline` and shell history — use with care on shared runners). Optional flags: `--egress blocked|allowed` (default `blocked`), `--exit-code N` (a non-zero exit code is recorded by the server as a `failed` lease transition, never a claim), `--summary-json '{"passed":…,"failed":…,"skipped":…,"duration_ms":…}'`, and `--toolchain`.

> **§3.1/§3.2 rules — read before wiring `attest`:** the **file writer never attests**. Only independent, agent-free CI jobs (`needs: [test]`, `if: success()`, `id-token: write`, executing **zero PR code**) may run `testproof attest`, and a job that executes PR code must **never** be granted `id-token: write` — its test code could read `$ACTIONS_ID_TOKEN_REQUEST_TOKEN` and mint fake claims. See the workflow sketch in `docs/notes/test-proofs.md` §6.

### `testproof pending --tree <sha> [--kind <kind>]`

Prints the active single-flight leases (§4) for a tree — `state`, `run_url`, `lease_expires_at` — from `GET /v1/claims` (`--repo` defaults to `$GITHUB_REPOSITORY`; `--json` prints the raw lease list). Exit 0 on success (empty list included), 1 on store error. Check-Run-derived leases (github backend) carry no `kind`/`command_hash` and no lease expiry: those fields are omitted from the human-readable output (shown as `lease_expires_at=-`) instead of printing zero values.

All subcommands share `--backend` and `--server` (env `TESTPROOF_SERVER`; `--server` applies to the `http` backend only). `--backend github` selects the zero-infra GitHub backend described below — no notary service required.

### Composite action (`actions/testproof`)

[`actions/testproof`](../../actions/testproof/action.yml) wraps this CLI in a reusable composite action, so consumers adopt `verify` / `attest` / `pending` in a few lines instead of inlining the binary-resolution + pinned-SHA-256-verification + `--json` parsing shell that [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) carries. The action resolves `testproof` from `$PATH` first, otherwise downloads `testproof_linux_amd64` / `testproof_linux_arm64` from the `version` release tag and **verifies it against the pinned `sha256-amd64` / `sha256-arm64` input digests** (never the same-origin `testproof_SHA256SUMS.txt`); unsupported architectures fail open with a `::warning::`. Outputs: `hit` (`true`/`false`, verify), `state` (`verified` | `pending` | `miss` | `attested` | `error`), `tree-sha`, `run-url`, and `banner` (a review-prompt banner per [design note §6B](../../docs/notes/test-proofs.md) on verified/pending hits). With `fail-open: true` (default), verify misses/store outages and attest errors never fail the step; set it to `false` to gate strictly (a verify miss or attest error then fails the step).

**http backend (notary / `v1/claims` service):**

```yaml
- uses: wrossmorrow/github-agent-runner/actions/testproof@v0
  with:
    mode: verify            # verify | attest | pending
    backend: http
    server: ${{ vars.TESTPROOF_SERVER }}   # falls back to $TESTPROOF_SERVER
    kind: test-pass
    cmd: just check
    toolchain: go1.26.10/linux-amd64
    wait: 2m                # verify only: poll a pending lease before giving up
```

**github backend (zero-infra standalone):**

```yaml
- uses: wrossmorrow/github-agent-runner/actions/testproof@v0
  with:
    mode: verify
    backend: github         # needs checks: read on the job; no server required
```

> **Backend caveats (surfaced as `state: miss` + `::notice::`/`::warning::`, never an error):** `verify --backend github` **fails closed** — every attestation candidate is unverified until Sigstore bundle verification lands, so it always reads as a clean miss — and `attest --backend github` **fails fast with not-implemented** (the action short-circuits it with a warning). See the [GitHub backend](#github-backend-sigstore-attestations--check-runs) bullets above.

> **§3.1/§3.2 rules — `mode: attest`:** only independent, agent-free jobs (`needs:` on the verifying job, `id-token: write`, executing **zero PR code**) may run it — the file writer never attests, and a job that runs PR code must never be granted `id-token: write` (design note §3.1/§3.2, [§6](../../docs/notes/test-proofs.md)). The action consumes the ambient OIDC contract (`$ACTIONS_ID_TOKEN_REQUEST_URL`/`$ACTIONS_ID_TOKEN_REQUEST_TOKEN`) inside the CLI and never echoes tokens.

Key inputs (all optional except `mode`): `mode`, `backend` (`http` | `github`), `server`, `repo` (defaults to `$GITHUB_REPOSITORY`), `tree` (defaults to `git rev-parse 'HEAD^{tree}'` in a checkout), `kind` (`test-pass`), `cmd` (`just check`), `toolchain`, `wait` (`0`), `egress` (`blocked`), `version` (`v0.14.0`), `sha256-amd64` / `sha256-arm64` (pinned release-asset digests), and `fail-open` (`true`). Tests for the shipped action live in `actions/workflow-helper/test_testproof_action.py` (run via `python3 -m unittest discover -s actions/workflow-helper`).

### GitHub backend (Sigstore attestations + Check Runs)

`--backend github` is the zero-infra backend for **standalone users and public repos / GitHub Enterprise Cloud** (§5): proofs live in GitHub Artifact Attestations and in-flight detection rides the Check Runs API, so **no notary service needs to run**. Use `--backend http` instead when you are a multi-repo org already running a notary / `v1/claims` service (shared claim store, MCP surface, operator allowlists).

- **`testproof attest --backend github`** is **not implemented yet** and fails fast with an explicit not-implemented error (it sends no request to GitHub). GitHub's attestations API — `POST /repos/{owner}/{repo}/attestations`, returning `201 {"id": …}` — requires a fully-formed Sigstore bundle (`{mediaType, verificationMaterial, dsseEnvelope}`) produced by the Fulcio/Rekor signing flow driven by the ambient OIDC identity (the flow `actions/attest` runs), authenticated with the standard GitHub token carrying `attestations: write` — *not* the ambient notary-exchange JWT — and this backend cannot construct a valid bundle locally yet. Until the real bundle flow (Sigstore client + `POST {"bundle": …}`) lands, mint via `actions/attest` or use the http backend. The subject digest used by the verify lookup is `sha256:<hex(sha256("agentrunner-testproof:v1:" + git-tree-SHA))>` — namespaced so test-proof subjects can never collide with other attestation producers.
- **`testproof verify --backend github`** lists attestations for the commit/tree subject (`GET /repos/{owner}/{repo}/attestations/sha256:<hex>` — GitHub requires the full `sha256:` prefix in the `sha256_subject` path parameter, URL-escaped) and decodes the real `{"attestations": […]}` response envelope, where each row carries an inline Sigstore bundle object or only a signed `bundle_url` (fetched without sending the API token); verify then matches `kind`/`command_hash`/`toolchain` plus `expires_at`, `egress: blocked`, and `exit_code == 0` — but **only after each Sigstore bundle passes cryptographic verification** (DSSE signature, Fulcio certificate identity/issuer, Rekor tlog entry) against GitHub's trusted roots via the backend's `BundleVerifier` hook. Full bundle verification is **not implemented yet**, so no production verifier ships and the backend **fails closed**: every attestation candidate is unverified, dropped, and `verify --backend github` reads as a clean miss (exit 1, the suite runs) — exit 0 (skip CI) can never rest on unauthenticated attestations-listing JSON. The same **fail-open exit-code contract** as the http backend applies (any error → clean miss, exit 1 with the reason on stderr). Human review of any attestation is available via `gh attestation verify`.
- **In-flight detection (§4 backend mapping):** before running the gated step, the backend queries `GET /repos/{owner}/{repo}/commits/{ref}/check-runs` for `status: queued | in_progress` runs of the attesting workflow; combined with `--wait`, it polls until a run completes and an attestation appears (hit) or the run finishes without one (miss). Only check runs whose **name contains `testproof`** (case-insensitive) count as attesting runs, so unrelated CI checks never masquerade as in-flight proofs; a failed check-run probe never discards attestations that were fetched successfully.
- **Authentication / permissions:** reads (attestation listings, Check Runs) use `$GITHUB_TOKEN` / `$GH_TOKEN` from the ambient job. The (future) mint will authenticate with the standard GitHub token carrying `attestations: write`, not the ambient OIDC identity — the attestations endpoint does not accept the notary-exchange JWT. A workflow wiring this backend needs `checks: read` (in-flight detection) now, and `attestations: write` only once the mint flow lands — workflow integration is a separate, later effort, so no workflow in this repo is wired for it yet. `$GITHUB_API_URL` overrides the REST API base (GitHub Enterprise), and `$GITHUB_SHA` provides the commit ref for the Check Run probe.

> **Plaintext-HTTP warning:** a plain `http://` server URL (http backend) or a plain `http://` `$GITHUB_API_URL` (github backend) on a **non-loopback** host prints a prominent `WARNING` to stderr at startup. The verify trust model (design note §3 invariant 4) has the proofs riding the same transport as everything else it trusts: over plaintext HTTP an on-path attacker can serve a forged keypair plus a matching forged claim (http backend), or forged attestation listings and arbitrary in-flight Check Run leases (github backend), and steer `verify` — an invalid DSSE signature check provides no protection against that. Use `https://` in CI; plain `http://` is only acceptable to `127.0.0.1`/`localhost`/`::1` or a fully trusted network.

---

## Configuration

Every flag has a `TESTPROOF_*` environment fallback; explicit flags win.

| Variable | Flag | Default | Description |
| :--- | :--- | :--- | :--- |
| `TESTPROOF_HTTP_ADDR` | `-http-addr` | `:8080` | HTTP listen address for `/v1/claims`, `/.well-known/test-proof-keys.json`, and `/healthz` |
| `TESTPROOF_DB_PATH` | `-db-path` | `/tmp/test-proof/claims.db` | SQLite database file path (parent directories are created) |
| `TESTPROOF_CLAIM_TTL` | `-claim-ttl` | `24h` | Default claim TTL (Go duration, e.g. `6h`) applied when a payload omits `expires_at`; expired rows always read as misses |
| `TESTPROOF_TRUSTED_KEYS` | `-trusted-keys` | *(empty)* | Comma-separated `keyid=base64(raw-ed25519-pubkey)` entries trusted for pre-signed claims. With an empty set every pre-signed `POST /v1/claims` is rejected (4xx) |
| `TESTPROOF_SIGNING_KEY` | `-signing-key` | *(empty)* | Notary Ed25519 key: path to a key file (PKCS#8 PEM or raw 32-byte seed) or an inline base64 raw seed. **Enables notary mode**; the private key never leaves the notary and is never serialized into responses |
| `TESTPROOF_OIDC_JWKS_URL` | `-oidc-jwks-url` | `https://token.actions.githubusercontent.com/.well-known/jwks` | JWKS URL used to verify GitHub Actions OIDC tokens (override for tests / air-gapped installs; fetched once and cached, refreshed on unknown `kid` or staleness) |
| `TESTPROOF_OIDC_AUDIENCE` | `-oidc-audience` | `sts.amazonaws.com` | Expected OIDC `aud` claim |
| `TESTPROOF_OIDC_REPOSITORIES` | `-oidc-repositories` | *(empty)* | Comma-separated `repository` allowlist (e.g. `wrossmorrow/github-agent-runner`) |
| `TESTPROOF_OIDC_WORKFLOW_REFS` | `-oidc-workflow-refs` | *(empty)* | Comma-separated `job_workflow_ref` allowlist (e.g. `owner/repo/.github/workflows/attest.yml@refs/heads/main`) |
| `TESTPROOF_OIDC_REFS` | `-oidc-refs` | *(empty)* | Comma-separated `ref` allowlist (e.g. `refs/heads/main`) |
| `TESTPROOF_OIDC_EVENTS` | `-oidc-events` | *(empty)* | Comma-separated `event_name` allowlist (e.g. `workflow_dispatch`) |
| `TESTPROOF_OIDC_ALLOW_ANY` | `-oidc-allow-any` | `false` | Allow any GitHub Actions workflow to attest via notary mode. The notary **refuses to start** with an empty allowlist unless this is set explicitly (fail-closed security control); when set, an error-level alert is logged at startup |
| `TESTPROOF_LEASE_TTL` | `-lease-ttl` | `10m` | Default single-flight pending-lease TTL (design note §4) |
| `TESTPROOF_MCP_AUTH_TOKEN_FILE` | `-mcp-auth-token-file` | *(empty)* | Path to a credential file whose bearer token authenticates the read-only MCP surface on `/mcp`. **Unset disables `/mcp` entirely** (the route is not registered — fail closed). The file is re-read per request, so a rotated projected Secret takes effect without a restart; a missing/empty file fails requests closed with 503 |

Allowlist rules are enforced independently: a configured (non-empty) list requires an exact match of the corresponding OIDC claim, while an empty list leaves that claim unconstrained. Rejections are logged with the token identity and the failing rule. Because an empty allowlist would let *any* workflow in *any* repository mint notary claims, the notary fails closed: it exits at startup unless at least one allowlist entry is configured or `-oidc-allow-any` (TESTPROOF_OIDC_ALLOW_ANY) is passed explicitly. Without a signing key the server runs read-only + pre-signed (notary endpoints return 501).

---

## Endpoints

### `GET /v1/claims?repo=&git_tree=&kind=&command_hash=&toolchain=`

Lookup by the design-note §2 key `(repo, git_tree, kind, command_hash, toolchain)`. `repo` and `git_tree` are required; the other three are optional equality filters (omitted = match anything). Returns only non-expired claims, newest-first, plus the **active** single-flight leases (design note §4) — expired leases read as misses and are never listed:

> **Exposure note:** `GET /v1/claims` is unauthenticated and lists active pending leases, including in-flight `run_id`/`run_url` identifiers. Treat it as an information-disclosure surface for in-progress CI runs: deploy behind trusted infrastructure (network policy / reverse-proxy auth) or gate it if the service is reachable beyond trusted infra.

```json
{
  "claims": [ { "payloadType": "...", "payload": "<base64>", "signatures": [ ... ] } ],
  "pending": [ { "id": 1, "repo": "...", "git_tree": "...", "kind": "test-pass", "command_hash": "sha256:...", "toolchain": "...", "status": "pending", "run_id": "50522735003", "run_url": "https://...", "created_at": "...", "lease_expires_at": "..." } ]
}
```

### `POST /v1/claims` (notary mode, preferred)

`Authorization: Bearer <github-oidc-jwt>`; the body is a bare `ClaimPayload` (no envelope). The server:

1. Verifies the JWT against the configured JWKS (RS256, `iss`, `aud`, expiry) and enforces the operator allowlist of `repository`, `job_workflow_ref`, `ref`, and `event_name` — invalid tokens get **401**, non-allowlisted workflows get **403** (both logged with the token identity and failing rule). JWKS fetches are cached and rate-limited (at most one fetch attempt per 30s, including failures); a refresh failure serves already-cached keys stale rather than failing verification closed.
2. **Binds the payload to the verified identity** before sealing: `subject.repo`, `issuer.workflow_ref`, and `issuer.run_id` must match the token (missing fields are filled from it; mismatches are rejected with **403**), and `issuer.run_url` is derived from the token when omitted. The allowlist therefore constrains not just *who* signs but *what* is asserted — an allowlisted workflow cannot mint claims naming another repository or run.
3. Countersigns the payload into a DSSE envelope with the notary's Ed25519 key (`TESTPROOF_SIGNING_KEY`), which **never leaves the notary** — only its public half is published at `/.well-known/test-proof-keys.json`.
4. Persists the claim and transitions any matching live `pending` lease to `verified`, responding:

```json
{ "id": 1, "envelope": { "payloadType": "...", "payload": "<base64>", "signatures": [ ... ] }, "lease_status": "verified" }
```

(`lease_status` is omitted when no matching pending lease existed; `id` is omitted on the failed-submission response, so clients can key on `id > 0` for stored claims.) If `claim.exit_code != 0` the run is **not** stored as a verified claim: the matching pending lease transitions to `failed` and the server responds `200` with `{"lease_status": "failed"}`. With no signing key configured, notary requests get **501**.

### `POST /v1/claims/pending` (single-flight lease, design note §4)

`Authorization: Bearer <github-oidc-jwt>` (same allowlist — untrusted PR code can never park fake locks). Body:

```json
{
  "repo": "wrossmorrow/github-agent-runner",
  "git_tree": "9f3c2a...",
  "kind": "test-pass",
  "command_hash": "sha256:...",
  "toolchain": "go1.26.0/linux-amd64",
  "run_url": "https://github.com/owner/repo/actions/runs/123"
}
```

`repo`, `git_tree`, `kind`, and `command_hash` are required; `toolchain` and `run_url` are optional. `repo` must match the token's `repository` claim (mismatches get **403**). Registers or refreshes a lease for the key with `state: pending` and `lease_expires_at` (default `TESTPROOF_LEASE_TTL`, 10m): a second live acquire for the same key is an idempotent refresh returning the same lease. Acquisition is atomic (partial unique index on live pending leases), so concurrent first-acquires of the same key can never create duplicate pending rows. Response:

```json
{ "id": 1, "status": "pending", "run_url": "https://...", "lease_expires_at": "2026-12-20T15:20:00Z" }
```

Notary-mode `POST /v1/claims` then transitions the matching lease to `verified` (or `failed` when `exit_code != 0`); expired leases read as misses in `GET /v1/claims`.

### `POST /v1/claims` (pre-signed mode)

Body is a **complete DSSE envelope** (`payloadType: application/vnd.agentrunner.claim.v1+json`, base64 payload, `signatures[]` with `keyid: "ed25519:<sha256-pubkey-prefix>"` where the prefix is the first 16 bytes of `sha256(raw-32-byte-public-key)`). Signatures cover the DSSE pre-authentication encoding (PAE) of `payloadType` + payload, so standard DSSE verifiers can verify them. The server verifies every signature against `TESTPROOF_TRUSTED_KEYS` (entries must be keyid/pubkey pairs matching their keyid, else startup fails) before storing; an invalid signature, unknown keyid, tampered payload, or invalid payload schema is rejected with **4xx and never stored**. On success:

```json
{ "id": 1, "envelope": { "payloadType": "...", "payload": "<base64>", "signatures": [ ... ] } }
```

### `POST /mcp` (read-only MCP surface, design note §5)

Enabled only when `TESTPROOF_MCP_AUTH_TOKEN_FILE` (or `-mcp-auth-token-file`) is set; otherwise the route does not exist. Every request must carry `Authorization: Bearer <token>` matching the credential file — the same auth pattern as the `addons/mcp-gateway` MCP servers: missing/wrong tokens get **401**, an unreadable/empty token file gets **503**, and the JSON-RPC router never runs for an unauthenticated request. The transport is Streamable HTTP JSON-RPC 2.0 over POST (other methods get 405), speaking `initialize` / `notifications/initialized` / `ping` / `tools/list` / `tools/call`.

The surface exposes **exactly two tools** — there is no mint/lock/revoke tool, and neither tool touches a write endpoint:

- **`list_verified_claims(repo, git_tree, kind?)`** — resolves active proofs for the key over the same store read path as `GET /v1/claims`, **re-verifying each stored DSSE envelope's signature (and TTL) against the published trusted key set before returning**; tampered or untrusted rows are dropped, never surfaced. Returns verified claims plus any active `pending` leases with `state`, `kind`, `command`, `exit_code`, `toolchain`, `egress`, `issued_at`, `run_url`, and `matches_tree` per the §5 tool contract. **v1 accepts `git_tree` only**: `pr_number` → tree resolution requires GitHub API access and is explicitly deferred (calls passing `pr_number` are rejected with a deferral notice); callers pass the tree SHAs they already have from checkout.
- **`check_claim(repo, git_tree, command, toolchain?)`** — returns `{"state": "verified" | "pending" | "failed" | "miss", "claim": ..., "run_url": ...}`; `verified` only after signature verification. `command` matches the claim's `command`, an explicit `command_hash`, or the canonical `sha256:<hex(sha256(trimmed command))>` hash (`mcp.HashCommand`). A stored claim attesting `exit_code != 0` or a failed lease reports `failed`; live pending leases outrank terminal history (§4).

Aggregating behind `addons/mcp-gateway` / `AgenticRunnerMCPServer`: register this service as an MCP upstream in the gateway config (`url: http://test-proof…/mcp`, `authScheme: bearer`, `authFile:` pointing at a projected Secret carrying the same token). The gateway authenticates runner traffic with projected ServiceAccount tokens, enforces its tool ACLs, and forwards **its own** credential upstream — **runner pods hold zero secrets** and never see the test-proof token (design note §5).

### `GET /.well-known/test-proof-keys.json`

Publishes the configured `keyid → base64(raw-ed25519-pubkey)` set — including the notary's public key when notary mode is enabled — for offline verification:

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

**Storage is untrusted; verification is cryptographic.** This service stores DSSE envelopes verbatim — it does not re-verify or sanitize stored rows on read. Every consumer (`testproof verify`, reviewers, MCP `check_claim`) must verify the envelope signature against pinned public keys (fetchable from `/.well-known/test-proof-keys.json`) before trusting a claim; a tampered row fails verification and falls back to running the suite. The `/mcp` read-only surface enforces this itself: it re-verifies every stored envelope it serves and drops rows that fail verification. The service likewise verifies signatures on pre-signed writes against its configured trusted keys, but a compromised operator with write access to the database can still substitute rows — signature verification on the consumer side is the only real control. In notary mode only allowlisted, agent-free GitHub Actions workflows can mint claims: the notary verifies the job's OIDC JWT (GitHub JWKS + operator allowlist) and countersigns with an Ed25519 key that never leaves the notary, so no static private key or `id-token: write` grant ever lives in a runner.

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