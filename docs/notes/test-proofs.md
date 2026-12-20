# Design Note: Verifiable Test Proofs (`test-proof` Add-on & Claim Contract)

> **Status:** Design sketch (not yet implemented).

## 1. Problem: The 3–4x Verification Trust Tax

In an autonomous PR loop, the exact same code tree is routinely validated 3–4 times:

1. **Solver (`solve` / `fix-pr`)** runs unit tests and `just check` before pushing.
2. **PR CI (`ci.yml` on `pull_request`)** re-runs `just check` because CI does not trust the pusher.
3. **Reviewer (`reusable-review.yml`)** often re-runs tests to verify its own findings or confirm the suite actually passes.
4. **Post-merge / re-runs (`ci.yml`, `automerge`, `sync-prs`)** re-run checks on identical trees.

That repetition is a trust tax left over from untrusted developer laptops. In a containerized, egress-gated agent factory, every unique code tree (`git rev-parse HEAD^{tree}`) only needs to be verified **once** by a trusted, agent-free verifier — and downstream consumers (reviewers, re-runs, CI triage, and optionally post-merge CI) can consume a cryptographically verifiable claim instead of re-running the suite.

---

## 2. Core Model: Signed DSSE Claims Keyed by `git_tree`

A **test proof** is a standard [DSSE](https://github.com/secure-systems-lab/dsse) envelope signing a generic `agentrunner` claim payload:

```json
{
  "payloadType": "application/vnd.agentrunner.claim.v1+json",
  "payload": "<base64(ClaimPayload)>",
  "signatures": [
    { "keyid": "ed25519:<sha256-pubkey-prefix>", "sig": "<base64(sig)>" }
  ]
}
```

### `ClaimPayload` Schema

Keeping `claim.kind` extensible lets any deterministic verification job emit provable claims (unit tests, linters, chart verification, builds), not just `just check`:

```json
{
  "subject": {
    "repo": "wrossmorrow/github-agent-runner",
    "git_tree": "9f3c2a1b4e5d6c7a8b9c0d1e2f3a4b5c6d7e8f9a",
    "commit": "44ef213..."
  },
  "claim": {
    "kind": "test-pass",
    "command": "just check",
    "command_hash": "sha256:...",
    "toolchain": "go1.26.0/linux-amd64@sha256:...",
    "egress": "blocked",
    "exit_code": 0,
    "summary": {
      "passed": 534,
      "failed": 0,
      "skipped": 1,
      "duration_ms": 14200
    }
  },
  "issuer": {
    "workflow_ref": "wrossmorrow/github-agent-runner/.github/workflows/ci.yml@refs/heads/main",
    "run_id": "50522735003",
    "run_url": "https://github.com/wrossmorrow/github-agent-runner/actions/runs/50522735003"
  },
  "issued_at": "2026-12-20T15:10:00Z",
  "expires_at": "2026-12-21T15:10:00Z"
}
```

### Lookup Key & TTL

Proofs are indexed by:

```text
(repo, git_tree, kind, command_hash, toolchain)
```

- **Short default TTL (e.g. 6–24h, operator-configurable):** Almost all reuse (PR CI -> Reviewer -> automerge / reruns) happens within minutes to a few hours. A 24h (or shorter) TTL bounds staleness from rolling runner images without adding heavy invalidation machinery.
- **Content-addressed via `git_tree` (`HEAD^{tree}`):** Captures every tracked file (source, tests, `go.mod`/`go.sum`, `justfile`, CRDs, charts) independent of commit metadata or parent SHAs.
- **Post-merge `main` policy:** Operators who want `main` to *always* re-verify post-merge simply run `testproof attest` without `testproof verify` on `push: main`. Operators who want fast post-merge skips can run both (a proof for `tree(refs/pull/N/merge)` hits `main` only when `main` has not moved since the PR merge tree was tested).

---

## 3. Trust Model & Security Invariants

1. **The file writer never attests.**
   - In `github-agent-runner`, `agent` (`agentrunnerd` + `pi`) runs as a persistent native sidecar with group-write access to `/home/runner/_work` (see EGR-13a). Any process that can write files can mutate them after committing or tamper with local caches/tooling.
   - **Rule:** Only an independent, agent-free verifier pulling a given SHA/tree (clean CI) may mint claims.
2. **Isolate OIDC (`id-token: write`) from untrusted PR code.**
   - Never grant `id-token: write` to the CI job that executes PR code (`just check`), because malicious PR test code runs in that job's environment and could read `$ACTIONS_ID_TOKEN_REQUEST_TOKEN` to mint a fake claim.
   - **Required split:** Run `test` **without** `id-token: write`, and run a separate `attest` job (`needs: [test]`, `if: success()`, `runs-on: ubuntu-latest`, `id-token: write`) that executes **zero PR code** and attests `${{ needs.test.outputs.tree_sha }}` (computed before PR code runs, or verified via bare fetch).
3. **Zero static private keys in runner pods.**
   - The `attest` job presents its GitHub Actions OIDC JWT to the notary (`POST /v1/claims`).
   - The notary verifies the OIDC JWT against GitHub's JWKS and an explicit allowlist (`repository`, `job_workflow_ref`, `ref`, `event_name`), countersigns the DSSE envelope with its own Ed25519 / KMS key (which never leaves the notary), and persists it.
4. **Storage is untrusted; verification is cryptographic.**
   - Every consumer verifies the DSSE signature (or Sigstore bundle) against pinned public keys / trust policy. A tampered row or cache entry fails verification and falls back to running tests.
5. **Fail-open on outage.**
   - If the proof store is unreachable or returns an invalid signature, `testproof verify` returns a clean miss and CI/review runs tests normally.

---

## 4. Pending / In-Flight Claim Locks (Single-Flight Verification)

In practice, `ci.yml` (`pull_request`) and `agent-review.yml` (`pull_request`) trigger at the same second. Without an in-flight state, the reviewer queries the store at `t=0s`, gets a miss while CI is still running `just check`, and duplicates the full test run anyway.

### Lease State Machine

Each claim key tracks a lightweight lease state:

```text
pending (lease_expires_at)  ──►  verified (DSSE envelope)
                            └──►  failed (summary / run_url)
                            └──►  expired (treated as miss)
```

- **Who can acquire a pending lease:** Only allowlisted OIDC CI workflows (`POST /v1/claims/pending`, e.g. from a tiny checkout-free `claim-start` job or pre-step with `id-token: write`). Untrusted PRs and agents can never park fake `pending` locks to DoS verification.
- **Short lease TTL:** Default `10m` (or tied to job timeout) so a crashed CI job never permanently blocks a tree.
- **How consumers react to `state: pending`:**
  - **CLI / CI (`testproof verify --wait 3m`):** Polls up to `--wait` until the lease transitions to `verified` (hit) or `failed`/expired (fail-open to running locally).
  - **Reviewer (zero wasted wall-clock):** Reviewer starts reading the diff immediately while CI is running, with a harness banner:
    > `Verification in progress (ci.yml, <run_url>): do not run just check yet — call check_claim(tree=...) via MCP before finishing if you need test confirmation.`
    By the time the reviewer finishes reading the diff (60–90s later), CI has flipped `pending` -> `verified`.
- **Backend mapping:**
  - **`http` sink (`session-hub` / `addons/test-proof`):** Single `status` column + `lease_expires_at` timestamp.
  - **`github` native:** `testproof --backend github` falls back to GitHub's Check Runs API (`GET /repos/{owner}/{repo}/commits/{ref}/check-runs`, checking `status: queued | in_progress`) for zero-infra in-flight detection.

---

## 5. Pluggable Backends & Generic Claim Contract

Because the DSSE envelope carries the trust, one CLI/helper (`testproof attest` / `testproof verify` / `testproof pending`) targets three interchangeable backends:

| Backend | Transport / Storage | Auth / Signing | Best For |
| :--- | :--- | :--- | :--- |
| **`github` (native)** | GitHub Artifact Attestations API — listing `GET /repos/{owner}/{repo}/attestations/{sha256_subject}` (digest passed as `sha256:<hex>`), mint `POST /repos/{owner}/{repo}/attestations` with a `{"bundle": …}` Sigstore bundle (mint flow not yet implemented) — plus Check Runs for in-flight status | Sigstore/Fulcio + Rekor bundle signing (`actions/attest` / `gh attestation verify`); `attestations: write` + `checks: read` GitHub token | Zero-infra standalone users (public repos & GitHub Enterprise Cloud). |
| **`http` (generic sink)** | Any service implementing `v1/claims` (e.g. `session-hub`) | GitHub OIDC JWT -> notary countersign (or pre-signed DSSE) | Multi-repo orgs already running `session-hub` + Postgres + `mcp-gateway`. |
| **`addons/test-proof`** | Standalone Go service + Helm chart in this repo (SQLite/Postgres) | Same `v1/claims` OIDC notary contract + Ed25519/KMS key | Private repos without GHEC, or standalone operators who want notary + MCP without `session-hub`. |

### Generic HTTP Contract (`v1/claims`)

Follows the same sink/bridge conventions as `session-sink`, `usage-sink`, and `egress-sink`:

- `POST /v1/claims/pending`
  - `Authorization: Bearer <github-oidc-jwt>`. Registers an in-flight lease (`state: pending`, `lease_expires_at`, `run_url`) for `(repo, git_tree, kind, command_hash, toolchain)`.
- `POST /v1/claims`
  - **Notary mode (preferred):** `Authorization: Bearer <github-oidc-jwt>`, body is `ClaimPayload`. Server validates OIDC JWT against the workflow allowlist, signs the DSSE envelope, transitions any matching `pending` lease to `verified` (or `failed` if `exit_code != 0`), and returns `{ "id": "...", "envelope": { ... } }`.
  - **Pre-signed mode (optional):** Body is already a DSSE envelope; server verifies the signature against configured trusted public keys before storing.
- `GET /v1/claims?repo=<owner/name>&git_tree=<sha>&kind=<kind>&command_hash=<hash>&toolchain=<fp>`
  - Returns matching non-expired claims and active pending leases (`{ "claims": [...], "pending": [...] }`).
- `GET /.well-known/test-proof-keys.json`
  - Publishes the notary's Ed25519 public key set (`keyid` -> pubkey) for offline verification.

### Read-Only MCP Surface

Exposed either directly by `addons/test-proof` on `/mcp` or aggregated in `session-hub` behind `mcp-gateway` (with `projectedToken`, zero secrets in runner namespaces):

- `list_verified_claims(repo, git_tree | pr_number, kind?)`
  - Resolves `pr_number` -> `tree(PR_head)` and `tree(refs/pull/N/merge)` when available, verifies signatures, and returns both verified claims and active `pending` leases (`state`, `kind`, `command`, `exit_code`, `toolchain`, `egress`, `issued_at`, `run_url`, `matches_tree`).
- `check_claim(repo, git_tree, command, toolchain?)`
  - Returns `{ "state": "verified" | "pending" | "failed" | "miss", "claim": ..., "run_url": "..." }`.

**Why MCP adds value beyond a static prompt banner:**
- **Reviewers** can check `pending` -> `verified` mid-review once CI finishes, without blocking at startup or re-running `just check`.
- **CI triage (`docs/notes/ci-triage.md`)** can check whether `main`'s tree or an earlier run of the same `git_tree` already had a verified pass.
- **Zero write surface:** The MCP server is strictly read-only; agents can never mint, lock, or revoke claims.

---

## 6. Workflow Integration Sketch

### A. Clean CI (`ci.yml`)
Keep the required `test` job always running (never skip the whole job with `if:`), gate only the expensive command step, and isolate `id-token: write` in checkout-free jobs that execute **no PR code**:

```yaml
jobs:
  test:
    permissions:
      contents: read
    outputs:
      tree_sha: ${{ steps.tree.outputs.sha }}
      proof_hit: ${{ steps.proof.outputs.hit }}
    steps:
      - uses: actions/checkout@v7
      - id: tree
        run: echo "sha=$(git rev-parse HEAD^{tree})" >> "$GITHUB_OUTPUT"
      - id: proof
        run: |
          if testproof verify --tree "${{ steps.tree.outputs.sha }}" --kind test-pass --cmd "just check"; then
            echo "hit=true" >> "$GITHUB_OUTPUT"
          else
            echo "hit=false" >> "$GITHUB_OUTPUT"
          fi
      - name: Run just check
        if: steps.proof.outputs.hit != 'true'
        run: just check

  attest:
    needs: [test]
    if: success() && needs.test.outputs.proof_hit != 'true'
    runs-on: ubuntu-latest
    permissions:
      id-token: write
      contents: read
    steps:
      - name: Attest test pass (no PR code executed)
        run: testproof attest --tree "${{ needs.test.outputs.tree_sha }}" --kind test-pass --cmd "just check"
```

*(Optionally add a tiny checkout-free `claim_start` job before `test` with `id-token: write` to acquire the `pending` lease before `test` runs.)*

### B. Reviewer (`reusable-review.yml`)
Before invoking the review agent (and live via MCP), check both `tree(PR_head)` and the PR's current `tree(refs/pull/N/merge)`:
- **`verified`:** Inject banner:
  > `Verified test proof (issuer=ci.yml, tree=<sha>, egress=blocked): just check passed (0 failures, <run_url>). Do not re-run the full suite unless reproducing a specific bug.`
- **`pending`:** Inject banner:
  > `Verification in progress (ci.yml, <run_url>): do not run just check yet — call check_claim(tree=<sha>) before finishing if you need test confirmation.`
- **Harness-change caveat:** If the PR diff modifies `justfile`, `Makefile`, `.github/workflows/**`, or test files, remind the reviewer to inspect those harness changes carefully (even an honest external CI verifier will pass if a PR edits `justfile` to skip tests).

### C. Solver (`reusable-solve-issue.yml` / `reusable-fix-pr.yml`)
With third-party attested verification in place, solver and fix prompts adopt a clean division of labor:

> *Running the full verification suite is a judgment call proportional to your diff; every push you make will be independently verified by CI.*

- **Docs / comments:** formatting or compile checks only.
- **Localized edits:** targeted package tests.
- **Shared / cross-package edits:** full `verify_command` when catching breakages before push is cheaper than a CI round-trip.

Agents optimize for fast iteration; clean CI optimizes for authoritative verification; and signed proofs ensure authoritative verification only runs once per unique `git_tree`.

---

## 7. Design Decisions & Operator Guardrails

1. **v1 Scope (Solver vs. CI):** Clean CI (`test` -> `attest`) is the sole attester in v1; solvers use diff-scaled judgment calls and do not self-attest. Two-tier `agent-observed` claims or a remote clean verifier pod are explicitly deferred unless telemetry later shows solver-vs-CI duplication is still a meaningful bottleneck.
2. **PR Head vs. Merge Tree:** `ci.yml` (`pull_request`) tests `refs/pull/N/merge` (`tree(merge)`) while `reusable-review.yml` checks out `PR_head` (`tree(PR_head)`). Reviewer/MCP lookups should match either `tree(PR_head)` or the PR's current `tree(merge)` (labeled with its scope). Post-merge `main` CI can opt out of `verify` if operators prefer mandatory post-merge re-verification.
3. **Toolchain Fingerprint & TTL:** Default TTL of 6–24h (operator-configurable) paired with an optional `--toolchain` fingerprint (`container@sha256:...` for containerized runners, or `hash(go/python/helm versions + GOOS/GOARCH)` on `ubuntu-latest`).
4. **Deterministic vs. External Checks:** Tag claims with `egress: blocked | allowed`. Only `egress=blocked` deterministic checks should skip CI steps; `egress=allowed` checks (e.g. `govulncheck`) can still emit short-TTL claims for MCP visibility without skipping CI.
5. **Required Status Checks (Operator Warning):** Always run `testproof verify` as a **step inside** the required CI job rather than skipping the job itself via job-level `if:`, and support `TESTPROOF_BYPASS=1` / `workflow_dispatch` override to force a fresh run.
6. **Flaky Tests:** Intentionally out of scope for `test-proof` beyond short TTLs and manual bypass. Flake detection and trend tracking belong in `ci-triage` (`docs/notes/ci-triage.md`) and scheduled multi-run flake-finder jobs.
7. **Self-Weakening Harness PRs:** The file writer can never forge an external verifier's output, but a PR can edit `justfile` to run fewer tests so an honest verifier still passes. Qualifying the reviewer banner whenever build/CI/test-harness files are in the diff closes that gap cleanly.
8. **Pluggable Backends:** Keep `testproof` backend-pluggable (`--backend github|http`) with a small verifier abstraction (Sigstore bundle verification for `github`, Ed25519 DSSE verification against `/.well-known/test-proof-keys.json` for `http`).
