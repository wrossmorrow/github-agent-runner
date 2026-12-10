# Design Notes: Remote Automerge Policy (`remote`)

> Status: **Exploratory notes** (not implemented yet).

## Motivation

Today `.github/automerge-policy.json` is a static JSON file committed on each repository's `default_branch` and evaluated by `actions/workflow-helper/automerge_policy.py`. As more repositories adopt `agentrunner` alongside central services like `session-hub`, a remote policy extension would enable:

- **Org-wide kill switch / incident freeze:** flip `dryRun: true` or add a `blockedPaths` entry across many repositories immediately without opening N PRs.
- **Centralized multi-repo tuning:** manage file/line budgets or repo tiers from one service instead of hand-editing JSON in every repo.
- **Contextual merge rules:** allow decisions based on PR/branch/time-of-day/release-freeze context without duplicating logic across workflows.

## Proposed `.github/automerge-policy.json` Extension

Pure local JSON remains the default (zero network calls). A repository may optionally add a `"remote"` block (read **only** from `default_branch`, never from the PR head branch):

```json
{
  "dryRun": false,
  "requireAgentAudit": true,
  "allowedBranchPrefixes": ["bot/"],
  "optInLabel": "automerge",
  "blockLabels": ["needs-human", "do-not-merge", "skip-automerge"],
  "maxChangedFiles": 10,
  "maxChangedLines": 500,
  "blockedPaths": [".github/**", "action/**", "actions/**"],
  "remote": {
    "url": "https://policy.example.com/v1/automerge-policy",
    "mode": "tighten"
  }
}
```

- **`remote.url`:** HTTPS-only endpoint (HTTP rejected unless explicitly allowed for local testing).
- **`remote.mode`:** `"tighten"` (default) or `"replace"`.

## Monotonic Tightening vs. Replace (SDLC Compliance)

To preserve strict SDLC auditability where plaintext policy in version control defines the baseline:

### `mode: "tighten"` (default)

The git-committed `.github/automerge-policy.json` remains the **auditable floor**. The remote response can only make the effective policy *stricter*:

- `dryRun`: `local.dryRun or remote.dryRun` (remote can force dry-run, never turn it off).
- `requireAgentAudit`: `local.requireAgentAudit or remote.requireAgentAudit` (remote can require audit, never disable it).
- `maxChangedFiles` / `maxChangedLines`: `min(local, remote)` when specified by remote.
- `blockedPaths` / `blockLabels`: union of local and remote lists.
- `allowedBranchPrefixes`: intersection of local and remote lists when specified by remote.
- `denyReason`: optional string returned by remote that immediately declines eligibility (e.g., `"release freeze active"`).

Under `tighten`, even a compromised policy endpoint cannot weaken the rules committed in git.

### `mode: "replace"` (explicit opt-in)

The remote response supplies the full policy JSON, overriding local policy fields. Even in `replace` mode:

- The resolved JSON must still validate against `POLICY_SCHEMA` (unknown keys ignored or rejected per schema policy).
- Hard-coded invariants in `automerge_policy.py` and `automerge_merge.py` still apply unconditionally (open non-draft PR, same-repo head, `base == default_branch`, clean mergeable state, current-HEAD approval from non-author, zero unresolved human review threads).

## Fail-Closed Semantics

- Any timeout, DNS/TLS error, non-2xx HTTP status, or malformed JSON response from `remote.url` **must fail closed** (`eligible: false` with a clear `reason`), never falling back to merging when the policy service is unreachable.
- `automerge_merge.py` continues to re-verify PR state, HEAD SHA, approval, and unresolved `reviewThreads` right before merge.

## Auditability Trail

To answer *"which exact policy approved PR #N?"* for SDLC compliance:

- The remote response may include an optional `policyVersion` identifier (e.g. commit SHA, revision ID, or timestamp).
- `automerge_policy.py` computes a deterministic SHA-256 digest of the resolved effective policy JSON and records both in `$GITHUB_STEP_SUMMARY` and the sticky status comment's `automerge` details (e.g. `policy=remote@v42 (sha256:...)`).

## Request / Response Contract (`POST`)

Sending context via `POST` keeps all deterministic GitHub checks inside `automerge_policy.py` while letting the endpoint apply contextual rules:

**Request (`POST remote.url`):**

```json
{
  "repo": "owner/name",
  "pr_number": 123,
  "head_sha": "abc123...",
  "head_ref": "bot/issue-120",
  "base_ref": "main",
  "labels": ["automerge"],
  "changed_files": 3,
  "changed_lines": 84
}
```

**Response (`200 OK`):** standard `.github/automerge-policy.json` fields (partial allowed under `tighten`) plus optional:

```json
{
  "policyVersion": "2026-12-02T15:00:00Z",
  "denyReason": "",
  "dryRun": false,
  "maxChangedFiles": 10
}
```

## Networking & Auth Considerations

- `reusable-automerge.yml`'s `policy` job currently runs on GitHub-hosted `ubuntu-latest`.
- Therefore `remote.url` must either:
  1. Be reachable over HTTPS from `ubuntu-latest` (using an optional secret like `AUTOMERGE_POLICY_TOKEN` passed as `Authorization: Bearer ...` and/or HMAC signature), **or**
  2. Support an optional `policy-runner` input on `reusable-automerge.yml` so cluster-internal endpoints (such as an in-cluster `session-hub` service without public ingress) can be queried from a self-hosted runner.

## Open Questions

1. Is `mode: "tighten"` sufficient for all target use cases, or is `mode: "replace"` needed for centralized org-wide policy management?
2. Should `reusable-automerge.yml` add an optional `policy-runner` input for cluster-internal `session-hub` endpoints, or should policy endpoints always sit behind authenticated HTTPS?
3. How should `agentrunner-doctor` validate `remote` (e.g. syntax + HTTPS check in `--skip-k8s`, optional health check, and warning when `mode: "replace"` is enabled)?
4. Should `test_reusable_workflows_docs.py`'s `POLICY_SCHEMA` allow `"remote"` as an optional `dict` key once implemented?
