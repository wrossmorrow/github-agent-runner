# CI Failure Triage & Flake Handling (`reusable-ci-triage.yml`)

> **Status:** Design note / pre-implementation sketch. Not yet implemented.

## 1. Problem

In an autonomous PR loop, a CI failure on an open (often already `APPROVE`d) bot PR stalls the pipeline until a human opens the failed job logs and makes one of two calls:

1. **Related regression:** the PR's changes broke a test, lint, or build — it needs a `/fix` round.
2. **Unrelated flake / infra failure:** a pre-existing flaky test (e.g. a concurrent-test timing race in an untouched package) or transient runner/network hiccup failed — the PR only needs a rerun of failed jobs, and the flaky test itself should be tracked (and eventually fixed) as a separate issue.

Today, neither path is automated: real CI regressions on an already-approved PR don't wake `agent-fix-pr.yml` (which only listens to reviews and `/fix` comments), and unrelated flakes sit dead in the water until a human clicks **Re-run failed jobs**.

---

## 2. Architecture & Trust Boundaries

The design reuses the exact same trust boundaries and primitives already established by `reusable-fix-pr.yml`'s escalation stage (`#399` / `#402–#404`) and `reusable-security-audit.yml` (`upsert-issue`):

```text
CI workflow_run (completed, conclusion=failure)
  └─► hydrate-ci-triage (ubuntu-latest / runner)
        - Filters to open, non-draft bot/* or agent-autoloop PRs (skips needs-human / do-not-merge)
        - Checks per-(pr, head_sha) rerun budget from sticky status rows
        - Fetches PR diff stat + failed job log tails (bounded per job)
  └─► evaluate (read-only review runner, output: stdout)
        - Zero write permissions; emits strict JSON verdict in summary
        - Validated fail-closed by workflow-helper (mode: ci-triage-verdict)
        - Uploaded as a run-scoped workflow artifact (never read from PR comments)
  └─► act (ubuntu-latest, deterministic — never LLM-mutated)
        - Downloads & re-validates verdict artifact
        - Dispatches one deterministic outcome (fix / rerun + flake issue / needs-human)
        - Appends a single sticky status row (stage: ci-triage)
```

**Security invariants:**
- **No new write identity:** the evaluator runs on the existing read-only review runner (`contents: read`, `pull-requests: read`, `persist-credentials: false`).
- **Tamper-proof transport:** the structured verdict travels exclusively as a run-scoped workflow artifact, validated fail-closed on both write and re-read (same pattern as `escalation_directive.py`).
- **Bounded, untrusted log handling:** failed CI logs are untrusted text (can contain arbitrary test output or prompt-injection attempts); tail-cap each failed job (e.g. last 200 lines / 32 KiB total) and frame them explicitly as untrusted log data in the evaluator prompt.

---

## 3. Verdict Schema & Classification Rules

The evaluator emits a single raw JSON object (no markdown fences, no unknown keys, strict size/count bounds):

```json
{
  "classification": "related" | "flake" | "infra" | "uncertain",
  "confidence": "high" | "medium" | "low",
  "failed_jobs": ["Go checks"],
  "failed_tests": ["cmd/gocacheprog::TestLocalOnlyRoundTripAndEmptyBody"],
  "rationale": "Concise explanation grounded in the diff and failed log excerpt.",
  "flake_issue": {
    "title": "Fix flaky TestLocalOnlyRoundTripAndEmptyBody in cmd/gocacheprog",
    "summary": "Observed failure signature, suspected cause, and affected file/line."
  }
}
```

**Classification guidance:**
- **`related`:** failure is in a package/file modified by the PR, **or** in a package that transitively imports a modified package (unless the failure signature is unmistakably an unrelated timing/network/infra error).
- **`flake`:** failure is in an untouched, non-dependent test with a clear non-deterministic signature (race/timing/port/order/network flake).
- **`infra`:** runner/platform error unrelated to repository code (registry 502, GitHub API 5xx, apt/Go proxy transient outage, runner lost communication).
- **`uncertain`:** ambiguous root cause, truncated/missing logs, or mixed related + unrelated failures (fail closed — never silently rerun a possible regression).

---

## 4. Deterministic Action Matrix (`act` job)

| Classification | Confidence | Action | Sticky Row (`stage: ci-triage`) |
| :--- | :--- | :--- | :--- |
| `related` | any | Post a `REQUEST_CHANGES` review (or `/fix` trigger) carrying the failed job/test excerpt and rationale so `agent-fix-pr.yml` wakes under its normal `max-iterations` and kill-breaker guardrails. | `ci-triage \| requested-fix \| CI failure related to PR (<tests>)` |
| `flake` | `high` *(and rerun budget remains)* | 1. Rerun failed jobs (`gh run rerun <run_id> --failed`).<br>2. Upsert a rolling flake issue per failed test via `upsert-issue` (keyed by `<!-- agentrunner:flake:<test-id> -->`, appending the PR/run link instead of creating duplicates).<br>3. Post a short note on the PR linking the flake issue (optional, or sticky row only). | `ci-triage \| rerun \| Unrelated flake (<tests>); rerunning failed jobs (#<issue>)` |
| `infra` | `high` *(and rerun budget remains)* | Rerun failed jobs (`gh run rerun <run_id> --failed`); no flake issue filed. | `ci-triage \| rerun \| Transient infra failure (<jobs>); rerunning failed jobs` |
| `flake` / `infra` | `medium` / `low`, or rerun budget exhausted | Do **not** rerun; add `needs-human`. | `ci-triage \| exhausted \| Rerun cap reached or low-confidence flake; added needs-human` |
| `uncertain` or invalid verdict | any | Fail closed; add `needs-human`. | `ci-triage \| failed \| Could not classify CI failure; added needs-human` |

---

## 5. Loop Safety & Guardrails

1. **Per-`(pr, head_sha)` rerun cap:** `max-flake-reruns` (default `"1"`, max `"2"`), counted from sticky status rows (`stage == "ci-triage"` and `outcome == "rerun"` for the current short SHA). Requires `status-comments: true` — fail closed (skip auto-rerun) when `status-comments: false`, mirroring the escalation stage.
2. **Deduplicated rolling flake issues:** reuse `workflow-helper`'s `upsert-issue` mode with a deterministic marker (`<!-- agentrunner:flake:<normalized-test-id> -->`, e.g. `cmd/gocacheprog::TestLocalOnlyRoundTripAndEmptyBody`) and a `flaky-test` label. Repeated flakes append a timestamped occurrence row (PR + workflow run URL) to the existing open issue rather than spamming duplicate issues.
3. **Cap on `related` fix triggers:** `agent-fix-pr.yml` already enforces `max-iterations` and `max-consecutive-failures`; `ci-triage` should also skip PRs that already carry `needs-human` or `do-not-merge`.
4. **Automerge wakeup after a successful rerun:**
   - If native GitHub auto-merge was already enabled on the PR before CI failed, the PR merges automatically as soon as the rerun turns `CI Gate` green.
   - If `agent-automerge.yml` had not yet run (or previously declined because checks were failing), `agent-automerge.yml` can optionally listen on `workflow_run` (CI `completed` with `conclusion == 'success'`) to re-check approved PRs after a flake rerun passes.
5. **Permissions:** `gh run rerun <run_id> --failed` requires `actions: write` on the isolated `act` (`ubuntu-latest`) job only — never on the evaluator runner job. Filing/updating flake issues requires `issues: write` on `act`. Posting a `REQUEST_CHANGES` review (if used to wake `agent-fix-pr.yml`) must come from an identity admitted by `agent-fix-pr.yml` (e.g. `review-bot` App token or `SESSION_HUB_BOT`, since `GITHUB_TOKEN` reviews do not trigger downstream workflows).

---

## 6. Existing Hooks & Suggested Implementation Split

**Reuses existing plumbing:**
- `actions/workflow-helper/escalation_directive.py` — template for fail-closed JSON verdict parsing/validation and artifact hand-off.
- `actions/workflow-helper/upsert_issue.py` — rolling issue create/update/dedupe by HTML comment marker.
- `actions/workflow-helper/status_comment.py` — sticky `<!-- agentrunner:status -->` timeline accounting.
- `reusable-review.yml` / `reusable-fix-pr.yml` — read-only `output: stdout` invocation pattern.

**Suggested split:**
1. **`workflow-helper` (`ci-triage` hydration + verdict validator):** log-tail extraction, per-SHA rerun budget accounting from sticky rows, fail-closed `ci-triage-verdict` parser/validator, and flake-issue upsert payload builder + unit tests.
2. **`.github/workflows/reusable-ci-triage.yml` + thin caller (`agent-ci-triage.yml`):** maintainer workflow wiring (`workflow_run` trigger, `evaluate` → `act` jobs, `actions: write` isolated to `act`).
3. **Docs (`REUSABLE_WORKFLOWS.md`, `ONBOARDING.md`, `site/guide/autonomous-loop.md`) & opt-in rollout.**

---

## 7. Open Questions to Lock In Before Implementation

1. **Trigger scope:** Fire only when the PR already has a current-HEAD `APPROVE` review, or on *any* failing CI run for an open `bot/*` PR (so even unreviewed PRs self-heal CI failures faster)? Firing on any open `bot/*` PR catches build/test breaks immediately after `/solve`, while gating on `APPROVE` keeps token spend strictly to merge-blocked PRs.
2. **Waking `agent-fix-pr.yml` on `related`:** Post a `/fix` comment using `SESSION_HUB_BOT` / `review-bot` App token, or trigger `agent-fix-pr.yml` directly via `workflow_dispatch`? `workflow_dispatch` avoids comment noise on the PR, whereas a `REQUEST_CHANGES` review keeps the failure rationale visible in the PR review timeline.
3. **Auto-solving flake issues:** Start with `upsert-issue` filing `flaky-test` issues for human review (or optional manual `/solve`), rather than auto-dispatching `/solve` on every flake right away.
