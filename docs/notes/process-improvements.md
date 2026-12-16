# Process & Autonomy Improvements (Backlog Note)

**Status:** Exploratory / parked (prioritized after core security boundaries — `EGR-15b` / `EGR-14b` — land: *safely working > safely working well autonomously*).

This note captures rough ideas for making autonomous `solve` / `fix` / `review` runs more flexible, debuggable, and resilient when an agent struggles on a hard issue or PR — without requiring repo commits or loosening security boundaries.

---

## 1. Surface Failure Reasons in the `Agent Status` Table

**Problem:** Today, failed runs post generic rows like `Solve run failed (result=failure)` in the `Agent Status` comment table. Operators have to click into each Actions run to tell whether the agent hit `maxTurns`, hit `maxDuration`, tripped a safety guardrail (`BLOCKED`), or died on a build/tooling error — which makes it unclear whether to extend the budget, resume from WIP, or switch models.

**Idea:**
- Emit a structured termination reason from `agentrunnerd` / `action/action.yml` (e.g. `max_turns (40/40)`, `max_duration (15m)`, `stalled (<reason>)`, `blocked (<guardrail>)`, `error`) and include it in the `Agent Status` table's `Details` column alongside the run link.

---

## 2. Flexible, Bounded Per-Run Budgets (`maxTurns` / `maxDuration`)

**Problem:** Run limits are currently split across two static ceilings:
- GitHub Actions job `timeout-minutes` on `reusable-{solve-issue,fix-pr,review}.yml` (hardcoded in caller workflows).
- In-pod `spec.agent.limits.maxTurns` and `spec.agent.limits.maxDuration` baked into the deployment's `config.json` (`pkg/review/types.go` `Request` has no per-run budget overrides).

**Idea (mirrors the existing `model` + `allowedModels` pattern):**
- Add optional **ceiling** fields on `AgenticRunnerDeployment` (`spec.agent.limits.maxTurnsCeiling`, `spec.agent.limits.maxDurationCeiling`), defaulting to `maxTurns` / `maxDuration` when unset so existing deployments cannot escalate unexpectedly.
- Add optional `maxTurns` and `maxDuration` fields to `review.Request`, `action/action.yml`, and `reusable-*.yml` inputs.
- Enforce `requested <= ceiling` fail-closed inside `agentrunnerd`.
- Add a lightweight `plan` step/job in reusable workflows when needed so the Actions job's `timeout-minutes` can scale with the requested `maxDuration`.

---

## 3. No-Commit, Audited Ways to Extend Time or Override Settings

**Problem:** Adjusting budgets or retrying with a different model shouldn't require editing `.github/workflows/*.yml` or `AgenticRunnerDeployment` manifests.

**Idea:** Use GitHub timeline events (comments and labels — immutable, no-commit, fully audited in the issue/PR thread, Actions logs, and `sessionSink`):
- **Extend the existing `/solve` / `/fix` / `/review` comment directive grammar** (parsed in `actions/workflow-helper`'s `hydrate-issue` / `hydrate-pr`, gated by the existing owner/collaborator check):
  - `/solve resume <run-id> --max-turns 80 --max-duration 30m`
  - `/solve --model <stronger-model> --max-duration 30m`
  - `/fix --model <stronger-model> --fresh` (reset from `origin/<base>` instead of stacking onto a stuck branch)
- **Label presets** (e.g. `agent:extended` / `agent:deep`): map a label to higher `timeout-minutes` + `max-turns` + `max-duration` (still clamped by the CRD ceiling), audited via the GitHub label event.

---

## 4. Stronger-Model Fallback & "Fresh Eyes" Escalation

**Shipped (PRs #402–#404, issue #399):** `reusable-fix-pr.yml` now supports an opt-in cap-reached advisory escalation stage (`escalation-rounds`, `escalation-runner`, `escalation-review-model`, `escalation-fix-model`) backed by `hydrate-pr-fix` lifetime budget accounting and the fail-closed `escalation-directive` artifact helper. `spec.agent.allowedModels`, `review.Request.Model`, and `inputs.model` on `reusable-{solve-issue,fix-pr,review}.yml` are also wired end-to-end.

**Remaining optional follow-ups:**
1. **Manual audited override:** `/solve --model <stronger-model>`, `/fix --model <stronger-model>`, or `/review --model <stronger-model>` via the comment directive parser above (validated against `spec.agent.allowedModels`).
   - Calling `/solve --model <stronger-model>` without `resume <run-id>` gives a true "new look" on a clean branch rather than anchoring on a stuck WIP patch.
2. **Solve-side / early-trigger escalation:** Optional early-trigger heuristics (before `max-iterations`) or stronger-model fallback on `reusable-solve-issue.yml` once escalation hit-rate data is collected.

---

## 5. Progress / Stall Watchdog (Unlocking Generous Ceilings Safely)

**Problem:** Static ceilings (`maxTurns`, `maxDuration`) are a poor proxy for progress. A productive agent refactoring a large feature may legitimately need 25–30 minutes, while a stuck agent looping on the same failing test or command is visibly doomed by minute 3–5. High ceilings only feel safe if non-progressing runs fail fast.

**Advantage:** `agentrunnerd` (`pkg/review/runner.go`) already observes every `pi` RPC event live (`turn_start`, `tool_execution_start`, `tool_execution_end`, `agent_end`), and `sessionSink` / telemetry already captures run transcripts.

**Two-layer watchdog design:**
1. **Deterministic stall detectors in `agentrunnerd` (zero extra tokens, zero latency):**
   - **Tool-call loop detection:** same tool + normalized arguments (or same failing shell command / exit code) repeated `K` times with no intervening file edit.
   - **Zero-diff / oscillating-diff window:** `N` turns elapsed with no net `git diff` progress, or worktree tree-hash oscillating back to a previously seen state.
   - **Action on stall:** inject one steering nudge first (e.g. *"you have repeated the same failure K times — step back, reconsider, or stop and report BLOCKED"*). If the agent still doesn't break out within `M` turns, terminate early with `stalled: <reason>` so the run doesn't burn the rest of the wall-clock budget (and can optionally trigger a stronger-model retry).
2. **Lightweight telemetry / LLM judge (optional, later):**
   - Only triggered when a run crosses a soft threshold (e.g. `>10m` or `>40` turns with low diff velocity): feed a compact summary of recent tool calls + diff stat to a fast/cheap model returning `{continue | steer | abort_and_escalate}`.
   - Could live either in `agentrunnerd` (in-run) or in an external observer watching `sessionSink` / live telemetry.
