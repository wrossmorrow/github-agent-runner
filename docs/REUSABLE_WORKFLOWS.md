# Reusable Agent Workflows

The autonomous loop is composed from seven reusable workflows in
[`.github/workflows/`](../.github/workflows/) — no inline scripts are copied into
caller repositories:

| Workflow | Purpose |
| :--- | :--- |
| [`reusable-review.yml`](../.github/workflows/reusable-review.yml) | Read-only PR review on an ARC review runner |
| [`reusable-solve-issue.yml`](../.github/workflows/reusable-solve-issue.yml) | Implement an issue, push a branch, open a PR |
| [`reusable-fix-pr.yml`](../.github/workflows/reusable-fix-pr.yml) | Update a PR in response to review feedback or rebase conflicts |
| [`reusable-automerge.yml`](../.github/workflows/reusable-automerge.yml) | Policy-gated, agent-audited automerge |
| [`reusable-sync-prs.yml`](../.github/workflows/reusable-sync-prs.yml) | Sync `behind` PRs server-side and resolve `dirty` PR conflicts |
| [`reusable-security-audit.yml`](../.github/workflows/reusable-security-audit.yml) | Scheduled read-only security/CVE audit with a rolling tracking issue |
| [`reusable-chain-issues.yml`](../.github/workflows/reusable-chain-issues.yml) | Automatically claim and solve queued dependent issues when upstream blockers close |

Callers own trigger gating (a `/solve` comment, an approved review, etc.); the
reusable workflows own hydration, checkout, the agent run, and publishing. The
canonical callers are [`agent-review.yml`](../.github/workflows/agent-review.yml),
[`agent-solve-issue.yml`](../.github/workflows/agent-solve-issue.yml),
[`agent-fix-pr.yml`](../.github/workflows/agent-fix-pr.yml),
[`agent-automerge.yml`](../.github/workflows/agent-automerge.yml),
[`agent-sync-prs.yml`](../.github/workflows/agent-sync-prs.yml),
[`agent-security-audit.yml`](../.github/workflows/agent-security-audit.yml), and
[`agent-chain-issues.yml`](../.github/workflows/agent-chain-issues.yml).

**Writer run-status contract:** the write-branch workflows (`reusable-solve-issue.yml`,
`reusable-fix-pr.yml`, `reusable-sync-prs.yml` conflict-fix, `reusable-chain-issues.yml`
solve) consume the composite action's `status` output instead of `verdict` (which
stays empty for write runs). `agentrunnerd` stamps one of:

- `COMPLETED` — edits made, local validation passed, and the push succeeded; exit 0.
- `NOOP` — nothing to do (the change is already in place); a success like
  `COMPLETED` (exit 0) that skips the commit/PR churn.
- `BLOCKED` / `FAILED` — guardrail, base-ref validation, or push failure
  (fail-closed); the action step exits non-zero.

Reviewer workflows (`reusable-review.yml`, `reusable-security-audit.yml`, the
automerge audit) keep the `verdict` output (`APPROVE` | `COMMENT` |
`REQUEST_CHANGES`) and an empty `status`.

## Calling a reusable workflow

```yaml
jobs:
  review:
    uses: wrossmorrow/github-agent-runner/.github/workflows/reusable-review.yml@main
    with:
      runner: github-agent-runner-review
      instructions: Review the PR diff against ${{ github.base_ref }}.
```

- Always use the full path (`<owner>/<repo>/.github/workflows/<file>@<ref>`).
- `<ref>` can be `@main` (tracks `main`), `@v0` (floating major release), or an
  immutable `@vX.Y.Z` tag / full commit SHA cut via `just release` (which also
  pins the underlying action and workflow-helper refs to `@vX.Y.Z`; see
  [Pinning & releases](#pinning--releases) below).
- The caller must grant at least the permissions the reusable workflow requests
  (GitHub intersects the two). Secrets are passed explicitly, not inherited.

## Required repository variables & secrets

| Name | Kind | Required | Used by | Purpose |
| :--- | :--- | :---: | :--- | :--- |
| `AGENT_REVIEW_BOT_LOGIN` | variable | Optional | review (optional) / fix-pr / automerge callers | Pinned review-bot login (e.g. `review-bot[bot]`). When set, only reviews by that bot trigger the loop, and thread-resolution steps know which bot threads may be resolved; empty disables bot-only gating. |
| `MERGE_BOT_APP_ID` | variable | Optional | automerge / sync-prs callers | GitHub App ID of the merge bot. Set it together with the secret below. |
| `MERGE_BOT_PRIVATE_KEY` | secret | Only when `MERGE_BOT_APP_ID` is set | automerge / sync-prs callers | PEM private key of the merge-bot GitHub App, used by `actions/create-github-app-token` inside the workflow. |

The repo's `agent-*` callers read these as `${{ vars.AGENT_REVIEW_BOT_LOGIN }}`,
`${{ vars.MERGE_BOT_APP_ID }}` and `${{ secrets.MERGE_BOT_PRIVATE_KEY }}` and pass
them through to the reusable workflows.

## 1. Reusable Agent Review (`reusable-review.yml`)

Read-only PR review; skips the agent run when the commit message contains
`[skip (agent-)?review]`.

| Input | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `runner` / `instructions` | yes | — | ARC review scale-set label / review instructions |
| `output` | no | `suggest` | `suggest` \| `pr-review` \| `comment` \| `stdout` |
| `fail-on` | no | `error` | `none` \| `warning` \| `error` |
| `model` | no | `""` | Per-run model override (must match `spec.agent.allowedModels`) |
| `timeout-minutes` | no | `60` | Job timeout in minutes (outer safety net; prefer `spec.agent.limits.maxDuration` on the CRD) |
| `pr-number` | no | `""` | Pull request number override (defaults to event PR number) |
| `status-comments` | no | `true` | Post/update sticky `<!-- agentrunner:status -->` timeline comment on PR |
| `session-hub-url` | no | `""` | Optional Session Hub base URL for clickable `[Session]` links |
| `testproof-backend` | no | `""` | Optional `test-proof` backend to query before review (`http` \| `github`; empty disables) |
| `testproof-server` | no | `""` | `v1/claims` service URL when `testproof-backend` is `http` (falls back to `TESTPROOF_SERVER`) |
| `testproof-cmd` | no | `just check` | Verification command hashed for `test-proof` lookup |
| `testproof-kind` | no | `test-pass` | Claim kind for `test-proof` lookup |
| `testproof-toolchain` | no | `""` | Optional toolchain fingerprint for `test-proof` lookup (must match the fingerprint attested by CI, e.g. `go1.26.10/linux-amd64`) |
| `testproof-wait` | no | `"0"` | Optional pending-lease wait duration before review starts (e.g. `30s`) |
| `evaluate-runnable` | no | `false` | Run `workflow-helper` (`evaluation-gate` mode) before downstream jobs so callers can drop duplicated YAML `if:` guards |

Secrets: none. Permissions: `contents: read`, `pull-requests: write` (`review` runner job stays `contents: read`; `ubuntu-latest` status jobs hold `pull-requests: write`).

Outputs: `verdict`, `findings`, `session-id`, and `pending-resolved-thread-ids` (compact JSON array of allowlisted prior bot thread IDs the reviewer confirmed resolved that could not be resolved in-pod).

```yaml
jobs:
  review:
    uses: wrossmorrow/github-agent-runner/.github/workflows/reusable-review.yml@main
    with:
      runner: github-agent-runner-review
      instructions: Review the diff against ${{ github.base_ref }}.
```

### Optional: Resolving addressed bot review threads

GitHub's `resolveReviewThread` GraphQL mutation requires `contents: write` alongside `pull-requests: write`. Rather than widening `reusable-review.yml` or the read-only `review-bot` App, callers can keep `review` strictly `contents: read` and add an isolated, checkout-free `ubuntu-latest` follow-up job with per-job downscoped permissions:

```yaml
permissions: {}

jobs:
  review:
    permissions:
      contents: read
      pull-requests: write
    uses: wrossmorrow/github-agent-runner/.github/workflows/reusable-review.yml@main
    with:
      runner: github-agent-runner-review
      instructions: Review the diff against ${{ github.base_ref }}.

  resolve_threads:
    needs: review
    if: >-
      ${{
        always() &&
        !cancelled() &&
        (needs.review.result == 'success' || needs.review.result == 'failure') &&
        vars.AGENT_REVIEW_BOT_LOGIN != '' &&
        needs.review.outputs.pending-resolved-thread-ids != '' &&
        needs.review.outputs.pending-resolved-thread-ids != '[]'
      }}
    runs-on: ubuntu-latest
    timeout-minutes: 5
    permissions:
      contents: write
      pull-requests: write
    steps:
      - uses: wrossmorrow/github-agent-runner/actions/workflow-helper@main
        with:
          mode: resolve-threads
          repo: ${{ github.repository }}
          token: ${{ github.token }}
          pr-number: ${{ github.event.pull_request.number }}
          bot-login: ${{ vars.AGENT_REVIEW_BOT_LOGIN }}
          thread-ids: ${{ needs.review.outputs.pending-resolved-thread-ids }}
```

`resolve-threads` is fail-open and re-verifies server-side via GraphQL that every thread ID is unresolved, belongs to the PR, and was opened by `AGENT_REVIEW_BOT_LOGIN` before mutating.

## 2. Reusable Agent Solve Issue (`reusable-solve-issue.yml`)

Implements an issue on the author runner, pushes a branch (`bot/issue-<number>`
or `target-branch`), and opens a PR via the composite action. Trigger gating is
the caller's responsibility (e.g. `/solve` comment from a trusted author).

| Input | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `runner` / `issue-number` / `event-name` | yes | — | Author scale-set label / issue number / `workflow_dispatch` \| `issue_comment` |
| `target-branch` | no | `""` | Branch override (defaults to `bot/issue-<issue-number>`) |
| `extra-instructions` / `comment-body` | no | `""` | Extra guidance / triggering comment body |
| `verify-command` | no | `just check` | Validation command the agent runs before finishing |
| `model` | no | `""` | Per-run model override |
| `timeout-minutes` | no | `60` | Job timeout in minutes (outer safety net; prefer `spec.agent.limits.maxDuration` on the CRD) |
| `status-comments` | no | `true` | Post/update sticky `<!-- agentrunner:status -->` timeline comment on issue |
| `session-hub-url` | no | `""` | Optional Session Hub base URL for clickable `[Session]` links |
| `resume-run-id` | no | `""` | Optional workflow run ID whose WIP patch artifact to restore before solving |
| `max-consecutive-failures` | no | `"2"` | Consecutive timeout/max-turns kills before the circuit breaker skips and adds `needs-human` (`"0"` disables) |
| `force` | no | `false` | Bypass the consecutive-kill circuit breaker for this dispatch without resetting the streak |
| `evaluate-runnable` | no | `false` | Run `workflow-helper` (`evaluation-gate` mode) before downstream jobs so callers can drop duplicated YAML `if:` guards |
| `session-hub-bot` | no | `""` | Optional Session Hub bot login trusted for `/solve` comments when `evaluate-runnable` is `true` (e.g. `vars.SESSION_HUB_BOT`) |

Secrets: none. Permissions: `contents: read`, `issues: write`, `actions: read` (`solve` runner job holds `contents: read`, `issues: read`, `actions: read`; `ubuntu-latest` status jobs hold `issues: write`).

```yaml
jobs:
  solve:
    uses: wrossmorrow/github-agent-runner/.github/workflows/reusable-solve-issue.yml@main
    with:
      runner: github-agent-runner-author
      issue-number: ${{ inputs.issue_number || github.event.issue.number }}
      event-name: ${{ github.event_name }}
      comment-body: ${{ github.event.comment.body }}
```

If the agent step fails or times out with uncommitted changes in the workspace, `solve` captures `wip.patch` + `manifest.json` (`save-dirty-workdir`, fail-open, 5 MiB cap) and uploads it as a 7-day Actions artifact (`agent-wip-issue-<issue>-<run_id>-<attempt>`), linked as `[WIP patch]` in the sticky status comment's `failed` row.

Before `wip.patch` is written, its body is scanned for known credential patterns (`ghs_`/`ghp_`, `github_pat_`, `AKIA`-style AWS keys) and any configured token values, and matches are replaced with `[REDACTED:<kind>]` markers. Configured tokens are operator opt-in: no reusable workflow in this repo sets the env var, so a consuming workflow that wants them redacted must add a step-level `env:` with `AGENTRUNNER_REDACT_TOKENS` (newline/semicolon/comma separated, each entry a bare token value or `name=value`) to its `save-dirty-workdir` helper step. If redaction rewrites context/removed lines, `manifest.json` sets `redacted_non_addition_lines: true` (see "Resuming a failed run" below).

The solve run reports `status` (see the writer run-status contract above): `COMPLETED` when the branch is pushed and the PR opened, `NOOP` when the issue is already fully implemented (success, no PR churn), or `BLOCKED`/`FAILED` with a non-zero exit when guardrails or the push fail.

### Resuming a failed run

Comment triggers support `/solve resume [run-id] [extra guidance]` (and `workflow_dispatch` supports `resume-run-id`). When present, hydration lists the repo's WIP artifacts (paginated, `agent-wip-issue-<issue>-*`, non-expired), pins the match to the given run id when provided, downloads and applies `wip.patch` fail-open via `actions/download-artifact` + `git apply`, and passes `allow-dirty: "true"` to the agent step. `actions: read` is required for artifact discovery and download (403 fails open with a warning and falls back to clean-slate).

Manual recovery for redaction-damaged patches: when credential redaction rewrote context/removed lines (`manifest.json` has `redacted_non_addition_lines: true`), a clean `git apply` cannot succeed and resume falls back to clean-slate. Recover by hand instead: download the artifact, check out the `base_ref`/`head_sha` recorded in `manifest.json`, and apply with `git apply --reject wip.patch`, then resolve the `.rej` files (each holds one rejected hunk, with the redacted context visible) and commit the result.

## 3. Reusable Agent Fix PR (`reusable-fix-pr.yml`)

Updates an existing PR in response to feedback (changes requested / comments).
Hydrates the prompt, caps autonomous fix rounds per PR, skips non-matching or
closed/fork PRs; checkout runs against the PR head ref. In `review` mode,
hydration also checks base-branch freshness via the REST Compare API
(`behind_by`): when the PR is behind `origin/<base_ref>` or `mergeable_state`
is `dirty`, it emits `force_with_lease="true"` (plus a `behind_by` output) and
injects a Base Branch Status section telling the agent to rebase onto the base
before applying review fixes; the workflow then fetches `origin/<base_ref>`
read-only (transient `extraheader` credentials, no permission escalation) and
the action step pushes with `--force-with-lease`. Compare API failures fail
soft with a `::warning::` notice; up-to-date, clean PRs stay on fast-forward
pushes.

| Input | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `runner` / `pr-number` / `event-name` | yes | — | Author scale-set label / PR number / `pull_request_review` \| `issue_comment` \| `workflow_dispatch` |
| `review-id` / `review-state` / `review-user` / `review-body` | no | `""` | Triggering review details |
| `comment-body` | no | `""` | Triggering comment body (`issue_comment`) |
| `extra-instructions` | no | `""` | Extra guidance |
| `max-iterations` | no | `"3"` | Max fix rounds on this PR |
| `verify-command` | no | `just check` | Validation command |
| `model` | no | `""` | Per-run model override |
| `timeout-minutes` | no | `60` | Job timeout in minutes (outer safety net; prefer `spec.agent.limits.maxDuration` on the CRD) |
| `status-comments` | no | `true` | Post/update sticky `<!-- agentrunner:status -->` timeline comment on PR |
| `session-hub-url` | no | `""` | Optional Session Hub base URL for clickable `[Session]` links |
| `resume-run-id` | no | `""` | Optional workflow run ID whose WIP patch artifact to restore before fixing |
| `fix-mode` | no | `review` | Hydration mode for the PR fix run (`review` \| `conflicts`) |
| `max-conflict-rounds` | no | `"2"` | Maximum autonomous conflict-resolution rounds on this PR before skipping |
| `escalation-rounds` | no | `"0"` | Additive lifetime budget of advisory escalation rounds on this PR after hitting `max-iterations` (`"0"` = disabled) |
| `escalation-runner` | no | `""` | ARC read-only runner scale-set label for the advisory escalation stage (required when `escalation-rounds > 0`) |
| `escalation-review-model` | no | `""` | Optional per-run model override for the escalation agent (bounded by `spec.agent.allowedModels`) |
| `escalation-fix-model` | no | `""` | Optional per-run model override for the escalated fix round (defaults to `model` when unset; bounded by `spec.agent.allowedModels`) |
| `max-consecutive-failures` | no | `"2"` | Consecutive timeout/max-turns kills before the circuit breaker skips and adds `needs-human` (`"0"` disables) |
| `force` | no | `false` | Bypass the consecutive-kill circuit breaker for this dispatch without resetting the streak |
| `evaluate-runnable` | no | `false` | Run `workflow-helper` (`evaluation-gate` mode) before downstream jobs so callers can drop duplicated YAML `if:` guards |
| `session-hub-bot` | no | `""` | Optional Session Hub bot login trusted for `/fix` comments when `evaluate-runnable` is `true` (e.g. `vars.SESSION_HUB_BOT`) |
| `review-bot-login` | no | `""` | Optional pinned review bot login trusted for `pull_request_review` triggers when `evaluate-runnable` is `true` (e.g. `vars.AGENT_REVIEW_BOT_LOGIN`) |

Secrets: none. Permissions: `contents: read`, `pull-requests: write`, `issues: read`, `actions: read` (`fix` and `escalated_fix` author jobs hold `contents: read`, `pull-requests: read`, `issues: read`, `actions: read`, pushing via the author App in-pod; `escalate` runs on a **read-only** `escalation-runner` with `contents: read`, `pull-requests: read`, `issues: read`; `ubuntu-latest` status jobs hold `pull-requests: write`).

```yaml
jobs:
  fix:
    uses: wrossmorrow/github-agent-runner/.github/workflows/reusable-fix-pr.yml@main
    with:
      runner: github-agent-runner-author
      pr-number: ${{ github.event.pull_request.number }}
      event-name: ${{ github.event_name }}
      review-state: ${{ github.event.review.state }}
      review-user: ${{ github.event.review.user.login }}
      review-body: ${{ github.event.review.body }}
      # Optional: advisory escalation stage when max-iterations is reached
      # (requires status-comments: true and models listed in spec.agent.allowedModels).
      # escalation-rounds: "1"
      # escalation-runner: github-agent-runner-review
      # escalation-review-model: anthropic/claude-opus-4-6
      # escalation-fix-model: anthropic/claude-sonnet-4-6
```

If the agent step fails or times out with uncommitted changes in the workspace, `fix` captures `wip.patch` + `manifest.json` (`save-dirty-workdir`, fail-open, 5 MiB cap) and uploads it as a 7-day Actions artifact (`agent-wip-pr-<pr>-<run_id>-<attempt>`), linked as `[WIP patch]` in the sticky status comment's `failed` row. The same credential-pattern redaction and the opt-in `AGENTRUNNER_REDACT_TOKENS` wiring described in the solve section apply here.

The fix run reports `status` (see the writer run-status contract above): `COMPLETED` when fixes are pushed, `NOOP` when the PR already satisfies the feedback (success), or `BLOCKED`/`FAILED` (guardrail, base-ref validation, or push failure; non-zero exit).

### PR feedback comments

After a fix round pushes successfully, the fix bot posts feedback back to the
PR itself (in-pod, via the author App) — **only on `COMPLETED` rounds**:

- **General comment:** exactly one general PR comment per COMPLETED round,
  composed solely from the run's `Title`/`Summary` fields behind a `**Status:**`
  header, plus the `<!-- agentrunner-session: <id> -->` session marker —
  the same template as the pushed commit message. No free-form model text is
  inserted; there is no other channel.
- **Inline thread replies:** replies to reviewer comments are only allowed
  against inline comment IDs the daemon pre-fetched in-pod before the agent
  run from the PR's latest CHANGES_REQUESTED/COMMENTED review (read-only
  `gh api repos/{repo}/pulls/{n}/reviews`, then
  `gh api repos/{repo}/pulls/{n}/reviews/{id}/comments`, matching
  `hydrate_pr_fix.py`'s `fetch_latest_review` + `fetch_review_comments`;
  fail-open with a warning on error). Replies referencing model-invented,
  blank, or duplicate IDs are dropped with a warning in the run log and never
  reach GitHub. Allowed replies post via REST
  (`POST /repos/{repo}/pulls/{n}/comments/{id}/replies`).
- **NOOP / BLOCKED / FAILED rounds produce no bot comments** in-pod from the
  author App — `status_end` records those outcomes in the sticky row (with
  `NOOP` and non-`COMPLETED` statuses surfaced accurately via `run_status` /
  `run_summary` instead of claiming a push), and for `NOOP` fix / escalated-fix
  rounds and non-actionable advisory escalations (`needs-human`), `status_end`
  also posts a concise fail-open timeline comment (via `github.token`, when
  `status-comments: true`) so the summary is visible at the bottom of the PR.
- **Conflict-fix (`force-with-lease`) rounds post no bot PR comments** — the
  workflow's sticky `status_end` (e.g. "Rebased and pushed conflict resolution
  to …") covers those rounds, and a rebase round is not answering review
  feedback, so neither the general comment nor inline thread replies post.

All posting is fail-open: a posting failure is logged as a warning and never
fails the push or the run.

The author App's documented **Contents: Read & write** + **Pull requests: Read
& write** permissions ([onboarding checklist](ONBOARDING.md)) already cover PR
comments and thread replies: no permission changes are needed, there is no
`contents: write` expansion, and the fix flow never resolves review threads
(thread resolution stays behind the isolated `resolve-threads` job described
in [§1](#optional-resolving-addressed-bot-review-threads)).
`.github/workflows/reusable-fix-pr.yml` needs no changes for this behavior —
the daemon finds the triggering review itself, so there are no new workflow
inputs.

### Resuming a failed run

Comment triggers support `/fix resume [run-id] [extra guidance]` (and `workflow_dispatch` supports `resume-run-id`). When present, hydration lists the repo's WIP artifacts (paginated, `agent-wip-pr-<pr>-*`, non-expired), pins the match to the given run id when provided, downloads and applies `wip.patch` fail-open via `actions/download-artifact` + `git apply`, and passes `allow-dirty: "true"` to the agent step. `actions: read` is required for artifact discovery and download (403 fails open with a warning and falls back to clean-slate).

Manual recovery for redaction-damaged patches: when `manifest.json` has `redacted_non_addition_lines: true`, a clean `git apply` cannot succeed and resume falls back to clean-slate. Recover by hand instead: download the artifact, check out the `base_ref`/`head_sha` recorded in `manifest.json`, and apply with `git apply --reject wip.patch`, then resolve the `.rej` files and commit the result.

### Resolving merge conflicts

Conflict-resolution mode is entered automatically on `/fix sync [guidance]` or `/fix conflicts [guidance]` comments, or via `fix-mode: conflicts` on `workflow_dispatch`. Hydration verifies the PR is open, same-repo, not carrying `needs-human`/`do-not-merge`, and in `mergeable_state == "dirty"` (retrying up to 3 times while `unknown`). When prior completed/failed `conflict-fix`/`sync` status rows reach `max-conflict-rounds`, hydration skips with `cap_reached=true` and `status_end` adds `needs-human`. Otherwise, `reusable-fix-pr.yml` passes `base-ref` and `force-with-lease: "true"` to the action step so `agentrunnerd` validates all rebased commits against `base-ref` before pushing with `--force-with-lease`, and records the run under stage `conflict-fix`.

### Escalating review and solution (opt-in)

When `escalation-rounds` is set to a positive integer (default `"0"` = off), `status-comments` is `true` (required because the lifetime escalation budget is tracked via sticky status rows; escalation is skipped fail-closed when `status-comments: false`), and `escalation-runner` points at a read-only runner scale-set (e.g. the reviewer runner or a dedicated read-only escalation runner), hitting `max-iterations` in review-fix mode does not immediately label the PR `needs-human`:

1. `fix`'s `hydrate-pr-fix` step counts prior completed/failed `escalate` / `escalated-fix` rows in the PR's sticky status comment (lifetime cap per PR) and reports the hyphenated action outputs `escalation-available` and `prior-escalations` (intentionally hyphenated per issue #400).
2. When `escalation-available == "true"` and `escalation-runner` is non-empty, `escalate` runs on `escalation-runner` (strictly read-only, `output: stdout`, `model: escalation-review-model`), triaging unresolved review threads into `actionable` vs `wontfix` and emitting a raw JSON fix directive (`{actionable, triage, direction}`).
3. `workflow-helper` (`mode: escalation-directive`) validates the directive fail-closed (rejecting malformed JSON, unknown/model keys, duplicate thread IDs, and oversized payloads) and uploads the normalized JSON as a 7-day workflow artifact (`agent-escalation-directive-pr-<pr>-<run_id>-<attempt>`) — never read back from a PR comment.
4. When `directive_valid == "true"` and `directive_actionable == "true"`, `escalated_fix` runs on the author `runner` (`model: escalation-fix-model || model`), downloads and re-validates the directive artifact, pushes the targeted fix (including inline replies with triage rationale on `wontfix` threads so downstream `resolve-threads` closes them), and records a single `escalated-fix` sticky status row.
5. When escalation rounds are exhausted, `actionable` is `false`, the directive is rejected, or `escalation-runner` is unset, `status_end` adds `needs-human`.

### Consecutive-kill circuit breaker

Both `reusable-solve-issue.yml` (`solve` stage) and `reusable-fix-pr.yml` (`fix` stage; conflict-fix/escalate rows are unaffected) include a consecutive-kill circuit breaker (`max-consecutive-failures`, default `"2"`, `"0"` disables):

- After each failed agent run, the `end_reason` step classifies daemon-enforced `maxTurns` kills (`exceeded maxTurns` → `max-turns`) and `maxDuration` timeouts (`timed out` → `timeout`), as well as pre-trailer step failures where `run` failed before emitting `AGENTRUNNER_RESULT` (empty `exit-code` and `session-id`, classified fail-closed as `timeout`). `status_end` appends `[end:max-turns]` or `[end:timeout]` to the sticky status row's details cell on `failed` rows.
- Note on job-level `timeout-minutes`: a GitHub Actions job killed by `timeout-minutes` concludes as `cancelled` (GitHub does not export `needs.*.outputs` from cancelled jobs, and `cancelled` rows stay transparent so manual cancellations do not trip the breaker). Keep `spec.agent.limits.maxDuration` strictly below `timeout-minutes` (as recommended in [ONBOARDING.md](ONBOARDING.md)) so timeouts conclude cleanly via the daemon and count toward the breaker streak.
- Before hydrating the next run, `hydrate-issue` / `hydrate-pr-fix` counts the trailing consecutive stage-scoped `failed` rows carrying a kill token (`completed` rows and non-kill failures reset the streak; `started`/`skipped`/`cancelled` rows are transparent).
- Once the streak reaches `max-consecutive-failures`, hydration skips (`skip=true`), adds `needs-human`, and posts a one-time scope-split suggestion comment (`<!-- agentrunner:breaker -->`, deduplicated across retries).
- To override for a single run without resetting the streak, comment `/solve force` / `/fix force` or pass `force: true` on `workflow_dispatch`.
- Requires `status-comments: true` to record kill tokens (when `status-comments: false` or comment lookup fails, the breaker fails open).

## 4. Reusable Agent Automerge (`reusable-automerge.yml`)

Policy-gated automerge in three jobs:

1. `policy` (`ubuntu-latest`) evaluates the trusted `.github/automerge-policy.json`
   from the default branch — the authoritative gate (open/non-draft PR, head repo
   and base branch match, not dirty, block labels, branch-prefix + opt-in label,
   size budgets, blocked paths, unresolved review threads, current-HEAD approval).
2. `audit` (`review-runner`, conditional) is a read-only final compliance audit
   over the linked issue's untrusted text — a blocking veto, never a weakening.
   On a veto (verdict `REQUEST_CHANGES` or `COMMENT`) it posts the findings as a
   `REQUEST_CHANGES`/`COMMENTED` PR review with diff-anchored inline comments
   (fail-only posting via `post-on-fail: "true"`) so a `/fix` run can remediate
   the veto; on an approval the result is **not** posted, so an audit approval
   never re-triggers `agent-automerge.yml`.
3. `merge` (`ubuntu-latest`) re-verifies PR state/HEAD/approval/threads (`automerge-merge`), resolves any remaining unresolved bot threads when `dryRun: false` and `review-bot-login` is set (`resolve-threads`, fail-open), approves via the merge bot (when configured), and enables native auto-merge (`--squash --auto --delete-branch --match-head-commit`).
   With `dryRun: true`, it only writes a dry-run summary.
4. `report` (`ubuntu-latest`, when `status-comments: true`) records the final
   automerge outcome (`declined`, `audit-vetoed`, `dry-run`, `merged`, or
   `failed`) in the PR's sticky status comment.

| Input | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `review-runner` / `pr-number` / `event-name` | yes | — | Reviewer scale-set label / PR number / `pull_request_review` \| `workflow_dispatch` |
| `review-bot-login` / `review-login` / `review-commit-id` | no | `""` | Review bot login / triggering review login & SHA |
| `merge-bot-app-id` | no | `""` | Merge bot App ID (needs `MERGE_BOT_PRIVATE_KEY`) |
| `policy-path` | no | `.github/automerge-policy.json` | Policy JSON path on the default branch |
| `audit-model` | no | `""` | Per-run model override for the audit step |
| `status-comments` | no | `true` | Post/update sticky `<!-- agentrunner:status -->` timeline comment on PR |
| `session-hub-url` | no | `""` | Optional Session Hub base URL for clickable `[Session]` links |
| `evaluate-runnable` | no | `false` | Run `workflow-helper` (`evaluation-gate` mode) before `policy` so callers can drop duplicated YAML `if:` guards |

- Secrets: `MERGE_BOT_PRIVATE_KEY` (optional; required with `merge-bot-app-id`)
- Permissions: `contents: write`, `pull-requests: write`, `issues: read`
  (job ceilings: `policy` reads; `audit` reads; `report` writes `pull-requests`; `merge` writes via `GITHUB_TOKEN`, while its `merge-bot` App token also requests `issues: write` so `Closes #N` auto-closes linked issues)
- `audit` posts PR reviews via the review-bot App token (`AGENTRUNNER_GH_TOKEN_FILE`, passed to `agentrunnerd` inside the review scale set), not via `GITHUB_TOKEN`, so it never needs write grants; `report` reads via `GITHUB_TOKEN` and only links the posted veto review in the sticky status row.

```yaml
jobs:
  automerge:
    uses: wrossmorrow/github-agent-runner/.github/workflows/reusable-automerge.yml@main
    with:
      review-runner: github-agent-runner-review
      pr-number: ${{ github.event.pull_request.number }}
      event-name: ${{ github.event_name }}
      review-bot-login: ${{ vars.AGENT_REVIEW_BOT_LOGIN }}
      review-login: ${{ github.event.review.user.login }}
      review-commit-id: ${{ github.event.review.commit_id }}
      merge-bot-app-id: ${{ vars.MERGE_BOT_APP_ID }}
    secrets:
      MERGE_BOT_PRIVATE_KEY: ${{ secrets.MERGE_BOT_PRIVATE_KEY }}
```

## 5. Reusable Agent Sync PRs (`reusable-sync-prs.yml`)

Keeps eligible open PRs up to date after `main` advances in three coordinated jobs:

1. `sync` (`ubuntu-latest`) calls `sync-prs` in `actions/workflow-helper` to list
   open, non-draft PRs targeting `default-branch` whose head branch starts with
   `allowed-branch-prefix` **or** carries `opt-in-label`, and that carry no
   blocking label (`block-labels`). `behind` PRs are updated server-side via
   `PUT /repos/{owner}/{repo}/pulls/{n}/update-branch` (prioritizing PRs with a
   current-HEAD `APPROVED` review or queued auto-merge), unless a workflow run
   is currently `queued` or `in_progress` on the PR's head branch: such PRs are
   skipped (`update-branch` not attempted, counted in `skipped`) so the sync
   pass never moves a branch out from under a running writer. `dirty` PRs are never
   updated via `update-branch`; they are optionally labeled (`dirty-label`),
   recorded in sticky status comments (when `dirty-status-comment: true`), and
   emitted in the compact JSON array output `dirty-prs`.
2. `conflict_fix` (`author-runner`, conditional matrix over `dirty-prs` when
   `dry-run: false`, `auto-conflict-fix: true`, and `author-runner` is set)
   hydrates each dirty PR with `fix-mode: conflicts`, rebases onto `base-ref`,
   runs `verify-command`, pushes via `force-with-lease: "true"`, and snapshots a
   WIP patch artifact on failure. Each conflict-fix run reports `status` (see
   the writer run-status contract above): `COMPLETED` when the rebased branch is
   pushed, `NOOP` when the rebase leaves nothing to change (success), or
   `BLOCKED`/`FAILED` when `base-ref` validation or the push fails (non-zero
   exit). The job runs with `continue-on-error: true`: a failing (or timed-out)
   conflict-fix entry is reported per PR through the `conflict_fix_status` row
   and the WIP patch artifact, and does **not** fail the run — so a single
   unresolvable PR cannot mark the triggering `main` commit's check red.
   `sync` failures, by contrast, do fail the run (a real infrastructure
   failure should surface on the trigger).
3. `conflict_fix_status` (`ubuntu-latest`, when `status-comments: true`) writes a
   `conflict-fix` sticky status row for each dirty PR in the matrix and adds the
   `needs-human` label when `max-conflict-rounds` is exhausted.

**Critical token caveat:** `update-branch` called with `GITHUB_TOKEN` does **not**
dispatch `pull_request: synchronize`, so CI and `agent-review` will not re-run
on the new HEAD. Pass `merge-bot-app-id` + `MERGE_BOT_PRIVATE_KEY` for live
runs so `actions/create-github-app-token@v2` mints a merge-bot installation
token that dispatches `synchronize`. The minted merge-bot token also requests
`permission-actions: read` (so the sync pass can list in-progress workflow runs
on head branches before calling `update-branch`); for that token permission to
take effect, the merge-bot App must be installed with **Actions: Read-only** on
the repository (see the onboarding checklist). When `merge-bot-app-id` is unset in a live
run, the workflow logs a warning and falls back to `github.token`.

| Input | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `author-runner` | no | `""` | ARC author runner scale-set label for automatic `dirty` PR conflict resolution (empty disables the agent conflict-fix job) |
| `merge-bot-app-id` | no | `""` | Merge bot App ID (needs `MERGE_BOT_PRIVATE_KEY` so `update-branch` dispatches `synchronize`; the minted token also requests `actions: read`, so the App must be installed with **Actions: Read-only**) |
| `default-branch` | no | `main` | Default base branch to target |
| `allowed-branch-prefix` | no | `bot/` | Manage open PRs whose head branch starts with this prefix |
| `opt-in-label` | no | `automerge` | Label opting in PRs whose head branch does not match `allowed-branch-prefix` |
| `block-labels` | no | `needs-human,do-not-merge,skip-automerge` | Comma-separated labels that exclude a PR from sync |
| `dry-run` | no | `true` | Log intended mutations without calling write endpoints |
| `dirty-label` | no | `""` | Label to add to dirty (conflicted) PRs |
| `dirty-status-comment` | no | `true` | Record dirty conflicts in sticky status comments during `sync` |
| `auto-conflict-fix` | no | `true` | Automatically run `conflict_fix` on `dirty-prs` after live sync |
| `max-conflict-rounds` | no | `"2"` | Maximum autonomous conflict-resolution rounds per PR before skipping |
| `verify-command` | no | `just check` | Validation command the conflict-fix agent runs after rebasing |
| `model` | no | `""` | Per-run model override for conflict-fix runs |
| `timeout-minutes` | no | `60` | Job timeout in minutes for each conflict-fix run (outer safety net; prefer `spec.agent.limits.maxDuration` on the CRD) |
| `status-comments` | no | `true` | Post/update sticky `<!-- agentrunner:status -->` timeline comments for conflict-fix runs |
| `session-hub-url` | no | `""` | Optional Session Hub base URL for clickable `[Session]` links |

- Secrets: `MERGE_BOT_PRIVATE_KEY` (optional; required with `merge-bot-app-id`)
- Permissions: `contents: write`, `pull-requests: write`, `issues: read`, `actions: read`
  (`sync` writes `contents` + `pull-requests` and reads `actions`; `conflict_fix` keeps `contents: read`,
  `pull-requests: read`, `issues: read`, `actions: read`; `conflict_fix_status` holds
  `pull-requests: write` + `actions: read`)
- Outputs: `synced`, `dirty`, `skipped`, `failed`, `dirty-prs`

```yaml
jobs:
  sync:
    uses: wrossmorrow/github-agent-runner/.github/workflows/reusable-sync-prs.yml@main
    with:
      author-runner: github-agent-runner-author
      merge-bot-app-id: ${{ vars.MERGE_BOT_APP_ID }}
      dry-run: false
    secrets:
      MERGE_BOT_PRIVATE_KEY: ${{ secrets.MERGE_BOT_PRIVATE_KEY }}
```

## 6. Reusable Agent Security Audit (`reusable-security-audit.yml`)

Toolchain-agnostic scheduled security and CVE reachability audit in two
least-privilege jobs:

1. `audit` (`runner`, `contents: read`) checks out the repository and runs a
   read-only audit prompt (`inputs.instructions` when supplied, otherwise a
   generic dependency/CVE reachability and static security check across whatever
   scanners and manifests exist in the runner container). By default
   (`fail-on: error`), error-level findings fail the `audit` job so scheduled
   notifications alert maintainers immediately.
2. `report` (`ubuntu-latest`, `issues: write`, checkout-free) runs under
   `if: always() && !cancelled()` whenever `audit` finished with `success` or
   `failure` and structured output (`verdict` or `summary`; if `audit` crashed or
   timed out before emitting structured output, `report` skips issue mutation so
   it never falsely closes an open tracking issue). It invokes
   `actions/workflow-helper`'s `upsert-issue` mode to maintain a single rolling
   tracking issue keyed by `<!-- agentrunner:upsert-issue:<marker-key> -->`:
   - **Findings (`verdict != APPROVE` or `findings > 0`):** creates the tracking
     issue if none is open, or updates its body and appends a dated comment
     (when `append-comment: true`).
   - **Clean run (`verdict == APPROVE` and `findings == 0`):** no-op if no
     tracking issue is open; if one is open and `auto-close-clean: true`, posts
     a dated clean-run comment and closes the issue.

If your scanner queries external vulnerability databases (such as `vuln.go.dev`
or `api.osv.dev`), allowlist those hosts on your read-only `AgenticRunnerDeployment`
via `spec.agent.egressAllowlist` without widening the shared toolchain.

| Input | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `runner` | yes | — | ARC read-only runner scale-set label (e.g. `github-agent-runner-review`) |
| `instructions` | no | `""` | Custom audit instructions overriding the built-in generic security/CVE prompt |
| `extra-instructions` | no | `""` | Repository-specific guidance appended to the audit prompt |
| `fail-on` | no | `error` | Severity threshold that fails the audit job (`none` \| `warning` \| `error`) |
| `model` | no | `""` | Per-run model override (must match `spec.agent.allowedModels`) |
| `timeout-minutes` | no | `60` | Audit job timeout in minutes (outer safety net; prefer `spec.agent.limits.maxDuration` on the CRD) |
| `marker-key` | no | `security-audit` | Key identifying the rolling tracking issue marker |
| `issue-title` | no | `Scheduled Security & Vulnerability Audit` | Title for the rolling tracking issue |
| `issue-labels` | no | `security-audit` | Comma-separated labels applied to the rolling tracking issue |
| `append-comment` | no | `true` | Post a dated comment on each findings run |
| `auto-close-clean` | no | `true` | Post a dated clean-run comment and close the rolling issue on clean runs |
| `dry-run` | no | `false` | Run the audit without creating, updating, or closing any issue |
| `session-hub-url` | no | `""` | Optional Session Hub base URL for clickable `[Session]` links |

- Secrets: none
- Permissions: `contents: read`, `issues: write` (`audit` runner job stays
  `contents: read`; `ubuntu-latest` `report` job holds `issues: write`)
- Outputs: `verdict`, `findings`, `session-id`, `issue-number`, `issue-url`,
  `upsert-action`

```yaml
on:
  schedule:
    - cron: '0 14 * * 1'
  workflow_dispatch:

permissions:
  contents: read
  issues: write

jobs:
  audit:
    uses: wrossmorrow/github-agent-runner/.github/workflows/reusable-security-audit.yml@main
    with:
      runner: <your-review-runner-scale-set-name>
      fail-on: error
```

## 7. Reusable Agent Chain Issues (`reusable-chain-issues.yml`)

Automatically advances dependent issue chains (`1A → 1B → 1C`) when an upstream blocker closes as `completed`:

1. `find_ready` (`ubuntu-latest`, `issues: write`, `pull-requests: read`) invokes `find-ready-dependents` in `actions/workflow-helper`:
   - When `trigger-issue` is set, verifies the closed issue finished with `state == "closed"` and `state_reason == "completed"` (`not_planned` closures never unblock downstream work).
   - Scans open issues carrying `queue-label` (default `queued-solve`), ignoring pull requests, block labels (`block-labels`, default `needs-human,do-not-merge,blocked`), and issues that already have an open `bot/issue-<N>` PR.
   - Parses same-repo `Depends on #N` / `Blocked by #N` declarations outside fenced code blocks and confirms **every** listed dependency is `closed` + `completed` (requiring at least one dependency, and including `trigger-issue` when set).
   - Claims up to `max-dispatch` (default `2`) ready issues atomically by deleting `queued-solve` (`404` = another concurrent close already claimed it, skipped cleanly; `dry-run: true` logs candidates with zero mutations) and outputs `ready-issues`. When `author-runner` is empty, `find_ready` forces dry-run mode so queue labels are never removed without a downstream `solve` job.
2. `solve_status_start` (`ubuntu-latest`, `issues: write`, matrix over `ready_issues` when `status-comments: true` and `!dry-run`) writes the sticky `<!-- agentrunner:status -->` `solve — started` row on each claimed issue.
3. `solve` (`author-runner`, conditional matrix over `ready_issues` with `max-parallel: 2` when `!dry-run` and `author-runner` is set) runs the solve directly in-workflow (`hydrate-issue` → checkout → `action@main` → `save-dirty-workdir` snapshot) instead of posting `/solve` comments or triggering `workflow_dispatch` with `GITHUB_TOKEN`, which GitHub Actions suppresses to prevent recursion.
4. `solve_status_end` (`ubuntu-latest`, `issues: write`, `actions: read`, `always()`) updates each claimed issue's sticky status row with `completed` (PR link), `skipped`, `cancelled`, or `failed` (with optional `[Session]` and `[WIP patch]` links).

> **Note:** Claiming an issue removes `queued-solve` during `find_ready` (before `solve` starts), **not** the open issue itself — the issue remains open until its PR is reviewed and merged (with `Closes #<N>` in the PR body). If the solve fails or is cancelled, `queued-solve` is not re-added automatically (inspect the sticky status comment and re-trigger via `/solve` or `/solve resume [run-id]`). Each chained solve run reports `status` (see the writer run-status contract above): `COMPLETED` when the branch is pushed and the PR opened, `NOOP` when the issue is already fully implemented (success), or `BLOCKED`/`FAILED` with a non-zero exit.

| Input | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `author-runner` | no | `""` | ARC author runner scale-set label for solving ready chained issues (empty disables `solve`) |
| `trigger-issue` | no | `""` | Closed triggering issue number (empty runs a full queue scan across `queued-solve` issues) |
| `queue-label` | no | `queued-solve` | Label opting open dependent issues into chained automatic solving |
| `block-labels` | no | `needs-human,do-not-merge,blocked` | Comma-separated labels excluding a queued issue from chained solving |
| `max-dispatch` | no | `"2"` | Maximum number of unblocked issues claimed and solved per run |
| `dry-run` | no | `true` | Log ready dependents without removing labels or starting solves |
| `verify-command` | no | `just check` | Validation command the agent runs before opening a PR |
| `model` | no | `""` | Optional per-run model override for chained solve runs |
| `timeout-minutes` | no | `60` | Job timeout in minutes for each chained solve run (outer safety net; prefer `spec.agent.limits.maxDuration` on the CRD) |
| `status-comments` | no | `true` | Post/update sticky `<!-- agentrunner:status -->` timeline comments on claimed issues |
| `session-hub-url` | no | `""` | Optional Session Hub base URL for clickable `[Session]` links |
| `evaluate-runnable` | no | `false` | Run `workflow-helper` (`evaluation-gate` mode) before `find_ready` so callers can drop duplicated YAML `if:` guards |

- Secrets: none
- Permissions: `contents: read`, `issues: write`, `pull-requests: read`, `actions: read` (`find_ready` holds `issues: write` + `pull-requests: read`; `solve` keeps `contents: read`, `issues: read`, `actions: read`; `solve_status_start` holds `issues: write`; `solve_status_end` holds `issues: write` + `actions: read`)
- Outputs: `ready`, `skipped`, `failed`, `ready-issues`

```yaml
on:
  issues:
    types: [closed]
  workflow_dispatch:
    inputs:
      dry_run:
        type: boolean
        default: false

permissions:
  contents: read
  issues: write
  pull-requests: read
  actions: read

jobs:
  chain:
    if: >-
      ${{
        github.event_name == 'workflow_dispatch' ||
        (!github.event.issue.pull_request && github.event.issue.state_reason == 'completed')
      }}
    uses: wrossmorrow/github-agent-runner/.github/workflows/reusable-chain-issues.yml@main
    with:
      author-runner: github-agent-runner-author
      trigger-issue: ${{ github.event.issue.number }}
      dry-run: ${{ github.event_name == 'workflow_dispatch' && inputs.dry_run }}
      verify-command: "just check"
```

## `.github/automerge-policy.json` schema

The trusted policy file read from the default branch by the `policy` job (see
[the repo's own](../.github/automerge-policy.json)). The gate merges the file
over these defaults and ignores any unknown keys:

| Key | Type | Default | Meaning |
| :--- | :--- | :--- | :--- |
| `dryRun` | boolean | `true` | Write a dry-run summary instead of approving/merging |
| `requireAgentAudit` | boolean | `true` | Require the read-only audit job to approve before merge |
| `allowedBranchPrefixes` | list[string] | `["bot/"]` | Head-branch prefixes eligible for merge |
| `optInLabel` | string | `"automerge"` | Label required when the head branch does not match |
| `blockLabels` | list[string] | `[]` | Labels that always block |
| `maxChangedFiles` | integer | `10` | Maximum changed files |
| `maxChangedLines` | integer | `500` | Maximum additions + deletions |
| `blockedPaths` | list[string] | `[]` | Globs (`**`, `**/`, `*`, `?`) whose files never merge |
| `excludeTestsInChangedLines` | boolean | `false` | Exclude test files from the `maxChangedLines` total only (blocked-path matching is unaffected) |
| `testPathPatterns` | list[string] | built-in list | Glob list replacing the built-in test globs (`**/test_*.py`, `**/*_test.py`, `**/*_test.go`, `**/*.test.*`, `**/*.spec.*`, `**/tests/**`, `**/test/**`, `**/__tests__/**`) wholesale when `excludeTestsInChangedLines` is true. The key is authoritative when present: an explicit empty list (`[]`) matches no files (nothing is excluded from the line budget); the built-in list applies only when the key is absent |
| `ignoreCommentsInChangedLines` | boolean | `false` | Recompute `maxChangedLines` from each file's unified-diff `patch`, skipping blank and unambiguous single-line comment lines (files without a patch fall back to `additions + deletions`) |
| `automergeOnMaintainerApproval` | boolean | `false` | Fast path: a verified human maintainer `APPROVED` review on the exact head sha bypasses the PR-structure gates below |

The gate also enforces independently of the file: open non-draft PR, head repo
match, base is the default branch, not conflicted, no block labels, branch
prefix/opt-in-label, current-HEAD approval (bot or trusted maintainer, never the
PR author), file/line budgets, no blocked paths, and no unresolved blocking
review threads (threads from the pinning bot's approval are ignored).

All four new keys are opt-in and default to `false` (the built-in
`testPathPatterns` list applies only when `excludeTestsInChangedLines` is
true), so existing policy files see no behavior change until they opt in.
Test exclusion never exempts a file from `blockedPaths`: a test file under a
blocked path still blocks, and renames fail closed (a file whose
`previous_filename` does not match a test pattern counts toward the budget).
Comment/whitespace exclusion parses unified-diff hunks and only treats a line
as a comment when its trimmed form starts with an unambiguous single-line
prefix for the file's extension (`//`, `#`, `--`, single-line `/* ... */`,
single-line `<!-- ... -->`); ambiguous lines and files without a `patch`
(binary/truncated diffs) are counted.

With `automergeOnMaintainerApproval` enabled, the gate verifies approval
against `GET /pulls/{n}/reviews` — it never trusts `review_login` workflow
inputs, including on `pull_request_review` events. A qualifying review is
`APPROVED` on the exact current head sha from a trusted association
(OWNER/MEMBER/COLLABORATOR) whose login is not the PR author, not the merge
bot, not `[bot]`-suffixed, and whose body does not start with
`Approved by merge-bot:`. When such an approval exists, the PR-structure
speed bumps are bypassed — `allowedBranchPrefixes`/`optInLabel`,
`maxChangedFiles`, `maxChangedLines`, `blockedPaths`, and `requireAgentAudit`
(the `require_agent_audit` output is emitted as `false`) — and unresolved
bot-authored review threads are treated as non-blocking (unresolved human
threads still block). The core safety invariants always hold regardless:
dry-run is still honored, and the PR must be open and non-draft, with the head
repo matching, the base the default branch, no conflicts, no block labels, and
no unresolved human threads.

## Pinning & releases

Each `reusable-*.yml` workflow on `main` calls
`wrossmorrow/github-agent-runner/action@main` and
`wrossmorrow/github-agent-runner/actions/workflow-helper@main`, so adopters can
choose the stability/immutability level they want:

- **`@main`**: callers track `main` on both the workflow wrapper and the
  executable action + helper (fast fixes for repos you control, no isolation
  from `main`).
- **`@v0` (floating major tag)**: callers stay insulated from day-to-day churn on
  `main`; `just release vX.Y.Z --push` updates the major tag only on explicit
  semver releases, pointing to a detached commit whose internal `action` and
  `workflow-helper` refs are pinned to `@vX.Y.Z`.
- **`@vX.Y.Z` (or its 40-char commit SHA)**: releases cut via
  `just release vX.Y.Z --push` ([`scripts/release.sh`](../scripts/release.sh))
  or via [`.github/workflows/release.yml`](../.github/workflows/release.yml)
  (`workflow_dispatch`, defaulting to `dry_run: true`) create a detached release
  commit off `main` that rewrites all `action@main` and
  `actions/workflow-helper@main` refs in `reusable-*.yml` to `@vX.Y.Z`, giving
  all first-party code (the caller wrapper, `action`, and
  `actions/workflow-helper`) an immutable pin without adding release-bump
  commits to `main`. Note that third-party actions invoked inside the wrappers
  (such as `actions/checkout@v7` and `actions/create-github-app-token@v2`) still
  reference major tags; byte-for-byte immutability across third-party steps
  requires vendoring the workflows in your own repository. When triggering live
  releases via `release.yml`, configure either `secrets.RELEASE_PAT` or
  `vars.RELEASE_BOT_APP_ID` + `secrets.RELEASE_BOT_PRIVATE_KEY` (`Contents: Read
  & write` + `Workflows: Read & write`) so pushing the detached workflow-pinning
  commit succeeds and triggers the downstream `v*.*.*` build/chart/release-notes
  workflows.

## Preflight verification

Run `agentrunner-doctor` against an onboarded repository (and optionally its
Kubernetes/ARC runners) to verify repo settings, rulesets, workflows,
`.github/automerge-policy.json`, Actions variables/secrets, and separation of
powers:

Download a prebuilt binary from the [GitHub Releases](https://github.com/wrossmorrow/github-agent-runner/releases) page (published for `darwin`/`linux` × `amd64`/`arm64` on every `v*.*.*` tag):

```bash
# Example for macOS Apple Silicon (swap darwin_arm64 for darwin_amd64, linux_amd64, or linux_arm64):
curl -fsSL -o agentrunner-doctor \
  https://github.com/wrossmorrow/github-agent-runner/releases/latest/download/agentrunner-doctor_darwin_arm64
chmod +x agentrunner-doctor
./agentrunner-doctor --repo owner/name
```

Or run from a local checkout:

```bash
git clone https://github.com/wrossmorrow/github-agent-runner.git
cd github-agent-runner
go run ./cmd/agentrunner-doctor --repo owner/name
```

(`pkg/egresswire` is an in-tree module replaced in `go.mod`, and `replace`
directives are ignored when the repository is consumed as an external module,
so `go run …/cmd/agentrunner-doctor@main` does not resolve.)

Useful flags:

- `--branch <name>`: inspect workflows/rulesets for a specific branch (policy JSON is still read from `default_branch`).
- `--namespace <ns>` / `--kube-context <ctx>`: scope Kubernetes checks to a namespace or context.
- `--skip-k8s`: run GitHub-only checks without `kubectl`.
- `--json`: emit machine-readable JSON output.
- `--strict`: treat `WARN` checks as failures.

Exit codes: `0` when no failures occur (and no warnings under `--strict`), `1` when checks fail (or warn under `--strict`), and `2` on usage or fatal API/command errors.

The doctor also supports an onboarding mode (`--init`) that plans (and with `--apply`,
executes) the repo-side setup — repo settings, labels, Actions variables, and the
scaffolding caller workflows + policy JSON under `--write-workflows-dir`:

```bash
agentrunner-doctor --init --repo owner/name                # dry-run: zero mutations
agentrunner-doctor --init --apply --write-workflows-dir .  # apply + scaffold
```

The generated caller workflows embed `--workflow-ref` (default `v0`) in their `uses:`
lines and carry the same trigger/job guards described in this document.
