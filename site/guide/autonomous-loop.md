# Autonomous 5-Stage Loop

`agentrunner` separates code authoring, review audit, and merging across distinct GitHub App identities and Kubernetes runner deployments so no single compromised run can self-approve or merge arbitrary code.

## Stages

1. **Issue Solve (`agent-solve-issue.yml` → `reusable-solve-issue.yml`)**
   Maintainer comments `/solve` on an issue (or dispatches manually). Runs on the `write-branch` author runner, creates `bot/issue-<N>`, verifies changes locally, and opens a draft/ready PR linked with `Closes #<N>`. Guarded by a **consecutive-kill circuit breaker** (`max-consecutive-failures`, default `2`) that skips and adds `needs-human` (plus a one-time scope-split comment) after repeated `maxTurns`/`maxDuration` kills (bypassable once with `/solve force` or `force: true`).
2. **PR Review (`agent-review.yml` → `reusable-review.yml`)**
   Runs on the `read-only` review runner (`Contents: Read`). Reviews the diff, emits structured inline findings (`INFO`, `WARNING`, `ERROR`), and approves or requests changes.
3. **Automated Fix & Optional Escalation (`agent-fix-pr.yml` → `reusable-fix-pr.yml`)**
   Wakes on `pull_request_review` from `vars.AGENT_REVIEW_BOT_LOGIN` (or maintainer `/fix`), enforces `max-iterations` and the consecutive-kill circuit breaker (`max-consecutive-failures`, bypassable with `/fix force`), hydrates inline review comments, pushes fixes to the PR branch, and skips protected branches. When `escalation-rounds > 0` and `escalation-runner` are configured, hitting `max-iterations` triggers a **read-only advisory escalation** (`escalate` → validated JSON directive artifact → `escalated_fix` on the author runner) to triage valid findings vs. off-topic nits and redirect stuck PRs before falling back to `needs-human`.
4. **Policy Gate & Blocking Audit (`agent-automerge.yml` → `reusable-automerge.yml`)**
   - `policy` (`ubuntu-latest`) reads `.github/automerge-policy.json` from the **default branch** only, checking branch prefixes / opt-in label, file & line budgets, `blockedPaths`, current-HEAD approval, and GraphQL `reviewThreads`.
   - `audit` (optional read-only review runner) acts as a final veto over untrusted issue text — never a weakening of policy rules. On veto (`REQUEST_CHANGES`/`COMMENT`) it posts the findings as a `REQUEST_CHANGES`/`COMMENTED` PR review with inline `[ERROR]`/`[WARNING]` comments and the session footer (fail-only posting), so `/fix` can hydrate and remediate it; on approval nothing is posted (approval would re-trigger automerge).
5. **Merge (`merge` job)**
   Re-verifies HEAD SHA, state, labels, approval, and `reviewThreads` (closing TOCTOU windows), submits an idempotent commit-pinned `APPROVE` as `merge-bot` (when configured), and enables squash auto-merge (`--squash --auto --delete-branch --match-head-commit`).

## Status Timeline & Session Links

The reusable workflows post/update a **single sticky status comment** per issue/PR (identified by the `<!-- agentrunner:status -->` marker) as the loop runs — a timestamped `| Time (UTC) | Stage | Outcome | Details |` table with one row appended per stage, updated in place rather than re-posted. Status reporting is **fail-open**: API errors are logged and never break a workflow.

- **`status-comments`** (default `true`) toggles the sticky comment on every reusable workflow; **`session-hub-url`** adds clickable `[Session](<url>/s/<id>)` links to stage rows when set (review also accepts `pr-number`). See [Reusable Agent Workflows](/docs/REUSABLE_WORKFLOWS) for the full input tables.
- The **`report`** job in `reusable-automerge.yml` (when `status-comments: true`) records the final automerge outcome row — `declined` (policy gate ineligible), `audit-vetoed` (read-only audit did not approve; the row links the posted veto review), `dry-run` (eligible but `dryRun=true`), `merged` (approved and queued/merged), or `failed` (policy/merge error).
- When opt-in escalation is enabled on `reusable-fix-pr.yml` (requires `status-comments: true`), `status_end` records a single `escalate` or `escalated-fix` row per escalation round — which doubles as the lifetime per-PR escalation counter before `needs-human` is added.
- With `spec.agent.sessionSink` configured, each `[Session]` link opens a run that session-hub **streams near-live**: `agentrunnerd` posts an initial `status="active"` snapshot, then incremental gzipped transcript snapshots from a background ticker (default ~5s, `Runner.SessionSinkFlushInterval`) as the pi JSONL session file grows, ending with a final `status="closed"` upload — fail-open, sink errors never fail the run.

## Separation of Powers

| Role | K8s Mode | GitHub Permissions | Runner / Token |
| :--- | :--- | :--- | :--- |
| **Author** | `write-branch` | `Contents: Write`, `Pull requests: Write` | Dedicated author App inside `github-auth` |
| **Review / Audit / Escalate** | `read-only` / `suggest` | `Contents: Read`, `Pull requests: Write` | Dedicated review App inside `github-auth` (escalation runs read-only, `output: stdout`, emitting a directive artifact only) |
| **Merge** | `ubuntu-latest` | `Contents: Write`, `Pull requests: Write`, `Issues: Write` (App token) | Ephemeral `merge-bot` token in isolated job |
| **Status / Report** | `ubuntu-latest` | `pull-requests: write` (review / fix / automerge report), `issues: write` (solve) | GitHub-hosted ephemeral job; posts via the caller's `github.token` — no ARC runner, no App key |

## Live in This Repository

This repository dogfoods the entire autonomous loop in production on GKE:

- **Caller workflows**:
  - [`agent-review.yml`](https://github.com/wrossmorrow/github-agent-runner/blob/main/.github/workflows/agent-review.yml)
  - [`agent-solve-issue.yml`](https://github.com/wrossmorrow/github-agent-runner/blob/main/.github/workflows/agent-solve-issue.yml)
  - [`agent-fix-pr.yml`](https://github.com/wrossmorrow/github-agent-runner/blob/main/.github/workflows/agent-fix-pr.yml)
  - [`agent-automerge.yml`](https://github.com/wrossmorrow/github-agent-runner/blob/main/.github/workflows/agent-automerge.yml)
- **Automerge policy**: [`.github/automerge-policy.json`](https://github.com/wrossmorrow/github-agent-runner/blob/main/.github/automerge-policy.json)

### Executed Examples

| PR | Loop Path | Summary |
| :--- | :--- | :--- |
| [PR #72](https://github.com/wrossmorrow/github-agent-runner/pull/72) | Full 5-stage (`/solve` → review → `/fix` → automerge) | Incremental `status="active"` session-sink streaming; review caught a snapshot close/flush-goroutine lifecycle issue, `/fix` resolved it automatically, reviewer re-approved, and `agentrunner-merge` squash-merged onto `main`. |
| [PR #78](https://github.com/wrossmorrow/github-agent-runner/pull/78) | Full 5-stage (`/solve` → review → `/fix` → automerge) | Treat transient HTTP status codes (`408`/`429`/`502`/`503`/`504`) as retryable transport errors; automated `/fix` anchored the status regex after review feedback before `agentrunner-merge` landed it. |
| [PR #76](https://github.com/wrossmorrow/github-agent-runner/pull/76) | Full 5-stage (`/solve` → review → `/fix` → automerge) | Surface JSON parse error in format nudge and tolerate string comments; automated `/fix` addressed inline review findings before automerge. |
| [PR #80](https://github.com/wrossmorrow/github-agent-runner/pull/80) | Single-pass automerge (`/solve` → review → automerge) | Semver-aware `resolvePreviousTag` lookup; approved on first review and squash-merged by `agentrunner-merge`. |
| [PR #50](https://github.com/wrossmorrow/github-agent-runner/pull/50) | Single-pass automerge (`/solve` → review → automerge) | First hands-off loop onto ruleset-protected `main` (logging `resolveReviewThread` failures to `logOut`), solved, reviewed, policy-checked, audited, and merged by `agentrunner-merge`. |
| [PR #84](https://github.com/wrossmorrow/github-agent-runner/pull/84) | Sticky timeline + audit veto (`/solve` → review → `audit-vetoed`) | Docs update carrying the sticky `<!-- agentrunner:status -->` timeline table; read-only audit vetoed automerge before maintainer merge. |
