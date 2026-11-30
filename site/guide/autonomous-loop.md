# Autonomous 5-Stage Loop

`agentrunner` separates code authoring, review audit, and merging across distinct GitHub App identities and Kubernetes runner deployments so no single compromised run can self-approve or merge arbitrary code.

## Stages

1. **Issue Solve (`agent-solve-issue.yml` → `reusable-solve-issue.yml`)**
   Maintainer comments `/solve` on an issue (or dispatches manually). Runs on the `write-branch` author runner, creates `bot/issue-<N>`, verifies changes locally, and opens a draft/ready PR linked with `Closes #<N>`.
2. **PR Review (`agent-review.yml` → `reusable-review.yml`)**
   Runs on the `read-only` review runner (`Contents: Read`). Reviews the diff, emits structured inline findings (`INFO`, `WARNING`, `ERROR`), and approves or requests changes.
3. **Automated Fix (`agent-fix-pr.yml` → `reusable-fix-pr.yml`)**
   Wakes on `pull_request_review` from `vars.AGENT_REVIEW_BOT_LOGIN` (or maintainer `/fix`), enforces `max-iterations`, hydrates inline review comments, pushes fixes to the PR branch, and skips protected branches.
4. **Policy Gate & Blocking Audit (`agent-automerge.yml` → `reusable-automerge.yml`)**
   - `policy` (`ubuntu-latest`) reads `.github/automerge-policy.json` from the **default branch** only, checking branch prefixes / opt-in label, file & line budgets, `blockedPaths`, current-HEAD approval, and GraphQL `reviewThreads`.
   - `audit` (optional read-only review runner) acts as a final veto over untrusted issue text — never a weakening of policy rules.
5. **Merge (`merge` job)**
   Re-verifies HEAD SHA, state, labels, approval, and `reviewThreads` (closing TOCTOU windows), submits an idempotent commit-pinned `APPROVE` as `merge-bot` (when configured), and enables squash auto-merge (`--squash --auto --delete-branch --match-head-commit`).

## Status Timeline & Session Links

The reusable workflows post/update a **single sticky status comment** per issue/PR (identified by the `<!-- agentrunner:status -->` marker) as the loop runs — a timestamped `| Time (UTC) | Stage | Outcome | Details |` table with one row appended per stage, updated in place rather than re-posted. Status reporting is **fail-open**: API errors are logged and never break a workflow.

- **`status-comments`** (default `true`) toggles the sticky comment on every reusable workflow; **`session-hub-url`** adds clickable `[Session](<url>/s/<id>)` links to stage rows when set (review also accepts `pr-number`). See [Reusable Agent Workflows](/docs/REUSABLE_WORKFLOWS) for the full input tables.
- The **`report`** job in `reusable-automerge.yml` (when `status-comments: true`) records the final automerge outcome row — `declined` (policy gate ineligible), `audit-vetoed` (read-only audit did not approve), `dry-run` (eligible but `dryRun=true`), `merged` (approved and queued/merged), or `failed` (policy/merge error).
- With `spec.agent.sessionSink` configured, each `[Session]` link opens a run that session-hub **streams near-live**: `agentrunnerd` posts an initial `status="active"` snapshot, then incremental gzipped transcript snapshots from a background ticker (default ~5s, `Runner.SessionSinkFlushInterval`) as the pi JSONL session file grows, ending with a final `status="closed"` upload — fail-open, sink errors never fail the run.

## Separation of Powers

| Role | K8s Mode | GitHub Permissions | Runner / Token |
| :--- | :--- | :--- | :--- |
| **Author** | `write-branch` | `Contents: Write`, `Pull requests: Write` | Dedicated author App inside `github-auth` |
| **Review / Audit** | `read-only` / `suggest` | `Contents: Read`, `Pull requests: Write` | Dedicated review App inside `github-auth` |
| **Merge** | `ubuntu-latest` | `Contents: Write`, `Pull requests: Write` | Ephemeral `merge-bot` token in isolated job |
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

- [PR #36](https://github.com/wrossmorrow/github-agent-runner/pull/36) — autonomous `/solve` adding `-mcp` manifest support to `agentrunner-render`
- [PR #37](https://github.com/wrossmorrow/github-agent-runner/pull/37) — autonomous `/solve` adding the optional `pr-number` input to `action/action.yml`
- [PR #41](https://github.com/wrossmorrow/github-agent-runner/pull/41) — autonomous `/solve` adding GraphQL `reviewThreads` pre-fetch and resolution
- [PR #50](https://github.com/wrossmorrow/github-agent-runner/pull/50) — full 5-stage hands-off loop solved, reviewed, policy-checked, audited, approved by `merge-bot`, and squash-merged onto ruleset-protected `main`
- [PR #81](https://github.com/wrossmorrow/github-agent-runner/pull/81) — sticky `<!-- agentrunner:status -->` timeline status comments across the reusable workflows (`status-comments` / `session-hub-url` inputs and the automerge `report` job)
