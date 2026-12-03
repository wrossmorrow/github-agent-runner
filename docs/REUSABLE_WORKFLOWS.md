# Reusable Agent Workflows

The autonomous loop is composed from four reusable workflows in
[`.github/workflows/`](../.github/workflows/) — no inline scripts are copied into
caller repositories:

| Workflow | Purpose |
| :--- | :--- |
| [`reusable-review.yml`](../.github/workflows/reusable-review.yml) | Read-only PR review on an ARC review runner |
| [`reusable-solve-issue.yml`](../.github/workflows/reusable-solve-issue.yml) | Implement an issue, push a branch, open a PR |
| [`reusable-fix-pr.yml`](../.github/workflows/reusable-fix-pr.yml) | Update a PR in response to review feedback |
| [`reusable-automerge.yml`](../.github/workflows/reusable-automerge.yml) | Policy-gated, agent-audited automerge |

Callers own trigger gating (a `/solve` comment, an approved review, etc.); the
reusable workflows own hydration, checkout, the agent run, and publishing. The
canonical callers are [`agent-review.yml`](../.github/workflows/agent-review.yml),
[`agent-solve-issue.yml`](../.github/workflows/agent-solve-issue.yml),
[`agent-fix-pr.yml`](../.github/workflows/agent-fix-pr.yml), and
[`agent-automerge.yml`](../.github/workflows/agent-automerge.yml).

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
| `MERGE_BOT_APP_ID` | variable | Optional | automerge caller | GitHub App ID of the merge bot. Set it together with the secret below. |
| `MERGE_BOT_PRIVATE_KEY` | secret | Only when `MERGE_BOT_APP_ID` is set | automerge caller | PEM private key of the merge-bot GitHub App, used by `actions/create-github-app-token` inside the workflow. |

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
| `timeout-minutes` | no | `15` | Job timeout in minutes |
| `pr-number` | no | `""` | Pull request number override (defaults to event PR number) |
| `status-comments` | no | `true` | Post/update sticky `<!-- agentrunner:status -->` timeline comment on PR |
| `session-hub-url` | no | `""` | Optional Session Hub base URL for clickable `[Session]` links |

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
| `timeout-minutes` | no | `20` | Job timeout in minutes |
| `status-comments` | no | `true` | Post/update sticky `<!-- agentrunner:status -->` timeline comment on issue |
| `session-hub-url` | no | `""` | Optional Session Hub base URL for clickable `[Session]` links |
| `resume-run-id` | no | `""` | Optional workflow run ID whose WIP patch artifact to restore before solving |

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

### Resuming a failed run

Comment triggers support `/solve resume [run-id] [extra guidance]` (and `workflow_dispatch` supports `resume-run-id`). When present, hydration lists the repo's WIP artifacts (paginated, `agent-wip-issue-<issue>-*`, non-expired), pins the match to the given run id when provided, downloads and applies `wip.patch` fail-open via `actions/download-artifact` + `git apply`, and passes `allow-dirty: "true"` to the agent step. `actions: read` is required for artifact discovery and download (403 fails open with a warning and falls back to clean-slate).

## 3. Reusable Agent Fix PR (`reusable-fix-pr.yml`)

Updates an existing PR in response to feedback (changes requested / comments).
Hydrates the prompt, caps autonomous fix rounds per PR, skips non-matching or
closed/fork PRs; checkout runs against the PR head ref.

| Input | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `runner` / `pr-number` / `event-name` | yes | — | Author scale-set label / PR number / `pull_request_review` \| `issue_comment` \| `workflow_dispatch` |
| `review-id` / `review-state` / `review-user` / `review-body` | no | `""` | Triggering review details |
| `comment-body` | no | `""` | Triggering comment body (`issue_comment`) |
| `extra-instructions` | no | `""` | Extra guidance |
| `max-iterations` | no | `"3"` | Max fix rounds on this PR |
| `verify-command` | no | `just check` | Validation command |
| `model` | no | `""` | Per-run model override |
| `timeout-minutes` | no | `20` | Job timeout in minutes |
| `status-comments` | no | `true` | Post/update sticky `<!-- agentrunner:status -->` timeline comment on PR |
| `session-hub-url` | no | `""` | Optional Session Hub base URL for clickable `[Session]` links |
| `resume-run-id` | no | `""` | Optional workflow run ID whose WIP patch artifact to restore before fixing |

Secrets: none. Permissions: `contents: read`, `pull-requests: write`, `issues: read`, `actions: read` (`fix` runner job holds `contents: read`, `pull-requests: read`, `issues: read`, `actions: read`; `ubuntu-latest` status jobs hold `pull-requests: write`).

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
```

If the agent step fails or times out with uncommitted changes in the workspace, `fix` captures `wip.patch` + `manifest.json` (`save-dirty-workdir`, fail-open, 5 MiB cap) and uploads it as a 7-day Actions artifact (`agent-wip-pr-<pr>-<run_id>-<attempt>`), linked as `[WIP patch]` in the sticky status comment's `failed` row.

### Resuming a failed run

Comment triggers support `/fix resume [run-id] [extra guidance]` (and `workflow_dispatch` supports `resume-run-id`). When present, hydration lists the repo's WIP artifacts (paginated, `agent-wip-pr-<pr>-*`, non-expired), pins the match to the given run id when provided, downloads and applies `wip.patch` fail-open via `actions/download-artifact` + `git apply`, and passes `allow-dirty: "true"` to the agent step. `actions: read` is required for artifact discovery and download (403 fails open with a warning and falls back to clean-slate).

## 4. Reusable Agent Automerge (`reusable-automerge.yml`)

Policy-gated automerge in three jobs:

1. `policy` (`ubuntu-latest`) evaluates the trusted `.github/automerge-policy.json`
   from the default branch — the authoritative gate (open/non-draft PR, head repo
   and base branch match, not dirty, block labels, branch-prefix + opt-in label,
   size budgets, blocked paths, unresolved review threads, current-HEAD approval).
2. `audit` (`review-runner`, conditional) is a read-only final compliance audit
   over the linked issue's untrusted text — a blocking veto, never a weakening.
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

- Secrets: `MERGE_BOT_PRIVATE_KEY` (optional; required with `merge-bot-app-id`)
- Permissions: `contents: write`, `pull-requests: write`, `issues: read`
  (job ceilings: `policy` reads; `audit` reads; `report` writes `pull-requests`; `merge` writes)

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

## Agent Sync PRs (`sync-prs` helper mode)

The `sync-prs` mode repairs `behind` PRs server-side after `main` advances,
instead of doing a local `git merge main` from an egress-restricted runner. It
is a stdlib-only workflow-helper mode (`actions/workflow-helper/sync_prs.py`),
not a reusable workflow — a caller is expected to wire it into a thin workflow
ashore (e.g. `push` to `main` + `workflow_dispatch`).

**Critical token caveat:** `update-branch` called with `GITHUB_TOKEN` does **not**
dispatch `pull_request: synchronize`, so CI and `agent-review` would not re-run
on the new HEAD. The merge-bot App installation token **does** dispatch
`synchronize`. Pass the merge-bot App installation token as `token` (via
`actions/create-github-app-token@v2` with `permission-pull-requests: write`) —
never `GITHUB_TOKEN` — for live runs. Dry-run mode (`dry-run: true`) needs no
real token and performs no mutations.

The helper lists open, non-draft PRs targeting the default branch whose head
branch starts with `allowed-branch-prefix` **or** carries `opt-in-label`, and
that carry no blocking label. It skips PRs still computing (`mergeable: null`)
and `clean` PRs. For each `behind` PR it issues server-side
`PUT /repos/{owner}/{repo}/pulls/{n}/update-branch`, with PRs that already have
an APPROVED review on the current head SHA or a queued auto-merge processed
first (un-stalling queued automerges). For `dirty` PRs it does not attempt an
update; it logs the PR number, adds the configurable `dirty-label` (if set),
and posts/updates a sticky status row via the `status-comment` mode noting the
conflict (unless `dirty-status-comment: false`). Per-PR failures are logged,
counted, and never abort the loop. Dry-run logs the intended calls and exits 0
without mutating.

| Input | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `repo` | no | calling repo | `owner/name` |
| `token` | yes | — | GitHub token for the API — the merge-bot App installation token, **never** `GITHUB_TOKEN` for live runs |
| `default-branch` | no | `main` | Default branch to target |
| `allowed-branch-prefix` | no | `bot/` | Only manage PRs whose head branch starts with this prefix |
| `opt-in-label` | no | `automerge` | Label that opts a PR in when the head branch does not match |
| `block-labels` | no | `needs-human,do-not-merge,skip-automerge` | Labels that exclude a PR from consideration |
| `dry-run` | no | `true` | Log intended mutations without calling write endpoints |
| `dirty-label` | no | `""` | Label to add to dirty (conflicted) PRs |
| `dirty-status-comment` | no | `true` | Post a sticky status row via `status-comment` for dirty PRs |

Outputs: `synced`, `dirty`, `skipped`, `failed` counts (GITHUB_OUTPUT), plus a
summary table in GITHUB_STEP_SUMMARY.

Note: this helper and the caller workflow it will be wired into are both under
`blockedPaths` (helper under `actions/**`; the workflow under `.github/workflows/**`),
so changes ship as human-reviewed, human-merged PRs. A later PR should supply
the thin caller workflow in `.github/workflows/` with the official
App-token wiring and the same concurrency/permissions posture as the other
`.github/workflows/agent-*.yml` files; that wiring is deliberately out of scope
here.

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

The gate also enforces independently of the file: open non-draft PR, head repo
match, base is the default branch, not conflicted, no block labels, branch
prefix/opt-in-label, current-HEAD approval (bot or trusted maintainer, never the
PR author), file/line budgets, no blocked paths, and no unresolved blocking
review threads (threads from the pinning bot's approval are ignored).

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
  create a detached release commit off `main` that rewrites all `action@main`
  and `actions/workflow-helper@main` refs in `reusable-*.yml` to `@vX.Y.Z`,
  giving all first-party code (the caller wrapper, `action`, and
  `actions/workflow-helper`) an immutable pin without adding release-bump
  commits to `main`. Note that third-party actions invoked inside the wrappers
  (such as `actions/checkout@v7` and `actions/create-github-app-token@v2`) still
  reference major tags; byte-for-byte immutability across third-party steps
  requires vendoring the workflows in your own repository.

## Preflight verification

Run `agentrunner-doctor` against an onboarded repository (and optionally its
Kubernetes/ARC runners) to verify repo settings, rulesets, workflows,
`.github/automerge-policy.json`, Actions variables/secrets, and separation of
powers:

```bash
go run github.com/wrossmorrow/github-agent-runner/cmd/agentrunner-doctor@main --repo owner/name
```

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
