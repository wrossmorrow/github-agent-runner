# Design Notes: Chained Issue Solving (`Depends on #N` + `queued-solve`)

> Status: **Exploratory notes** (not implemented yet).

## 1. The Goal (`1A → 1B → 1C` Without a Workflow Engine)

Suppose a planner session creates a three-part series of GitHub issues:

- **#175 (Part 1A):** Core data model
- **#176 (Part 1B):** Body includes `Depends on #175` + label `queued-solve`
- **#177 (Part 1C):** Body includes `Depends on #176` + label `queued-solve`

You run `/solve` once on **#175**. From there, the autonomous loop finishes the chain on its own:

```text
#175 solved ──► PR #180 reviewed & approved ──► merge-bot squash-merges PR #180 ("Closes #175")
                                                       │
                                      GitHub closes #175 (completed)
                                                       │
                                                       ▼
                                     GitHub Actions: issues: [closed]
                                                       │
                              find_ready checks #176 ("Depends on #175"):
                               - #175 is closed & completed? Yes
                               - Atomic claim: remove label `queued-solve`
                                                       │
                                                       ▼
                                   matrix solve runs directly on #176
                                                       │
                                                       ▼
                          ...PR merges ("Closes #176") ──► unblocks #177...
```

No external database, no DAG scheduler daemon, and no new GitHub write credentials in `session-hub`. All dependency state lives right on GitHub Issues.

---

## 2. The Issue Contract

Two lightweight pieces on any open GitHub issue opt it into chaining:

### A. Dependency declaration in the issue body

Humans and planners write ordinary GitHub phrasing outside fenced code blocks:

```markdown
Depends on #175
```

or multiple dependencies:

```markdown
Depends on #175, #176
Blocked by #175 and #178
```

Parsing rules (evaluated by `actions/workflow-helper`):
- Strip fenced Markdown code blocks (```` ```...``` ````) so examples or snippets in an issue body never create fake dependencies.
- Match case-insensitive `(?:Depends on|Blocked by):?\s+(...)` and extract `#<number>` references.
- **v1 scope:** same-repository `#N` references only (`owner/repo#N` ignored cleanly).
- Ignore self-references (`#176` citing `#176`).

### B. Opt-in trust label: `queued-solve`

An issue is **only** eligible for automatic solving when it carries the `queued-solve` label (configurable via `queue-label`, default `queued-solve`):

- **Why a label is essential:** In public or shared repositories, anyone might be able to open an issue and type `Depends on #175`. Applying `queued-solve` requires repository triage/write permission, acting as explicit maintainer approval just like typing `/solve`.
- **Draft safety:** Multi-draft planner issues (`#176`, `#177`) won't fire until a maintainer adds `queued-solve` (or the planner/triage workflow adds it intentionally).
- **No accidental re-runs:** Once claimed, `queued-solve` is immediately removed before solving starts, so a failed or interrupted solve does not loop forever.

---

## 3. Why Matrix Execution Inside `issues: [closed]`? (The `GITHUB_TOKEN` Anti-Recursion Rule)

This is the single most subtle GitHub Actions detail to understand, and it explains why the workflow uses a **2-job matrix** instead of posting a `/solve` comment:

1. **Why posting `/solve` or calling `workflow_dispatch` with `GITHUB_TOKEN` fails silently:**
   GitHub Actions suppresses **workflow chaining from `GITHUB_TOKEN`** to prevent accidental infinite loops. If an `issues: [closed]` workflow used `GITHUB_TOKEN` to post `/solve` on `#176` or trigger `agent-solve-issue.yml`, GitHub would create the comment/request, **but `agent-solve-issue.yml` would never start**.
2. **Why `issues: [closed]` *does* fire when `merge-bot` merges PR #180:**
   In `reusable-automerge.yml`, the merge step uses the **`merge-bot` GitHub App** installation token (not `GITHUB_TOKEN`), and (as of PR #147) mints that token with `permission-issues: write`. Events triggered by a GitHub App token **do** dispatch downstream workflows (`issues: [closed]`), whereas merges performed manually by plain `GITHUB_TOKEN` do not. *(Human clicks on GitHub's UI also fire `issues: [closed]`.)*
3. **Why a 2-job workflow solves it cleanly with zero extra secrets:**
   Instead of trying to re-trigger a separate workflow file via API, `reusable-chain-issues.yml` follows the exact same pattern as `reusable-sync-prs.yml`:
   - **Job 1 (`find_ready`, `ubuntu-latest`, `issues: write`):**
     Inspects open `queued-solve` issues, claims the ones whose dependencies are all closed (`completed`), and outputs `ready_issues: '["176"]'`.
   - **Job 2 (`solve`, `author-runner`, matrix over `ready_issues`):**
     Runs the exact same solve steps (`hydrate-issue` → `actions/checkout` → `action@main` → `save-dirty-workdir` snapshot + sticky status comments) directly inside the `issues: [closed]` workflow run!

Result: **no extra GitHub App, no PAT secret, no recursion trap**, and it still works with standard `GITHUB_TOKEN`.

---

## 4. Safety Checks, Concurrency & Failure Handling

### Check 1: Ignore `not_planned` closures

If someone closes `#175` as **"Closed as not planned"** (`issue.state_reason == "not_planned"` — duplicate/won't-fix) instead of **"Completed"**:
- **Do not** unblock `#176`.
- `1B` likely depended on `1A`'s code landing on `main`; running `/solve` on `1B` against an unmerged `1A` would waste an agent run or produce broken code.
- `find_ready` skips immediately when the triggering closed issue has `state_reason != "completed"` (or when *any* listed dependency closed as `not_planned`). Optionally post a one-time notice comment on the blocked issue or leave `queued-solve` in place.

### Check 2: Atomic claiming prevents multi-dependency races

Suppose `#177` says `Depends on #175, #176`, and PR #180 + PR #181 merge 2 seconds apart:
- Both `issues: [closed]` workflow runs enter `find_ready` at nearly the same time and see `#175` and `#176` both closed.
- Before adding `177` to `ready_issues`, `find_ready` claims it by calling:
  ```text
  DELETE /repos/{owner}/{repo}/issues/177/labels/queued-solve
  ```
- GitHub processes label deletion atomically:
  - **`200` / `204` OK:** this workflow run removed the label → **won the claim**, add `177` to `ready_issues`.
  - **`404 Not Found`:** the competing workflow run already removed `queued-solve` → **lost the race**, skip cleanly.

### Check 3: Guardrails before claiming

Even if every dependency is `closed` (`completed`), `find_ready` skips an issue (leaving or unblocking safely) if:
- It already carries a blocking label (`needs-human`, `do-not-merge`, `blocked`).
- An open PR already exists from `bot/issue-<N>` (or `pulls` search shows it's already in flight).
- The per-close dispatch cap (`max-dispatch`, default `2`, matching `max-parallel: 2`) has already been reached — prevents stampeding the ARC runner pool if 10 issues all cite one mega-issue. (Leftover ready issues keep `queued-solve` until picked up, or can be capped clearly in job summary.)

### Check 4: What happens if a chained solve fails?

Because `queued-solve` was deleted when `#176` was claimed:
1. No infinite retry loop occurs.
2. The normal sticky status comment (`<!-- agentrunner:status -->`) records the `failed` row with its `[Session]` link and `[WIP patch]` artifact.
3. A human can inspect and trigger `/solve resume` as usual.

### Check 5: `dry-run: true` rollout

Mirror `reusable-sync-prs.yml`: ship `reusable-chain-issues.yml` with `dry-run` support so operators can watch what `find_ready` *would* unblock and claim in `$GITHUB_STEP_SUMMARY` before flipping `dry-run: false`.

---

## 5. Sketch of Workflow & Helper Wiring

### Caller (`.github/workflows/agent-chain-issues.yml`)

```yaml
name: Agent Chain Issues

on:
  issues:
    types: [closed]
  workflow_dispatch:
    inputs:
      issue_number:
        description: Closed issue number to check dependents for
        required: true
        type: string
      dry_run:
        description: Log candidate unblocked issues without mutating or solving
        required: false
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
      github.event_name == 'workflow_dispatch' ||
      github.event.issue.state_reason == 'completed'
    uses: wrossmorrow/github-agent-runner/.github/workflows/reusable-chain-issues.yml@v0
    with:
      author-runner: github-agent-runner-author
      closed-issue-number: ${{ inputs.issue_number || github.event.issue.number }}
      dry-run: ${{ inputs.dry_run || false }}
```

### Helper Mode (`actions/workflow-helper`: `mode: find-ready-dependents`)

1. Fetch closed trigger issue; confirm `state == "closed"` and `state_reason == "completed"` (unless `workflow_dispatch` explicitly overrides).
2. Paginate open issues carrying label `queued-solve` (`GET /repos/{owner}/{repo}/issues?state=open&labels=queued-solve&sort=created&direction=asc`).
3. For each candidate issue:
   - Parse `Depends on #N` / `Blocked by #N` from body (excluding fenced code blocks).
   - Skip if the closed trigger issue is not in its dependency list (prevents unrelated `queued-solve` issues from firing on every close).
   - Verify no block labels (`needs-human`, `do-not-merge`).
   - Check *every* dependency issue (`GET /repos/{owner}/{repo}/issues/{dep}`) — cache lookups per run; require `state == "closed"` and `state_reason == "completed"` on all of them (note: skip pull requests or reject PR-number dependencies safely).
   - Verify no open PR already exists for `bot/issue-<N>`.
   - Stop once `max-dispatch` (e.g. 2) ready issues are claimed.
   - If `dry-run == "false"`, claim via `DELETE /repos/{owner}/{repo}/issues/{n}/labels/queued-solve` (skip on 404).
4. Emit `ready_issues` compact JSON array (e.g. `'["176"]'`) + clear markdown table in `$GITHUB_STEP_SUMMARY`.

*(Note on `reusable-solve-issue.yml` vs `reusable-chain-issues.yml`: GitHub Actions does not allow a reusable workflow matrix job to call another reusable workflow `uses: ...` cleanly across dynamic matrices without nesting limits/verbosity, OR wait — GitHub DOES support calling a reusable workflow from a normal workflow matrix, and inside a reusable workflow calling a sibling reusable workflow up to 4 levels deep! Even simpler: extract a composite or invoke `reusable-solve-issue.yml` inside the matrix job, verifying with `actionlint`.)*

---

## 6. How `session-hub` Stays Read-Only

`session-hub` doesn't need any write token or orchestrator logic at all:

1. **Read-only UI hints:** Parse `Depends on #N` / `Blocked by #N` from the open issues it already fetches, and check whether those referenced `#N` issues are open/uncompleted.
2. **UI treatment:** Render a small `blocked by #175` badge on `#176` / `#177` and disable (or show a warning on) the one-click **Solve** button until `#175` is closed, optionally surfacing whether `queued-solve` is applied.
3. **Graceful independence:** Because GitHub Actions owns the actual chaining execution, `1A → 1B → 1C` keeps progressing cleanly even if `session-hub` restarts or isn't open.

---

## 7. Open Questions Before Building

1. **Wait for `merge-bot` vs immediate `issues: [closed]`:** Right after `Closes #N` closes an issue on squash merge onto `main`, is there any git propagation delay before `actions/checkout@v7` in the chained solve sees the newly merged `main` commit? *(Usually instantaneous on GitHub since the merge commit triggers the PR close, so `main` is already updated, worth verifying once live.)*
2. **Label vs comment trigger:** Should claiming also post a brief sticky/timeline comment on `#176` (e.g. `Unblocked by #175; queued-solve claimed by run <url>`) or let `reusable-solve-issue.yml`'s `status_start` comment serve as that trace? *(Letting `solve`'s sticky status comment log `"Triggered automatically after #175 closed"` avoids noisy duplicate comments!)*
3. **Cross-issue context hydration:** When `hydrate_issue.py` prepares `#176`'s prompt and sees `Depends on #175`, would appending a brief note (`Upstream dependencies completed: #175 (PR #180)`) help the agent know those changes are already on `main`? *(Zero extra API cost or 1 PR lookup; high signal for the agent.)*
4. **Periodic sweep for leftover capped issues?** If `max-dispatch: 2` caps a close event with 4 ready issues, should the other 2 wait for a scheduled sweep / manual `/solve`, or should `max-dispatch` default slightly higher (e.g. `3`, throttled by `max-parallel: 2` + ARC `maxRunners`)?
