#!/usr/bin/env python3
"""PR-fix hydration helper.

Ports the PR-fix hydration/loop-guard logic from .github/workflows/agent-fix-pr.yml
into a standalone, unit-tested Python 3 stdlib module (reusing ``gh_api`` and
``status_comment``).

Validates numeric ``pr_number`` and ``max_iterations``, parses ``/fix`` comment
triggers (skipping cleanly with ``skip=true`` on comments that do not start with
``/fix``, e.g. ``/fixthing``), fetches PR metadata, skips closed PRs and fork PRs
(``head.repo.full_name != repo``), and rejects invalid or protected ``head.ref``.
On ``pull_request_review`` events it paginates PR commits via
``gh_api.gh_paginate`` (up to 3 pages / 300 commits), counts follow-up commits by
``agentrunner-bot@users.noreply.github.com`` (subtracting 1 when the first commit is
by the bot) and emits ``skip=true`` once ``fix_rounds >= max_iterations``.

The triggering or latest review body plus up to 16 KB of inline review comments
(``path:line`` + body) are hydrated into the prompt; on ``commented`` reviews the
helper emits ``skip=true`` unless ``[ERROR]`` or ``[WARNING]`` appears in the
combined feedback. The formatted prompt is emitted to ``$GITHUB_OUTPUT`` together
with ``skip``, ``head_ref``, ``base_ref``, ``behind_by`` and ``force_with_lease``.

In ``review`` mode the helper also verifies base-branch freshness via the REST
Compare API (``GET /repos/{repo}/compare/{base_ref}...{head_sha}``, consistent
with the sync-prs pass): when the PR is behind its base (``behind_by > 0``) or
``mergeable_state == "dirty"``, it emits ``force_with_lease="true"`` and injects
a Base Branch Status section instructing the agent to ``git rebase origin/
<base_ref>`` before applying the review fixes (up-to-date, clean PRs stay on
fast-forward pushes with ``force_with_lease="false"``). Compare API failures
fail soft with a ``::warning::`` notice and normal review-fix behavior.

Consecutive kill breaker (#407, review mode only): with ``max_consecutive_failures``
> 0 (env ``MAX_CONSECUTIVE_FAILURES``, default 2; ``0`` disables), hydration counts the
trailing consecutive ``fix`` status rows whose outcome is ``failed`` and whose details
carry an ``[end:max-turns]``/``[end:timeout]`` kill token (``kill_breaker``, shared with
``hydrate_issue``). When the streak reaches the cap, the helper returns ``skip=true``
with a ``::warning::`` notice, adds ``needs-human`` (fail-open) and posts a one-time
scope-split suggestion comment (``<!-- agentrunner:breaker -->`` marker, deduped).
The ``/fix force`` subcommand (or the ``force`` parameter / ``FORCE`` env) bypasses the
breaker for that run; forced runs do not reset the streak. Comment fetch errors fail
open (breaker disabled, run proceeds).

Supports a dedicated conflict-resolution mode (``fix-mode: conflicts`` for
``workflow_dispatch`` or the ``/fix sync`` / ``/fix conflicts`` subcommands on
``issue_comment`` triggers): skips closed PRs, fork PRs, protected head branches
and PRs carrying ``needs-human`` / ``do-not-merge`` labels, inspects PR
``mergeable_state`` (retrying up to 3 times with short backoff while GitHub
computes mergeability), skips when the PR is not ``dirty``, enforces a
conflict-fix cap (counted from sticky status rows with stage ``sync`` or
``conflict-fix``; dedicated ``max-conflict-rounds`` input, default 2) and emits
``force_with_lease="true"`` with a focused rebase/conflict-resolution prompt
(the agent must not push manually; ``agentrunnerd`` pushes with --force-with-lease).

Supports the ``/fix resume [run-id] [extra guidance]`` subcommand (and an optional
``resume-run-id`` input on ``workflow_dispatch``): when resume is requested it queries
the ``agent-wip-pr-<N>-*`` WIP artifacts uploaded by a prior failed run
(``GET /repos/{repo}/actions/artifacts``, paginated), emits ``resume_artifact_id``/``resume_artifact_name``/
``resume_run_id`` outputs, and appends a resume section to the hydrated instructions.
Artifact discovery fails open (HTTP 403 / no matches): warnings are printed and the
run continues with clean-slate, empty resume outputs.

On the cap-reached skip path (review mode only) the helper also accounts for the
opt-in escalation budget (#400): with ``escalation-rounds > 0`` it paginates the
PR's issue comments and counts sticky status rows with stage ``escalate``/
``escalated-fix`` whose outcome is not ``started``/``skipped``, emitting
``escalation_available="true"``/``prior_escalations="<n>"`` when the lifetime
count is still below the budget, else ``escalation_available="false"``. Comment
fetching fails open to ``0``. The two keys are always present (default
``escalation_available="false"`` / ``prior_escalations="0"`` when the budget is
disabled), so downstream consumers can rely on them existing.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import time
import urllib.error
from typing import Any

from gh_api import GhClient, write_github_output
from kill_breaker import check_kill_breaker, post_breaker_notice
from kill_breaker import status_row_outcome, status_row_stage
from status_comment import MARKER as STATUS_MARKER
from status_comment import parse_rows as parse_status_rows

DEFAULT_VERIFY_COMMAND = "just check"
PROTECTED_BRANCHES = frozenset({"main", "master", "head"})
_UNSAFE_REF_RE = re.compile(r"^(-.*|/.*|.*/|.*\.|.*\.\..*|.*//.*)$")
_SAFE_REF_RE = re.compile(r"^[A-Za-z0-9._/-]+$")
_WIP_ARTIFACT_NAME_RE = re.compile(r"^agent-wip-pr-(\d+)-(\d+)-(\d+)$")
MAX_ARTIFACT_PAGES = 10  # up to 300 recent artifacts scanned
BOT_EMAIL = "agentrunner-bot@users.noreply.github.com"
MAX_COMMITS_PAGES = 3
MAX_INLINE_COMMENT_BYTES = 16000
_REVIEW_COMMENT_MARKER_RE = re.compile(r"\[(?:ERROR|WARNING)\]", re.IGNORECASE)
_REVIEW_STATE_RE = re.compile(r"^(changes_requested|commented)$", re.IGNORECASE)
FIX_MODES = frozenset({"review", "conflicts"})
CONFLICT_STAGES = frozenset({"sync", "conflict-fix"})
ESCALATION_STAGES = frozenset({"escalate", "escalated-fix"})
SKIP_LABELS = frozenset({"needs-human", "do-not-merge"})
MAX_MERGEABLE_RETRIES = 3
MERGEABLE_BACKOFF_SECONDS = (0.5, 1.0, 2.0)
DEFAULT_MAX_CONSECUTIVE_FAILURES = "2"
_BREAKER_STAGE = "fix"


def validate_ref(ref: str) -> str:
    """Validate a ref name (branch or head ref). Raises ``ValueError`` on any violation."""
    if _UNSAFE_REF_RE.match(ref):
        raise ValueError(f"invalid PR head ref: {ref}")
    if not _SAFE_REF_RE.match(ref):
        raise ValueError(f"invalid PR head ref characters: {ref}")
    if ref.lower() in PROTECTED_BRANCHES:
        raise ValueError(f"refusing protected PR head branch: {ref}")
    return ref


def parse_trigger(comment_body: str | None, command: str) -> tuple[str, str | None, str | None, bool] | None:
    """Extract extra guidance, resume intent, the fix subcommand and the force flag.

    Returns ``(guidance, resume_run_id, subcommand, force)`` where ``resume_run_id`` is
    ``None`` when the trigger carries no ``resume`` subcommand, else the pinned numeric
    run id (or "" when no run id was given), ``subcommand`` is ``"sync"`` /
    ``"conflicts"`` when the trigger opens with one of those subcommands (selecting the
    conflict-resolution mode), else ``None`` (``"force"`` is consumed and reported via
    the ``force`` flag, not as a subcommand), and ``force`` is ``True`` when the trigger
    opens with the ``force`` subcommand (bypassing the consecutive-kill breaker).
    Returns ``None`` when the comment does not start with ``/<command>`` followed by a
    space, tab, newline or end of body (skip cleanly). The trigger must appear at the
    very start of the body, mirroring the workflow-level \`startsWith\` gate, so a
    trigger later in the body is not hydrated. Guidance can still carry a
    multi-line remainder.
    """
    body = comment_body or ""
    pattern = re.compile(rf"^/{command}(?=[ \t\r\n]|$)")
    m = pattern.match(body)
    if m is None:
        return None
    lines = body.split("\n")
    lines[0] = re.sub(rf"^/{command}[ \t]*", "", lines[0])
    rest = "\n".join(lines).strip()
    subcommand = None
    sm = re.match(r"^(sync|conflicts)(?=[ \t\r\n]|$)", rest)
    if sm:
        subcommand = sm.group(1)
        rest = rest[sm.end():].lstrip(" \t\r\n")
    force = False
    fm = re.match(r"^force(?=[ \t\r\n]|$)", rest)
    if fm:
        force = True
        rest = rest[fm.end():].lstrip(" \t\r\n")
    resume_run_id = None
    rm = re.match(r"^resume(?=[ \t\r\n]|$)", rest)
    if rm:
        rest = rest[rm.end():].lstrip(" \t\r\n")
        rid_m = re.match(r"^([0-9]+)(?=[ \t\r\n]|$)", rest)
        if rid_m:
            resume_run_id = rid_m.group(1)
            rest = rest[rid_m.end():].lstrip(" \t\r\n")
        else:
            resume_run_id = ""
    return rest, resume_run_id, subcommand, force


def _format_artifact_error(exc: Exception) -> str:
    """Format a fail-open artifact-discovery error line (mentions actions: read on 403)."""
    if isinstance(exc, urllib.error.HTTPError):
        if exc.code == 403:
            return (
                "HTTP 403: could not list WIP artifacts (actions: read permission is "
                "needed on GITHUB_TOKEN)"
            )
        return f"HTTP {exc.code}: could not list WIP artifacts"
    msg = str(exc).strip() or type(exc).__name__
    return f"could not list WIP artifacts: {msg}"


def discover_resume_artifact(client: Any, repo: str, *, kind: str, number: str, run_id: str = "") -> tuple[dict[str, Any] | None, str]:
    """Find the latest non-expired WIP artifact for ``kind`` / ``number``.

    Queries ``GET /repos/{repo}/actions/artifacts?per_page=30&page=<N>``,
    paginating up to ``MAX_ARTIFACT_PAGES`` pages so repos with many recent
    artifacts are not truncated to the first page. When ``run_id`` is given,
    candidates are pinned to ``-<run_id>-`` in the artifact name or
    ``workflow_run.id == run_id``. Otherwise the most recently created candidate is
    picked. Returns ``(artifact, error)``: on API failure ``(None, message)``; on no
    match ``(None, "")``; on success ``(artifact, "")``.
    """
    artifacts = []
    try:
        for page in range(1, MAX_ARTIFACT_PAGES + 1):
            resp = client.request(
                f"https://api.github.com/repos/{repo}/actions/artifacts"
                f"?per_page=30&page={page}"
            )
            page_artifacts = resp.get("artifacts") if isinstance(resp, dict) else None
            if not isinstance(page_artifacts, list):
                return None, "unexpected artifacts API response shape"
            artifacts.extend(page_artifacts)
            if len(page_artifacts) < 30:
                break
    except Exception as exc:  # fail open on any API/network error
        return None, _format_artifact_error(exc)
    prefix = f"agent-wip-{kind}-{number}-"
    candidates = []
    for artifact in artifacts:
        if not isinstance(artifact, dict):
            continue
        name = str(artifact.get("name") or "")
        if not name.startswith(prefix):
            continue
        if artifact.get("expired") or artifact.get("expired_at"):
            continue
        candidates.append(artifact)
    if run_id:
        run_id = str(run_id)
        candidates = [
            a for a in candidates
            if _resume_run_id_from_artifact(a) == run_id
            or str(((a.get("workflow_run") or {}).get("id")) or "") == run_id
        ]
    if not candidates:
        return None, ""
    candidates.sort(key=lambda a: str(a.get("created_at") or ""), reverse=True)
    return candidates[0], ""


def _resume_run_id_from_artifact(artifact: dict[str, Any], fallback: str = "") -> str:
    name = str(artifact.get("name") or "")
    m = _WIP_ARTIFACT_NAME_RE.match(name)
    if m:
        return m.group(2)
    wf = artifact.get("workflow_run") or {}
    wid = str((wf.get("id") if isinstance(wf, dict) else "") or "")
    return wid or fallback


def fetch_pr(client: Any, repo: str, pr_number: str | int) -> dict[str, Any]:
    api_base = f"https://api.github.com/repos/{repo}"
    return client.request(f"{api_base}/pulls/{pr_number}")


def fetch_commits(client: Any, repo: str, pr_number: str | int) -> list[dict[str, Any]]:
    """Paginate PR commits (up to 3 pages / 300 commits)."""
    api_base = f"https://api.github.com/repos/{repo}"
    return client.paginate(f"{api_base}/pulls/{pr_number}/commits", page_size=100, max_pages=MAX_COMMITS_PAGES)


def commit_email(commit: Any) -> str:
    commit_obj = commit.get("commit") if isinstance(commit, dict) else None
    author = (commit_obj or {}).get("author") if isinstance(commit_obj, dict) else None
    return (author or {}).get("email", "") if isinstance(author, dict) else ""


def count_conflict_rounds(comments: Any) -> int:
    """Count completed/failed sticky status rows with stage ``sync``/``conflict-fix``.

    Prior conflict-resolution rounds are recorded by the status-comment helper as
    rows in the PR's sticky comment (identified by the ``<!-- agentrunner:status -->``
    marker). In-progress (``started``) and no-op (``skipped``) rows are excluded so
    parallel status updates do not double-count a single attempt. Returns 0 when no
    sticky comment exists or it has no counted conflict rows.
    """
    for comment in comments or []:
        if not isinstance(comment, dict):
            continue
        body = comment.get("body") or ""
        if STATUS_MARKER not in body:
            continue
        rows = parse_status_rows(body)
        return sum(
            1 for row in rows
            if status_row_stage(row) in CONFLICT_STAGES
            and status_row_outcome(row) not in ("started", "skipped")
        )
    return 0


def count_escalation_rounds(comments: Any) -> int:
    """Count completed/failed sticky status rows with stage ``escalate``/``escalated-fix``.

    Prior escalation rounds are recorded by the status-comment helper as rows in
    the PR's sticky comment (identified by the ``<!-- agentrunner:status -->``
    marker). In-progress (``started``) and no-op (``skipped``) rows are excluded so
    parallel status updates do not double-count a single attempt. This is the
    lifetime per-PR escalation counter backing the cap-reached escalation budget
    (#399 decision 5). Returns 0 when no sticky comment exists or it has no
    counted escalation rows.
    """
    for comment in comments or []:
        if not isinstance(comment, dict):
            continue
        body = comment.get("body") or ""
        if STATUS_MARKER not in body:
            continue
        rows = parse_status_rows(body)
        return sum(
            1 for row in rows
            if status_row_stage(row) in ESCALATION_STAGES
            and status_row_outcome(row) not in ("started", "skipped")
        )
    return 0


def fetch_pr_with_retries(client: Any, repo: str, pr_number: str | int, *,
                         max_retries: int = MAX_MERGEABLE_RETRIES,
                         backoff: tuple[float, ...] = MERGEABLE_BACKOFF_SECONDS) -> dict[str, Any]:
    """Fetch the PR, retrying up to ``max_retries`` times while mergeability is unknown.

    GitHub computes mergeability asynchronously, so ``mergeable_state`` starts as
    ``None``/``unknown``; re-fetch with a short backoff to let it settle. The final
    (still unknown) PR is returned unchanged so the caller can skip with a notice.
    """
    pr = fetch_pr(client, repo, pr_number)
    for attempt in range(max_retries):
        if (pr.get("mergeable_state") or "") not in ("", "unknown"):
            return pr
        time.sleep(backoff[min(attempt, len(backoff) - 1)])
        pr = fetch_pr(client, repo, pr_number)
    return pr


def fetch_latest_review(client: Any, repo: str, pr_number: str | int) -> dict[str, Any]:
    """Return the latest CHANGES_REQUESTED or COMMENTED review as a dict (or ``{}``).

    Deliberately fetches a single 100-item page (same as the original shell logic);
    PRs with more than 100 reviews hydrate only the first page.
    """
    api_base = f"https://api.github.com/repos/{repo}"
    reviews = client.request(f"{api_base}/pulls/{pr_number}/reviews?per_page=100")
    matches = [
        r for r in (reviews or [])
        if isinstance(r, dict) and _REVIEW_STATE_RE.match(str(r.get("state") or ""))
    ]
    return matches[-1] if matches else {}


def fetch_review_comments(client: Any, repo: str, pr_number: str | int, review_id: str) -> list[dict[str, Any]]:
    """Fetch the review's inline comments.

    Deliberately fetches a single 100-item page (same as the original shell logic);
    reviews with more than 100 inline comments hydrate only the first page.
    """
    api_base = f"https://api.github.com/repos/{repo}"
    comments = client.request(f"{api_base}/pulls/{pr_number}/reviews/{review_id}/comments?per_page=100")
    return comments if isinstance(comments, list) else []


def format_review_comments(comments: list[dict[str, Any]] | None, max_bytes: int = MAX_INLINE_COMMENT_BYTES) -> str:
    """Format inline review comments (``path:line`` + body), capped at ``max_bytes``."""
    out = []
    for c in comments or []:
        if not isinstance(c, dict):
            continue
        path = c.get("path") or "unknown"
        line = c.get("line")
        if line is None or line is False:
            line = c.get("original_line")
        if line is None or line is False:
            line = 0
        body = c.get("body") or ""
        out.append(f"- {path}:{line}\n{body}\n")
    md = "".join(out)
    data = md.encode("utf-8")
    if len(data) > max_bytes:
        md = data[:max_bytes].decode("utf-8", errors="ignore")
    return md


def fetch_base_freshness(client: Any, repo: str, pr: dict[str, Any]) -> tuple[int, str]:
    """Return ``(behind_by, note)`` from the REST Compare API (fails soft).

    Compares ``base.ref`` against ``head.sha`` — using the SHA avoids ref-name
    URL-encoding concerns (same approach as the sync-prs pass, #174/#175). On any
    HTTP/parse error returns ``(0, detail)`` with ``detail`` starting with
    ``compare check failed`` so the caller can warn and proceed with normal
    review-fix behavior instead of aborting.
    """
    api_base = f"https://api.github.com/repos/{repo}"
    base_ref = str(((pr.get("base") or {}).get("ref")) or "")
    head_sha = str(((pr.get("head") or {}).get("sha")) or "")
    try:
        data = client.request(f"{api_base}/compare/{base_ref}...{head_sha}")
    except Exception as exc:
        return 0, f"compare check failed: {type(exc).__name__}: {exc}"
    if not isinstance(data, dict):
        return 0, "compare check failed: unexpected response"
    behind_by = data.get("behind_by")
    if not isinstance(behind_by, int) or isinstance(behind_by, bool):
        return 0, "compare check failed: missing behind_by"
    return behind_by, f"behind_by={behind_by}"


def build_base_status_section(*, base_ref: str, behind_by: int, mergeable_state: str,
                              verify_command: str) -> str:
    """Build the Base Branch Status prompt section for behind/dirty review-fix runs."""
    facts = []
    if behind_by > 0:
        facts.append(f"The PR branch is {behind_by} commit(s) behind `origin/{base_ref}`.")
    if mergeable_state == "dirty":
        facts.append("The PR has merge conflicts (`mergeable_state=dirty`) against the base branch.")
    parts = [
        "Base Branch Status:\n",
        *facts,
        "- Before applying the review fixes below, rebase the PR branch onto the latest base: "
        f"`git rebase origin/{base_ref}` and resolve any conflicts, preserving the intent of "
        "both sides; do not make unrelated edits.\n",
        f"- Then apply the requested review fixes and run `{verify_command}`.\n",
        "- Do not push; leave the review fixes in the working tree (or committed on top of the "
        "rebase) so `agentrunnerd` validates the combined diff and pushes with "
        "`--force-with-lease`.\n",
    ]
    return "\n".join(parts) + "\n"


def build_prompt(*, pr_number: str | int, pr_url: str, pr_title: str, head_ref: str, base_ref: str, review_user: str, review_state: str,
                 review_body: str, review_comments_md: str, extra: str, verify_command: str, resume_section: str = "",
                 base_status_section: str = "") -> str:
    """Build the formatted PR-fix prompt for the agent."""
    parts = [
        f"Address the review feedback on Pull Request #{pr_number} ({pr_url}).\n\n",
        f"Title: {pr_title}\n",
        f"Target branch: {head_ref} (base: {base_ref})\n\n",
    ]
    if base_status_section:
        parts.append(f"{base_status_section}\n")
    if resume_section:
        parts.append(f"{resume_section}\n\n")
    if review_user or review_state:
        parts.append(f"Latest review ({review_state or 'unknown'} by {review_user or 'unknown'}):\n")
    if review_body:
        parts.append(f"{review_body}\n\n")
    if review_comments_md:
        parts.append(f"Inline review comments:\n{review_comments_md}\n")
    if extra:
        parts.append(f"Additional maintainer guidance:\n{extra}\n\n")
    parts.append(
        "Requirements:\n"
        "- If the `session-history` MCP server is available, call `list_sessions` and `get_session_summary` "
        "for this repo/PR so you have context on earlier attempts before making edits.\n"
        "- Make minimal, clean, well-tested changes scoped strictly to the review findings and PR scope.\n"
        "- Add or update unit tests covering any behavioral fixes.\n"
        f"- Run `{verify_command}` (and any other relevant local verification) before finishing.\n"
        "- Do not commit, push, or open a PR manually; `agentrunnerd` handles committing and pushing to the existing PR branch.\n"
    )
    return "".join(parts)


def build_conflict_prompt(*, pr_number: str | int, pr_url: str, pr_title: str, head_ref: str, base_ref: str,
                         extra: str, verify_command: str, resume_section: str = "") -> str:
    """Build the focused conflict-resolution prompt for the agent."""
    parts = [
        f"Resolve merge conflicts on Pull Request #{pr_number} ({pr_url}).\n\n",
        f"Title: {pr_title}\n",
        f"Target branch: {head_ref} (base: {base_ref})\n\n",
    ]
    if resume_section:
        parts.append(f"{resume_section}\n\n")
    parts.append(
        "This PR is in a conflicted (`dirty`) state against `origin/" + base_ref + "`.\n\n"
    )
    if extra:
        parts.append(f"Additional maintainer guidance:\n{extra}\n\n")
    parts.append(
        "Requirements:\n"
        f"- Fetch and rebase the head branch onto the base branch: `git fetch origin {base_ref} && git rebase origin/{base_ref}` "
        f"(if `git fetch` fails without credentials because checkout already fetched `origin/{base_ref}`, run `git rebase origin/{base_ref}` directly).\n"
        "- Resolve ONLY the merge conflicts, preserving the intent of both sides; do not make unrelated edits or refactors.\n"
        "- If the `session-history` MCP server is available, call `list_sessions` and `get_session_summary` "
        "for this repo/PR so you have context on earlier attempts before making edits.\n"
        "- After the rebase completes, validate your changes consistent with the diff: "
        "for docs/comments run only formatting/compile checks; "
        "for localized code conflicts run targeted package tests; "
        f"for shared/cross-package code run the full `{verify_command}`.\n"
        "- Do NOT commit, push, or open a PR manually; `agentrunnerd` validates the diff and pushes with `--force-with-lease`.\n"
    )
    return "".join(parts)


def _skip_vals(notice: str, force_with_lease: str = "false", *,
               resolved_fix_mode: str = "review", cap_reached: str = "false") -> dict[str, Any]:
    """Build the standard skip-output dict (with no head/base/instructions)."""
    return {
        "skip": "true",
        "head_ref": "",
        "base_ref": "",
        "instructions": "",
        "resume_artifact_id": "",
        "resume_artifact_name": "",
        "resume_run_id": "",
        "force_with_lease": force_with_lease,
        "behind_by": "0",
        "resolved_fix_mode": resolved_fix_mode,
        "cap_reached": cap_reached,
        "escalation_available": "false",
        "prior_escalations": "0",
        "notice": notice,
    }


def _resume_artifacts(client: Any, repo: str, pr_raw: str, resume_requested: bool,
                      pinned_run_id: str) -> tuple[str, str, str, str, str]:
    """Resolve the optional resume-artifact section for a fix run.

    Returns ``(artifact_id, artifact_name, run_id_out, section, notice)``; the resume
    section is empty when not resuming. Artifact discovery fails open.
    """
    if not resume_requested:
        return "", "", "", "", ""
    artifact, err = discover_resume_artifact(
        client, repo, kind="pr", number=pr_raw, run_id=pinned_run_id
    )
    if artifact is None:
        if err:
            return "", "", "", "", f"::warning::{err}; continuing without resume (clean-slate run)."
        return "", "", "", "", (
            f"::warning::No matching WIP artifact found for PR #{pr_raw}"
            + (f" (run-id {pinned_run_id})" if pinned_run_id else "")
            + "; continuing without resume (clean-slate run)."
        )
    artifact_id = str(artifact.get("id") or "")
    artifact_name = str(artifact.get("name") or "")
    run_id_out = _resume_run_id_from_artifact(artifact, pinned_run_id)
    section = (
        f"Resume: a WIP artifact from a prior failed run exists for this PR (WIP artifact {artifact_name}, "
        f"run {run_id_out or 'unknown'}). Inspect `git status` / `git diff` (and the `session-history` "
        "MCP server if available) before finishing, then run the verification command. If prior partial "
        "edits are not present in the tree, re-do the work rather than assuming they exist."
    )
    return artifact_id, artifact_name, run_id_out, section, ""


def hydrate_pr_fix(*, repo: str, pr_number: str | int, max_iterations: str | int = 3, event_name: str = "workflow_dispatch",
                   comment_body: str = "", extra_instructions: str = "", review_id: str = "", review_state: str = "",
                   review_user: str = "", review_body: str = "", verify_command: str = DEFAULT_VERIFY_COMMAND,
                   token: str = "", gh: Any = None, resume_run_id: str = "",
                   fix_mode: str = "review", max_conflict_rounds: str | int = "2",
                   escalation_rounds: str | int = "0",
                   max_consecutive_failures: str | int = DEFAULT_MAX_CONSECUTIVE_FAILURES,
                   force: bool = False) -> dict[str, Any]:
    """Hydrate the PR-fix context for the agent.

    Returns the outputs dict (``skip``, ``head_ref``, ``base_ref``, ``instructions``,
    ``force_with_lease``, ``resolved_fix_mode``, ``cap_reached``,
    ``escalation_available``, ``prior_escalations``, plus an optional
    ``notice``) — ``skip`` is always "true"/"false". Raises ``ValueError`` for
    non-numeric ``pr_number``/``max_iterations``/``max_conflict_rounds``/
    ``escalation_rounds``/``max_consecutive_failures``, an unknown ``fix_mode``,
    or an invalid head ref; protected
    head refs skip with a
    ``::warning::`` notice in ``conflicts`` mode and raise ``ValueError`` in
    ``review`` mode. ``notice`` is a print-ready GitHub annotation line.
    """
    fix_mode = (fix_mode or "review").strip().lower() or "review"
    if fix_mode not in FIX_MODES:
        raise ValueError(f"fix_mode must be 'review' or 'conflicts', got: {fix_mode!r}")

    pr_raw = str(pr_number or "").strip()
    if not re.fullmatch(r"[0-9]+", pr_raw):
        raise ValueError(f"pr_number must be numeric, got: {pr_raw!r}")
    max_raw = str(max_iterations or "").strip()
    if not re.fullmatch(r"[0-9]+", max_raw):
        raise ValueError(f"max_iterations must be numeric, got: {max_raw!r}")
    max_iter = int(max_raw)
    max_conflict_raw = str(max_conflict_rounds or "").strip()
    if not re.fullmatch(r"[0-9]+", max_conflict_raw):
        raise ValueError(f"max_conflict_rounds must be numeric, got: {max_conflict_raw!r}")
    max_conflict = int(max_conflict_raw)
    escalation_raw = str(escalation_rounds if escalation_rounds is not None else "").strip()
    if not re.fullmatch(r"[0-9]+", escalation_raw):
        raise ValueError(f"escalation_rounds must be numeric, got: {escalation_raw!r}")
    escalation_budget = int(escalation_raw)
    breaker_raw = str(max_consecutive_failures if max_consecutive_failures is not None else "").strip()
    if not re.fullmatch(r"[0-9]+", breaker_raw):
        raise ValueError(f"max_consecutive_failures must be numeric, got: {breaker_raw!r}")
    max_consecutive = int(breaker_raw)

    extra = (extra_instructions or "").strip()
    resume_requested = False
    pinned_run_id = ""
    if event_name == "issue_comment":
        parsed = parse_trigger(comment_body, "fix")
        if parsed is None:
            return _skip_vals("::notice::Skipping comment that does not start with /fix.",
                              resolved_fix_mode=fix_mode)
        extra, parsed_run_id, subcommand, forced = parsed
        if subcommand in ("sync", "conflicts"):
            fix_mode = "conflicts"
        if parsed_run_id is not None:
            resume_requested = True
            pinned_run_id = parsed_run_id
        force = force or forced
    else:
        pinned_run_id = (resume_run_id or "").strip()
        if pinned_run_id and not re.fullmatch(r"[0-9]+", pinned_run_id):
            raise ValueError(f"resume_run_id must be numeric, got: {pinned_run_id!r}")
        resume_requested = bool(pinned_run_id)

    client = gh or GhClient(token)
    pr = fetch_pr(client, repo, pr_raw)

    state = pr.get("state")
    if state != "open":
        return _skip_vals(f"::notice::Skipping PR #{pr_raw} because state is {state}.",
                          resolved_fix_mode=fix_mode)

    head = pr.get("head") or {}
    head_repo = (head.get("repo") or {}).get("full_name", "")
    if head_repo != repo:
        return _skip_vals(f"::warning::Refusing to push to fork PR head repository: {head_repo}",
                          resolved_fix_mode=fix_mode)

    head_ref = head.get("ref", "")
    base_ref = (pr.get("base") or {}).get("ref") or "main"
    pr_title = pr.get("title", "")
    pr_url = pr.get("html_url", "")

    if fix_mode == "conflicts":
        return _hydrate_conflicts(
            client=client, repo=repo, pr=pr, pr_raw=pr_raw, head_ref=head_ref, base_ref=base_ref,
            pr_title=pr_title, pr_url=pr_url, extra=extra, verify_command=verify_command,
            max_conflict_rounds_raw=max_conflict_raw, max_conflict=max_conflict,
            resume_requested=resume_requested, pinned_run_id=pinned_run_id,
        )

    validate_ref(head_ref)

    # Consecutive kill breaker (#407): a timeout/maxTurns kill never pushes a
    # commit, so identical re-runs never trip the commit-count fix cap. Count
    # trailing consecutive kill-token failed `fix` rows and stand down when the
    # cap is reached (`/fix force` / force=True / cap 0 bypasses).
    tripped, streak, breaker_comments = check_kill_breaker(
        client, repo, pr_raw, stage=_BREAKER_STAGE,
        max_consecutive=max_consecutive, force=force,
    )
    if tripped:
        warn = post_breaker_notice(
            client, repo, pr_raw, kind="pull request", command="/fix",
            stage=_BREAKER_STAGE, streak=streak, comments=breaker_comments,
        )
        vals = _skip_vals(
            f"::warning::kill breaker: {streak} consecutive `{_BREAKER_STAGE}` run(s) ended by a "
            f"timeout/maxTurns kill, reaching the cap ({max_consecutive}); skipping the identical "
            "re-run and adding needs-human. Split the scope or re-run with `/fix force` to bypass.",
            resolved_fix_mode=fix_mode,
        )
        vals["head_ref"] = head_ref
        vals["base_ref"] = base_ref
        if warn:
            vals["notice"] = f"{vals['notice']}\n{warn}"
        return vals

    if event_name == "pull_request_review":
        commits = fetch_commits(client, repo, pr_raw)
        bot_count = 0
        first_email = ""
        if commits:
            first_email = commit_email(commits[0])
        for c in commits:
            if commit_email(c) == BOT_EMAIL:
                bot_count += 1
        fix_rounds = bot_count
        if first_email == BOT_EMAIL and bot_count > 0:
            fix_rounds = bot_count - 1
        if fix_rounds >= max_iter:
            escalation_available = "false"
            prior_escalations_out = "0"
            if escalation_budget > 0:
                # Opt-in escalation budget accounting (#400): count the lifetime
                # per-PR escalation rounds from sticky status rows and tell the
                # caller whether the escalation stage still has budget.
                try:
                    issue_comments = client.paginate(
                        f"https://api.github.com/repos/{repo}/issues/{pr_raw}/comments",
                        max_pages=5,
                    )
                    prior_escalations = count_escalation_rounds(issue_comments)
                except Exception:
                    prior_escalations = 0  # fail open on comment counting errors
                prior_escalations_out = str(prior_escalations)
                escalation_available = "true" if prior_escalations < escalation_budget else "false"
            vals = _skip_vals(f"::warning::PR #{pr_raw} reached autonomous fix cap "
                              f"({fix_rounds}/{max_raw}); add /fix manually or assign needs-human.",
                              resolved_fix_mode=fix_mode, cap_reached="true")
            vals["head_ref"] = head_ref
            vals["base_ref"] = base_ref
            vals["escalation_available"] = escalation_available
            vals["prior_escalations"] = prior_escalations_out
            return vals

    review_id = (review_id or "").strip()
    review_state = (review_state or "").strip()
    review_user = (review_user or "").strip()
    review_body = review_body or ""
    if not review_id:
        latest = fetch_latest_review(client, repo, pr_raw)
        review_id = str(latest.get("id", "") or "")
        if not review_state:
            review_state = latest.get("state", "") or ""
        if not review_user:
            review_user = ((latest.get("user") or {}).get("login", "")) or ""
        if not review_body:
            review_body = latest.get("body", "") or ""

    review_comments_md = ""
    if review_id:
        comments = fetch_review_comments(client, repo, pr_raw, review_id)
        review_comments_md = format_review_comments(comments)

    if event_name == "pull_request_review" and (review_state or "").lower() == "commented":
        combined_feedback = f"{review_body}\n{review_comments_md}"
        if not _REVIEW_COMMENT_MARKER_RE.search(combined_feedback):
            return _skip_vals("::notice::Skipping commented review without [ERROR] or [WARNING] findings.",
                              resolved_fix_mode=fix_mode)

    resume_artifact_id, resume_artifact_name, resume_run_id_out, resume_section, notice = _resume_artifacts(
        client, repo, pr_raw, resume_requested, pinned_run_id
    )

    # Base-branch freshness: when the PR is behind its base or dirty, the agent
    # rebases onto origin/<base_ref> before applying review fixes and the runner
    # pushes with --force-with-lease. head_ref is guaranteed non-protected here
    # because validate_ref() above rejects protected refs in review mode.
    mergeable_state = str(pr.get("mergeable_state") or "")
    behind_by, compare_note = fetch_base_freshness(client, repo, pr)
    if compare_note.startswith("compare check failed"):
        print(f"::warning::PR #{pr_raw} base freshness check skipped ({compare_note}); "
              "proceeding with normal review-fix behavior.")
        behind_by = 0
    is_dirty = mergeable_state == "dirty"
    needs_rebase = behind_by > 0 or is_dirty
    force_with_lease = "true" if needs_rebase else "false"

    verify = (verify_command or DEFAULT_VERIFY_COMMAND).strip() or DEFAULT_VERIFY_COMMAND
    base_status_section = ""
    if needs_rebase:
        base_status_section = build_base_status_section(
            base_ref=base_ref, behind_by=behind_by, mergeable_state=mergeable_state,
            verify_command=verify,
        )

    prompt = build_prompt(
        pr_number=pr_raw,
        pr_url=pr_url,
        pr_title=pr_title,
        head_ref=head_ref,
        base_ref=base_ref,
        review_user=review_user,
        review_state=review_state,
        review_body=review_body,
        review_comments_md=review_comments_md,
        extra=extra,
        verify_command=verify,
        resume_section=resume_section,
        base_status_section=base_status_section,
    )
    vals = {"skip": "false", "head_ref": head_ref, "base_ref": base_ref, "instructions": prompt,
            "resume_artifact_id": resume_artifact_id,
            "resume_artifact_name": resume_artifact_name,
            "resume_run_id": resume_run_id_out,
            "force_with_lease": force_with_lease,
            "behind_by": str(behind_by),
            "resolved_fix_mode": "review",
            "cap_reached": "false",
            "escalation_available": "false",
            "prior_escalations": "0"}
    if notice:
        vals["notice"] = notice
    return vals


def _hydrate_conflicts(*, client: Any, repo: str, pr: dict[str, Any], pr_raw: str,
                       head_ref: str, base_ref: str, pr_title: str, pr_url: str,
                       extra: str, verify_command: str, max_conflict_rounds_raw: str,
                       max_conflict: int, resume_requested: bool,
                       pinned_run_id: str) -> dict[str, Any]:
    """Hydrate the conflict-resolution prompt for a dirty PR (fix-mode: conflicts).

    Skips (skip=true with a clear notice) closed PRs, fork PRs, protected head branches
    and PRs carrying ``needs-human`` / ``do-not-merge`` labels, retries while
    ``mergeable_state`` is still computing (max 3 retries with short backoff), skips
    when the PR is not ``dirty``, and enforces the conflict-fix cap (counted from
    sticky status rows with stage ``sync``/``conflict-fix``). Emits
    ``force_with_lease="true"`` with a focused rebase/conflict-resolution prompt.
    """
    try:
        validate_ref(head_ref)
    except ValueError as exc:
        return _skip_vals(f"::warning::Skipping PR #{pr_raw}: {exc}", resolved_fix_mode="conflicts")

    labels = {
        (lb or {}).get("name", "")
        for lb in (pr.get("labels") or [])
        if isinstance(lb, dict)
    }
    blocked = sorted(labels & SKIP_LABELS)
    if blocked:
        return _skip_vals(f"::notice::Skipping PR #{pr_raw}: carrying blocking label(s): "
                          f"{', '.join(blocked)}.", resolved_fix_mode="conflicts")

    pr = fetch_pr_with_retries(client, repo, pr_raw)
    mergeable_state = str(pr.get("mergeable_state") or "")
    if mergeable_state in ("", "unknown"):
        return _skip_vals(f"::notice::Skipping PR #{pr_raw}: mergeable_state is still "
                          f"unknown after {MAX_MERGEABLE_RETRIES} retries; not proceeding.",
                          resolved_fix_mode="conflicts")
    if mergeable_state != "dirty":
        return _skip_vals(f"::notice::Skipping PR #{pr_raw}: mergeable_state is "
                          f"'{mergeable_state}' (nothing for the conflict fixer to do).",
                          resolved_fix_mode="conflicts")

    prior_rounds = 0
    try:
        issue_comments = client.paginate(
            f"https://api.github.com/repos/{repo}/issues/{pr_raw}/comments", max_pages=5
        )
        prior_rounds = count_conflict_rounds(issue_comments)
    except Exception:
        prior_rounds = 0  # fail open on status-comment counting errors

    if prior_rounds >= max_conflict:
        return _skip_vals(f"::warning::PR #{pr_raw} reached conflict-fix cap "
                          f"({prior_rounds}/{max_conflict_rounds_raw}); add needs-human or "
                          "handle the conflict manually.",
                          resolved_fix_mode="conflicts", cap_reached="true")

    resume_artifact_id, resume_artifact_name, resume_run_id_out, resume_section, notice = _resume_artifacts(
        client, repo, pr_raw, resume_requested, pinned_run_id
    )

    prompt = build_conflict_prompt(
        pr_number=pr_raw,
        pr_url=pr_url,
        pr_title=pr_title,
        head_ref=head_ref,
        base_ref=base_ref,
        extra=extra,
        verify_command=(verify_command or DEFAULT_VERIFY_COMMAND).strip() or DEFAULT_VERIFY_COMMAND,
        resume_section=resume_section,
    )
    vals = {"skip": "false", "head_ref": head_ref, "base_ref": base_ref, "instructions": prompt,
            "resume_artifact_id": resume_artifact_id,
            "resume_artifact_name": resume_artifact_name,
            "resume_run_id": resume_run_id_out,
            "force_with_lease": "true",
            "behind_by": "0",
            "resolved_fix_mode": "conflicts",
            "cap_reached": "false",
            "escalation_available": "false",
            "prior_escalations": "0"}
    if notice:
        vals["notice"] = notice
    return vals


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Hydrate the PR-fix context for the agent.")
    parser.parse_args(argv)

    repo = os.environ.get("REPO", "")
    token = os.environ.get("GH_TOKEN", "")
    event_name = os.environ.get("EVENT_NAME", "").strip() or "workflow_dispatch"
    pr_number = os.environ.get("PR_NUMBER", "").strip()
    max_iterations = os.environ.get("MAX_ITERATIONS", "3").strip() or "3"
    comment_body = os.environ.get("COMMENT_BODY", "")
    extra_instructions = os.environ.get("EXTRA_INSTRUCTIONS", "")
    review_id = os.environ.get("REVIEW_ID", "").strip()
    review_state = os.environ.get("REVIEW_STATE", "").strip()
    review_user = os.environ.get("REVIEW_USER", "").strip()
    review_body = os.environ.get("REVIEW_BODY", "")
    verify_command = os.environ.get("VERIFY_COMMAND", "").strip() or DEFAULT_VERIFY_COMMAND
    resume_run_id = os.environ.get("RESUME_RUN_ID", "").strip()
    fix_mode = os.environ.get("FIX_MODE", "").strip() or "review"
    max_conflict_rounds = os.environ.get("MAX_CONFLICT_ROUNDS", "").strip() or "2"
    escalation_rounds = os.environ.get("ESCALATION_ROUNDS", "").strip() or "0"
    max_consecutive_failures = os.environ.get("MAX_CONSECUTIVE_FAILURES", "").strip() or DEFAULT_MAX_CONSECUTIVE_FAILURES
    force = os.environ.get("FORCE", "").strip().lower() in ("1", "true", "yes", "on")

    try:
        vals = hydrate_pr_fix(
            repo=repo,
            pr_number=pr_number,
            max_iterations=max_iterations,
            event_name=event_name,
            comment_body=comment_body,
            extra_instructions=extra_instructions,
            review_id=review_id,
            review_state=review_state,
            review_user=review_user,
            review_body=review_body,
            verify_command=verify_command,
            token=token,
            resume_run_id=resume_run_id,
            fix_mode=fix_mode,
            max_conflict_rounds=max_conflict_rounds,
            escalation_rounds=escalation_rounds,
            max_consecutive_failures=max_consecutive_failures,
            force=force,
        )
    except ValueError as exc:
        print(f"::error::{exc}")
        return 1

    notice = vals.pop("notice", "")
    if notice:
        print(notice)
    write_github_output(vals)
    return 0


if __name__ == "__main__":
    sys.exit(main())
