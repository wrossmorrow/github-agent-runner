#!/usr/bin/env python3
"""Consecutive kill-breaker helpers shared by hydrate_issue / hydrate_pr_fix.

A timeout or maxTurns kill never pushes a bot commit, so re-running the same
scope after a kill burns another full budget with the expected outcome. The
``status_end`` jobs of the solve/fix workflows record the machine end reason as
an ``[end:max-turns]`` / ``[end:timeout]`` token in the sticky status row's
details cell; this module reads those rows back and counts the trailing
consecutive stage-scoped kill rows so the hydration helpers can stand down
(``skip=true`` + ``needs-human`` + a one-time scope-split suggestion comment)
instead of re-hydrating the identical scope (#407).

Counting rules (per ``stage``, e.g. ``solve`` rows for issues, ``fix`` rows for
review-fix PRs):

- ``failed`` rows whose details carry a kill token extend the trailing streak.
- ``completed`` rows and ``failed`` rows without a kill token reset it to 0.
- ``started`` / ``skipped`` / ``cancelled`` / unrecognized rows are transparent
  (excluded from the count, streak preserved) — notably so the breaker's own
  ``skipped`` status row does not un-trip the breaker on the next dispatch.
- Rows of other stages (``conflict-fix`` / ``sync`` / ``escalate`` / ...) are
  ignored entirely.

Comment fetch errors fail open (breaker disabled, run proceeds) — same
convention as the existing conflict/escalation counters. The label add and the
one-time suggestion comment (own ``<!-- agentrunner:breaker -->`` marker,
deduped against existing comments) are also fail-open.
"""

from __future__ import annotations

import re
from typing import Any

from status_comment import MARKER as STATUS_MARKER
from status_comment import parse_rows as parse_status_rows

BREAKER_MARKER = "<!-- agentrunner:breaker -->"
BREAKER_LABEL = "needs-human"
MAX_COMMENT_PAGES = 5
_KILL_TOKEN_RE = re.compile(r"\[end:(max-turns|timeout)\]")
_STAGE_CELL_RE = re.compile(r"^\s*`([^`]+)`\s*$")


def status_row_stage(row: str) -> str:
    """Extract the stage cell from a sticky status-comment row line."""
    cells = [c.strip() for c in row.split("|")]
    if len(cells) >= 4:
        stage = cells[2]
        m = _STAGE_CELL_RE.match(stage)
        if m:
            return m.group(1).strip()
        return stage.strip("`").strip()
    return ""


def status_row_outcome(row: str) -> str:
    """Extract the lowercased outcome cell from a sticky status-comment row line."""
    cells = [c.strip() for c in row.split("|")]
    if len(cells) >= 4:
        return cells[3].strip("`").strip().lower()
    return ""


def status_row_details(row: str) -> str:
    """Extract the details cell from a sticky status-comment row line.

    Re-joins the cells after the outcome cell so a details value containing an
    escaped pipe (``sanitize_cell`` turns ``|`` into ``\\|``) is preserved.
    """
    cells = [c.strip() for c in row.split("|")]
    if len(cells) >= 5:
        return "|".join(cells[4:]).strip().strip("|").strip()
    return ""


def row_kill_reason(row: str) -> str:
    """Return the kill token reason (``timeout``/``max-turns``) of a row, else ``""``."""
    m = _KILL_TOKEN_RE.search(status_row_details(row))
    return m.group(1) if m else ""


def consecutive_kill_streak(comments: Any, stage: str) -> int:
    """Count the trailing consecutive stage-scoped kill rows in the sticky comment.

    ``comments`` is the (possibly paginated) issue/PR comment list; the sticky
    row set is located via the ``<!-- agentrunner:status -->`` marker. Rows are
    evaluated chronologically (the sticky table appends new rows at the end);
    rows of other stages are ignored. See the module docstring for the
    streak rules.
    """
    body = ""
    for comment in comments or []:
        if not isinstance(comment, dict):
            continue
        if STATUS_MARKER in (comment.get("body") or ""):
            body = comment.get("body") or ""
            break
    if not body:
        return 0
    streak = 0
    for row in parse_status_rows(body):
        if status_row_stage(row) != stage:
            continue
        outcome = status_row_outcome(row)
        if outcome == "failed":
            if row_kill_reason(row):
                streak += 1
            else:
                streak = 0
        elif outcome == "completed":
            streak = 0
        # started / skipped / cancelled / unknown rows are transparent.
    return streak


def check_kill_breaker(client: Any, repo: str, number: str, *, stage: str,
                       max_consecutive: int, force: bool = False) -> tuple[bool, int, list]:
    """Return ``(tripped, streak, comments)`` for the consecutive-kill breaker.

    Disabled (``(False, 0, [])``) when ``max_consecutive <= 0`` or ``force`` is
    set. Paginates the issue/PR comments (``max_pages=MAX_COMMENT_PAGES``, same
    pattern as the existing counters); any fetch error fails open with
    ``(False, 0, [])`` so the run proceeds. The fetched comments are returned so
    callers can reuse them (e.g. breaker-comment dedupe).
    """
    if max_consecutive <= 0 or force:
        return False, 0, []
    try:
        comments = client.paginate(
            f"https://api.github.com/repos/{repo}/issues/{number}/comments",
            max_pages=MAX_COMMENT_PAGES,
        )
    except Exception:
        return False, 0, []  # fail open on comment-fetch errors
    streak = consecutive_kill_streak(comments, stage)
    return streak >= max_consecutive, streak, comments


def build_breaker_comment(*, kind: str, command: str, stage: str, streak: int) -> str:
    """Build the one-time scope-split suggestion comment body."""
    return (
        f"{BREAKER_MARKER}\n"
        f"### Agent kill breaker: {streak} consecutive kill-limited `{stage}` runs — human help needed\n\n"
        f"The last {streak} autonomous `{stage}` run(s) on this {kind} ended by hitting the agent timeout "
        "or maxTurns limit. A killed run never pushes a commit, so a plain re-run re-hydrates the identical "
        "scope and burns another full budget with the expected outcome. This workflow is standing down and "
        f"the {kind} has been labelled `needs-human`.\n\n"
        "To move forward:\n\n"
        f"- Split the work into smaller, independently shippable pieces and re-trigger, or\n"
        f"- Retry once with `{command} force` (or the `force` dispatch input) to bypass the "
        "breaker, e.g. after adjusting scope, model, or `timeout-minutes`.\n\n"
        "The streak clears as soon as a run completes (or fails without a kill token); breaker-dispatched "
        "skip runs record a `skipped` status row and do not reset the streak."
    )


def post_breaker_notice(client: Any, repo: str, number: str, *, kind: str, command: str,
                        stage: str, streak: int, comments: Any = None) -> str:
    """Apply the ``needs-human`` label and post the one-time breaker comment.

    Both operations are fail-open (API errors yield a ``::warning::`` line and
    never abort the run). The comment is deduped: when a comment carrying the
    ``<!-- agentrunner:breaker -->`` marker already exists it is not posted
    again, so repeated dispatches after the trip do not spam. Pass the comments
    already fetched by :func:`check_kill_breaker` to avoid a second fetch.
    Returns a print-ready warning line (empty on full success).
    """
    warnings = []
    api_base = f"https://api.github.com/repos/{repo}"
    try:
        client.request(
            f"{api_base}/issues/{number}/labels",
            data={"labels": [BREAKER_LABEL]},
            method="POST",
        )
    except Exception as exc:
        warnings.append(f"::warning::kill breaker: could not add the {BREAKER_LABEL} label ({exc})")
    if any(
        isinstance(c, dict) and BREAKER_MARKER in (c.get("body") or "")
        for c in (comments or [])
    ):
        return "\n".join(warnings)  # a breaker comment already exists; do not spam
    try:
        client.request(
            f"{api_base}/issues/{number}/comments",
            data={"body": build_breaker_comment(
                kind=kind, command=command, stage=stage, streak=streak)},
            method="POST",
        )
    except Exception as exc:
        warnings.append(f"::warning::kill breaker: could not post the breaker comment ({exc})")
    return "\n".join(warnings)