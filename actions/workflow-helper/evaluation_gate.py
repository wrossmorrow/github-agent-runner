#!/usr/bin/env python3
"""Evaluation-gate helper (workflow-helper mode ``evaluation-gate``).

Evaluates a loaded webhook event (``$GITHUB_EVENT_PATH``) in code for a
specified workflow target (``solve-issue`` | ``fix-pr`` | ``review`` |
``automerge`` | ``chain-issues``) so reusable workflows can call the gate
instead of duplicating 20-35 line YAML ``if:`` conditionals in every caller
workflow (agent-solve-issue.yml, agent-fix-pr.yml, agent-review.yml,
agent-automerge.yml, agent-chain-issues.yml).

Pure Python 3 stdlib (json/os/argparse/sys). The gate mirrors the
trigger-eligibility guards of the referenced caller workflows exactly.

Fail-closed: an unknown workflow target, an ``event_name`` unsupported for
the target, a missing/unset event path, an unreadable file, malformed JSON, or
a missing required field must all return ``should_run=false`` with a specific
one-line reason (never an unhandled traceback, never a silent pass). Note that
an absent ``issue.pull_request`` is the normal "not a PR" case for the
issue_comment / issues guards (GitHub expressions treat it as falsy), not a
missing-field error. In the automerge gate a null ``review.body`` (a comment-
less approval: a UI "Approve" click without a typed comment) is accepted as
the empty string ``""``, matching the YAML arm's
``!startsWith(github.event.review.body, 'Approved by merge-bot:')`` guard,
since an empty string does not start with the merge-bot marker.

Outputs (via ``write_github_output``): ``should_run`` (``true`` | ``false``)
and ``reason`` (single line). A one-line summary is printed to stdout and
appended to the step summary so declined triggers are diagnosable. Exits 0 on
every evaluated outcome so callers branch on the outputs.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

from gh_api import append_step_summary, write_github_output

# Associations that count as "trusted" authors/reviewers, mirroring
# contains(fromJSON('["OWNER","MEMBER","COLLABORATOR"]'), ...) in the caller
# workflows.
TRUSTED_ASSOCIATIONS = frozenset({"OWNER", "MEMBER", "COLLABORATOR"})

# Dependency bots excluded from the review target (agent-review.yml guard).
DEPENDABOT_BOTS = frozenset({"dependabot[bot]", "renovate[bot]"})

WORKFLOW_TARGETS = ("solve-issue", "fix-pr", "review", "automerge", "chain-issues")


class _FailClosed(Exception):
    """Internal signal: the gate must return (False, reason)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason.replace("\n", " ").strip()


def _declined(reason: str) -> tuple[bool, str]:
    return False, reason


_MISSING = object()


def _field(event: Any, path: str) -> Any:
    """Fetch a dotted path from the event payload (``_MISSING`` when absent)."""
    cur = event
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return _MISSING
        cur = cur[part]
    return cur


def _require(event: Any, path: str) -> Any:
    """Fetch a required dotted path or raise ``_FailClosed`` naming the field."""
    value = _field(event, path)
    if value is _MISSING:
        raise _FailClosed(f"missing required field: {path}")
    return value


def _require_repo(repo: str) -> None:
    if not repo:
        raise _FailClosed("missing required field: repo")


def _label_names(labels: Any) -> list[str]:
    """Extract label names from a ``labels`` array (dicts with ``name``)."""
    return [str(l.get("name")) for l in labels if isinstance(l, dict) and "name" in l]


def _require_labels(event: Any, path: str) -> list[str]:
    labels = _require(event, path)
    if not isinstance(labels, list):
        raise _FailClosed(f"missing required field: {path}")
    return _label_names(labels)


def _trusted(author: Any) -> bool:
    return isinstance(author, str) and author in TRUSTED_ASSOCIATIONS


def _require_str(event: Any, path: str) -> str:
    value = _require(event, path)
    if not isinstance(value, str):
        raise _FailClosed(f"missing required field: {path}")
    return value


# ---------------------------------------------------------------------------
# Per-target guards (mirror the caller workflows exactly)
# ---------------------------------------------------------------------------


def _comment_author_trusted(event: Any, session_hub_bot: str) -> None:
    """Shared issue_comment author guard (agent-solve-issue / agent-fix-pr).

    Passes when the comment author is trusted (OWNER/MEMBER/COLLABORATOR) or
    matches the session-hub bot login (when that repo variable is set).
    """
    association = _require(event, "comment.author_association")
    login = _require_str(event, "comment.user.login")
    if _trusted(association):
        return
    if session_hub_bot and login == session_hub_bot:
        return
    raise _FailClosed(
        "comment author not trusted "
        f"(author_association={association!r}, login={login!r})"
    )


def _gate_solve_issue(event: Any, event_name: str, repo: str,
                      session_hub_bot: str, review_bot_login: str,
                      actor: str = "") -> tuple[bool, str]:
    # Mirrors .github/workflows/agent-solve-issue.yml
    if event_name == "workflow_dispatch":
        return True, "workflow_dispatch always runs solve-issue"
    if event_name == "issue_comment":
        # An absent issue.pull_request is the normal "not a PR" case.
        pull_request = _field(event, "issue.pull_request")
        if pull_request is not _MISSING and pull_request:
            raise _FailClosed("comment is on a pull request; solve-issue only runs on issues")
        _comment_author_trusted(event, session_hub_bot)
        body = _require_str(event, "comment.body")
        if not body.startswith("/solve"):
            raise _FailClosed("comment body does not start with /solve")
        return True, "trusted /solve comment on an issue"
    raise _FailClosed(f"event_name {event_name!r} is not supported for solve-issue")


def _gate_fix_pr(event: Any, event_name: str, repo: str,
                 session_hub_bot: str, review_bot_login: str,
                 actor: str = "") -> tuple[bool, str]:
    # Mirrors .github/workflows/agent-fix-pr.yml
    if event_name == "workflow_dispatch":
        return True, "workflow_dispatch always runs fix-pr"
    if event_name == "issue_comment":
        # An absent issue.pull_request is the normal "not a PR" case.
        pull_request = _field(event, "issue.pull_request")
        if pull_request is _MISSING or not pull_request:
            raise _FailClosed(
                "comment is on an issue; fix-pr only runs on pull request comments"
            )
        _comment_author_trusted(event, session_hub_bot)
        body = _require_str(event, "comment.body")
        if not body.startswith("/fix"):
            raise _FailClosed("comment body does not start with /fix")
        return True, "trusted /fix comment on a pull request"
    if event_name == "pull_request_review":
        pr_state = _require_str(event, "pull_request.state")
        draft = _require(event, "pull_request.draft")
        _require_repo(repo)
        full_name = _require_str(event, "pull_request.head.repo.full_name")
        head_ref = _require_str(event, "pull_request.head.ref")
        labels = _require_labels(event, "pull_request.labels")
        pr_author = _require_str(event, "pull_request.user.login")
        review_state = _require_str(event, "review.state")
        review_login = _require_str(event, "review.user.login")
        review_association = _require(event, "review.author_association")

        if pr_state != "open":
            raise _FailClosed(f"pull request state is {pr_state!r}, expected 'open'")
        if draft:
            raise _FailClosed("pull request is a draft")
        if full_name != repo:
            raise _FailClosed(
                f"head repo {full_name!r} is a fork of {repo!r}"
            )
        if not (head_ref.startswith("bot/") or "agent-autoloop" in labels):
            raise _FailClosed(
                "head ref does not start with bot/ and no agent-autoloop label"
            )
        if "needs-human" in labels:
            raise _FailClosed("pull request has the needs-human label")
        if "skip-agent-fix" in labels:
            raise _FailClosed("pull request has the skip-agent-fix label")
        if review_state.lower() not in ("changes_requested", "commented"):
            raise _FailClosed(f"review state {review_state!r} is not changes_requested/commented")
        if review_login == pr_author:
            raise _FailClosed("reviewer is the pull request author (self-review)")
        if review_bot_login and review_login == review_bot_login:
            return True, "review from the pinned agent review bot"
        if not _trusted(review_association):
            raise _FailClosed(
                f"review author not trusted "
                f"(author_association={review_association!r}, login={review_login!r})"
            )
        return True, "trusted review on an agent branch"
    raise _FailClosed(f"event_name {event_name!r} is not supported for fix-pr")


def _gate_review(event: Any, event_name: str, repo: str,
                 session_hub_bot: str, review_bot_login: str,
                 actor: str = "") -> tuple[bool, str]:
    # Mirrors .github/workflows/agent-review.yml
    if event_name == "pull_request":
        draft = _require(event, "pull_request.draft")
        _require_repo(repo)
        full_name = _require_str(event, "pull_request.head.repo.full_name")
        labels = _require_labels(event, "pull_request.labels")
        title = _require_str(event, "pull_request.title")
        if not actor:
            raise _FailClosed("missing required field: actor")

        if draft:
            raise _FailClosed("pull request is a draft")
        if full_name != repo:
            raise _FailClosed(f"head repo {full_name!r} is a fork of {repo!r}")
        if actor in DEPENDABOT_BOTS:
            raise _FailClosed(f"actor {actor!r} is an excluded dependency bot")
        if "skip-agent-review" in labels:
            raise _FailClosed("pull request has the skip-agent-review label")
        if "[skip review]" in title:
            raise _FailClosed("pull request title contains [skip review]")
        return True, "eligible pull request"
    raise _FailClosed(f"event_name {event_name!r} is not supported for review")


def _gate_automerge(event: Any, event_name: str, repo: str,
                    session_hub_bot: str, review_bot_login: str,
                    actor: str = "") -> tuple[bool, str]:
    # Mirrors .github/workflows/agent-automerge.yml
    if event_name == "workflow_dispatch":
        return True, "workflow_dispatch always runs automerge"
    if event_name == "pull_request_review":
        review_state = _require_str(event, "review.state")
        review_body_field = _require(event, "review.body")
        if review_body_field is None:
            # Comment-less approvals (UI "Approve" without a comment) carry
            # review.body: null. Match the YAML !startsWith() guard, which
            # treats a null body as passing, by coercing null to "" (an empty
            # string never starts with the merge-bot marker). A missing key
            # or non-string/non-null value still fails closed via _require /
            # _require_str (see module docstring).
            review_body = ""
        else:
            review_body = _require_str(event, "review.body")
        review_login = _require_str(event, "review.user.login")
        review_association = _require(event, "review.author_association")
        pr_state = _require_str(event, "pull_request.state")
        draft = _require(event, "pull_request.draft")
        _require_repo(repo)
        full_name = _require_str(event, "pull_request.head.repo.full_name")
        pr_author = _require_str(event, "pull_request.user.login")

        if review_state.lower() != "approved":
            raise _FailClosed(f"review state {review_state!r} is not approved")
        if pr_state != "open":
            raise _FailClosed(f"pull request state is {pr_state!r}, expected 'open'")
        if draft:
            raise _FailClosed("pull request is a draft")
        if full_name != repo:
            raise _FailClosed(f"head repo {full_name!r} is a fork of {repo!r}")
        if review_login == pr_author:
            raise _FailClosed("reviewer is the pull request author (self-review)")
        if review_body.startswith("Approved by merge-bot:"):
            raise _FailClosed("review is a merge-bot approval marker")
        if review_bot_login and review_login == review_bot_login:
            return True, "approval from the pinned agent review bot"
        if review_login.endswith("[bot]"):
            raise _FailClosed(f"reviewer {review_login!r} is a bot but not the pinned review bot")
        if not _trusted(review_association):
            raise _FailClosed(
                f"review author not trusted "
                f"(author_association={review_association!r}, login={review_login!r})"
            )
        return True, "trusted approval"
    raise _FailClosed(f"event_name {event_name!r} is not supported for automerge")


def _gate_chain_issues(event: Any, event_name: str, repo: str,
                       session_hub_bot: str, review_bot_login: str,
                       actor: str = "") -> tuple[bool, str]:
    # Mirrors .github/workflows/agent-chain-issues.yml
    if event_name == "workflow_dispatch":
        return True, "workflow_dispatch always runs chain-issues"
    if event_name == "issues":
        # An absent issue.pull_request is the normal "not a PR" case.
        pull_request = _field(event, "issue.pull_request")
        if pull_request is not _MISSING and pull_request:
            raise _FailClosed("closed issue is attached to a pull request")
        state_reason = _require_str(event, "issue.state_reason")
        if state_reason != "completed":
            raise _FailClosed(f"issue state_reason is {state_reason!r}, expected 'completed'")
        return True, "issue closed as completed"
    raise _FailClosed(f"event_name {event_name!r} is not supported for chain-issues")


# ---------------------------------------------------------------------------
# Public interface
# ---------------------------------------------------------------------------


def evaluate(event: dict, event_name: str, workflow: str, repo: str,
             session_hub_bot: str = "", review_bot_login: str = "",
             actor: str = "") -> tuple[bool, str]:
    """Return ``(should_run, reason)`` for the gate's fail-closed evaluation.

    ``reason`` is always a single line. Mirrors the trigger-eligibility guards
    of the caller workflow named by ``workflow``; unknown targets, unsupported
    event names, and missing required fields all decline with a named reason.
    """
    if workflow not in WORKFLOW_TARGETS:
        return _declined(
            f"unknown workflow target {workflow!r} "
            f"(expected one of: {', '.join(WORKFLOW_TARGETS)})"
        )
    if not isinstance(event, dict):
        return _declined("event payload must be a JSON object")
    gate = _GATES[workflow]
    try:
        return gate(event, event_name, repo, session_hub_bot, review_bot_login, actor)
    except _FailClosed as exc:
        return False, exc.reason


_GATES = {
    "solve-issue": _gate_solve_issue,
    "fix-pr": _gate_fix_pr,
    "review": _gate_review,
    "automerge": _gate_automerge,
    "chain-issues": _gate_chain_issues,
}


def load_event(event_path: str) -> tuple[dict | None, str]:
    """Load the webhook event JSON from ``event_path`` (fail-closed on errors).

    Returns ``(event, "")`` on success or ``(None, reason)`` when the path is
    unset, unreadable, or not valid JSON.
    """
    if not event_path:
        return None, "GITHUB_EVENT_PATH is not set"
    try:
        with open(event_path, encoding="utf-8") as fh:
            raw = fh.read()
    except OSError as exc:
        return None, f"cannot read event file {event_path}: {exc}"
    try:
        event = json.loads(raw)
    except (json.JSONDecodeError, ValueError) as exc:
        return None, f"event file {event_path} is not valid JSON: {exc}"
    if not isinstance(event, dict):
        return None, f"event file {event_path} is not a JSON object"
    return event, ""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Evaluate trigger eligibility for a reusable-workflow target (fail-closed)."
    )
    parser.add_argument(
        "--workflow",
        default=None,
        help="Gate target: solve-issue | fix-pr | review | automerge | chain-issues "
        "(default: $GATE_WORKFLOW).",
    )
    parser.add_argument(
        "--event-name",
        default=None,
        help="Event name driving the gate (default: $EVENT_NAME).",
    )
    parser.add_argument(
        "--event-path",
        default=None,
        help="Path to the webhook event JSON (default: $GITHUB_EVENT_PATH).",
    )
    parser.add_argument(
        "--repo",
        default=None,
        help="Repository (owner/name) the event belongs to (default: $REPO).",
    )
    parser.add_argument(
        "--session-hub-bot",
        default=None,
        help="Session-hub bot login (default: $SESSION_HUB_BOT / vars.SESSION_HUB_BOT).",
    )
    parser.add_argument(
        "--review-bot-login",
        default=None,
        help="Pinned agent review bot login (default: $BOT_LOGIN / vars.AGENT_REVIEW_BOT_LOGIN).",
    )
    parser.add_argument(
        "--actor",
        default=None,
        help="Actor login for the review target (default: $GITHUB_ACTOR).",
    )
    args = parser.parse_args(argv)

    workflow = (args.workflow if args.workflow is not None else os.environ.get("GATE_WORKFLOW", "")).strip()
    event_name = (
        args.event_name if args.event_name is not None else os.environ.get("EVENT_NAME", "")
    ).strip()
    event_path = (
        args.event_path if args.event_path is not None else os.environ.get("GITHUB_EVENT_PATH", "")
    ).strip()
    repo = (args.repo if args.repo is not None else os.environ.get("REPO", "")).strip()
    session_hub_bot = (
        args.session_hub_bot if args.session_hub_bot is not None
        else os.environ.get("SESSION_HUB_BOT", "")
    ).strip()
    review_bot_login = (
        args.review_bot_login if args.review_bot_login is not None
        else os.environ.get("BOT_LOGIN", "")
    ).strip()
    actor = (args.actor if args.actor is not None else os.environ.get("GITHUB_ACTOR", "")).strip()

    event: dict | None
    event, err = load_event(event_path)
    if event is None:
        should_run, reason = False, err
    else:
        should_run, reason = evaluate(
            event, event_name, workflow, repo,
            session_hub_bot=session_hub_bot,
            review_bot_login=review_bot_login,
            actor=actor,
        )

    should_run_s = "true" if should_run else "false"
    write_github_output({"should_run": should_run_s, "reason": reason})
    line = f"evaluation-gate[{workflow}/{event_name or 'unknown-event'}]: should_run={should_run_s} ({reason})"
    print(line)
    append_step_summary(f"- {line}")
    return 0


if __name__ == "__main__":
    sys.exit(main())