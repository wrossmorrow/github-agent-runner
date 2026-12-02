#!/usr/bin/env python3
"""Merge-time re-verification for the agent automerge workflow.

Ports the inline merge-check logic from .github/workflows/agent-automerge.yml
into a reusable, unit-tested Python 3 stdlib module.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from typing import Any

from gh_api import GhClient, write_github_output
from automerge_policy import count_unresolved_blocking_threads

TRUSTED_ASSOCIATIONS = frozenset({"OWNER", "MEMBER", "COLLABORATOR"})
MERGE_BOT_APPROVAL_PREFIX = "Approved by merge-bot:"


def verify_merge(*, repo: str, pr_num: int | str, expected_sha: str, expected_base: str, block_labels: set[str] | list[str],
                 require_opt_in: str, bot_login: str, token: str, gh: Any = None) -> dict[str, Any]:
    """Re-verify a PR is still mergeable for the pending automerge.

    Returns a result dict:
      ok: bool
      reason: human-readable reason ("" when ok)
      current_sha: head sha seen ("" if unreachable)
      already_approved: bool | None - True/False once verification completes,
                        None if verification aborts before reaching review state.

    ``gh`` is an injectable client exposing ``request(url, data=None)`` and
    ``paginate(url)``; defaults to a real REST/GraphQL client built from ``token``.
    """
    client = gh or GhClient(token)
    api_base = f"https://api.github.com/repos/{repo}"
    pr = client.request(f"{api_base}/pulls/{pr_num}")

    def fail(reason: str, current_sha: str = "") -> dict[str, Any]:
        return {
            "ok": False,
            "reason": reason,
            "current_sha": current_sha or (pr.get("head") or {}).get("sha", ""),
            "already_approved": None,
        }

    current_sha = (pr.get("head") or {}).get("sha", "")
    if current_sha != expected_sha:
        return fail(f"PR #{pr_num} HEAD changed from {expected_sha} to {current_sha}; aborting merge.", current_sha)
    if pr.get("state") != "open":
        return fail(f"PR #{pr_num} state is {pr.get('state')!r} (expected open); aborting merge.", current_sha)
    if pr.get("draft"):
        return fail(f"PR #{pr_num} is marked as draft; aborting merge.", current_sha)
    if ((pr.get("base") or {}).get("ref") or "") != expected_base:
        return fail(f"PR #{pr_num} base ref changed; aborting merge.", current_sha)

    labels = {lb.get("name", "") for lb in (pr.get("labels") or [])}
    blocked = sorted(labels & set(block_labels))
    if blocked:
        return fail(f"PR #{pr_num} carries blocking label(s) {blocked}; aborting merge.", current_sha)
    if require_opt_in and require_opt_in not in labels:
        return fail(f"PR #{pr_num} no longer carries required opt-in label {require_opt_in!r}; aborting merge.", current_sha)

    pr_author = ((pr.get("user") or {}).get("login")) or ""
    reviews = client.paginate(f"{api_base}/pulls/{pr_num}/reviews")
    current_approvals = [
        r for r in reviews
        if r.get("state") == "APPROVED"
        and r.get("commit_id") == expected_sha
        and ((r.get("user") or {}).get("login") or "") != pr_author
        and (
            (bot_login and ((r.get("user") or {}).get("login") or "") == bot_login)
            or r.get("author_association") in TRUSTED_ASSOCIATIONS
        )
    ]
    if not current_approvals:
        return fail(f"PR #{pr_num} has no active current-HEAD approval on {expected_sha}; aborting merge.", current_sha)

    # Re-check unresolved reviewThreads right before merging; the audit job may
    # have missed a thread opened after the policy gate ran.
    bot_approved_head = bool(
        bot_login and any(((r.get("user") or {}).get("login") or "") == bot_login for r in current_approvals)
    )
    unresolved, threads_error = count_unresolved_blocking_threads(
        client, repo, pr_num, bot_login, bot_approved_head
    )
    if threads_error:
        return fail(f"PR #{pr_num} {threads_error}; aborting merge.", current_sha)
    if unresolved > 0:
        return fail(f"PR #{pr_num} has {unresolved} unresolved blocking review thread(s); aborting merge.", current_sha)

    already_approved = any(
        r.get("state") == "APPROVED"
        and r.get("commit_id") == expected_sha
        and (r.get("body") or "").startswith(MERGE_BOT_APPROVAL_PREFIX)
        for r in reviews
    )

    return {
        "ok": True,
        "reason": "",
        "current_sha": current_sha,
        "already_approved": already_approved,
    }


def check_already_merged(repo: str, pr_num: int | str, token: str, gh: Any = None) -> bool:
    """Return True when the PR has already been merged.

    Used so callers can treat an already-merged ``--auto`` race cleanly instead
    of failing the merge step.
    """
    client = gh or GhClient(token)
    api_base = f"https://api.github.com/repos/{repo}"
    pr = client.request(f"{api_base}/pulls/{pr_num}")
    merged = bool(pr.get("merged") or pr.get("merged_at") or pr.get("merge_commit_sha"))
    return pr.get("state") == "closed" and merged


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Re-verify a PR before the agent merge step.")
    parser.parse_args(argv)

    repo = os.environ.get("REPO", "")
    token = os.environ.get("GH_TOKEN", "")
    pr_num_raw = os.environ.get("PR_NUMBER", "").strip()
    if not re.fullmatch(r"[0-9]+", pr_num_raw):
        print(f"::error::pr_number must be numeric, got: {pr_num_raw!r}")
        return 1
    pr_num = int(pr_num_raw)
    expected_sha = os.environ.get("EXPECTED_SHA", "").strip()
    expected_base = os.environ.get("DEFAULT_BRANCH", "").strip()
    block_labels = {x for x in os.environ.get("BLOCK_LABELS", "").split(",") if x}
    require_opt_in = os.environ.get("REQUIRE_OPT_IN_LABEL", "").strip()
    bot_login = os.environ.get("BOT_LOGIN", "").strip()

    result = verify_merge(
        repo=repo,
        pr_num=pr_num,
        expected_sha=expected_sha,
        expected_base=expected_base,
        block_labels=block_labels,
        require_opt_in=require_opt_in,
        bot_login=bot_login,
        token=token,
    )
    if not result["ok"]:
        print(f"::error::{result['reason']}")
        return 1

    write_github_output({"already_approved": "true" if result["already_approved"] else "false"})
    return 0


if __name__ == "__main__":
    sys.exit(main())
