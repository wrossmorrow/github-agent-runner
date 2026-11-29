#!/usr/bin/env python3
"""Issue-hydration helper.

Ports the issue-hydration logic from .github/workflows/agent-solve-issue.yml into a
standalone, unit-tested Python 3 stdlib module (reusing ``gh_api``).

Validates the numeric ``issue_number``, parses ``/solve`` comment triggers (skipping
cleanly when the comment does not start with ``/solve``), validates the
target branch name (default ``bot/issue-<N>``; rejects protected ``main``/``master``/
``head`` and unsafe ref characters), fetches issue metadata, and builds the formatted
hydration prompt. Emits ``skip``, ``branch`` and ``instructions`` to ``$GITHUB_OUTPUT``.
"""

import argparse
import os
import re
import sys

from gh_api import GhClient, write_github_output

DEFAULT_VERIFY_COMMAND = "just check"
PROTECTED_BRANCHES = frozenset({"main", "master", "head"})
_UNSAFE_REF_RE = re.compile(r"^(-.*|/.*|.*/|.*\.|.*\.\..*|.*//.*)$")
_SAFE_REF_RE = re.compile(r"^[A-Za-z0-9._/-]+$")


def validate_branch(branch):
    """Validate a target branch/ref name. Raises ``ValueError`` on any violation."""
    if _UNSAFE_REF_RE.match(branch):
        raise ValueError(f"invalid target branch: {branch}")
    if not _SAFE_REF_RE.match(branch):
        raise ValueError(f"invalid target branch characters: {branch}")
    if branch.lower() in PROTECTED_BRANCHES:
        raise ValueError(f"refusing protected target branch: {branch}")
    return branch


def parse_trigger(comment_body, command):
    """Extract extra guidance from a ``/<command>`` trigger comment.

    Returns the guidance text after stripping the trigger prefix, or ``None`` when
    the comment does not start with ``/<command>`` followed by a space, tab, newline
    or end of body (skip cleanly). The trigger must appear at the very start of the body,
    mirroring the workflow-level \`startsWith\` gate, so a trigger later in the body
    is not hydrated. Guidance can still carry a multi-line remainder.
    """
    body = comment_body or ""
    pattern = re.compile(rf"^/{command}(?=[ \t\r\n]|$)")
    m = pattern.match(body)
    if m is None:
        return None
    lines = body.split("\n")
    lines[0] = re.sub(rf"^/{command}[ \t]*", "", lines[0])
    return "\n".join(lines).strip()


def fetch_issue(client, repo, issue_number):
    """Fetch issue metadata via ``gh_api``. Expected to return issue fields."""
    api_base = f"https://api.github.com/repos/{repo}"
    return client.request(f"{api_base}/issues/{issue_number}")


def build_prompt(*, issue_number, issue_title, issue_body, issue_url, extra, verify_command):
    """Build the formatted hydration prompt for the issue agent."""
    lines = [
        f"Implement the changes requested in GitHub Issue #{issue_number} ({issue_url}).",
        "",
        f"Title: {issue_title}",
        "",
    ]
    if issue_body:
        lines.extend(["Issue description:", issue_body, ""])
    if extra:
        lines.extend(["Additional guidance:", extra, ""])
    lines.extend([
        "Requirements:",
        "- Make minimal, clean, well-tested changes scoped to this issue.",
        "- Add or update unit tests covering the new behavior.",
        f"- Run `{verify_command}` (and any other relevant local verification) before finishing.",
        "- Do not commit, push, or open a PR manually; `agentrunnerd` handles git push and PR creation.",
        f"- Include Closes #{issue_number} in your summary.",
        "",
    ])
    return "\n".join(lines)


def hydrate_issue(*, repo, issue_number, event_name="workflow_dispatch", comment_body="",
                  extra_instructions="", target_branch="", verify_command=DEFAULT_VERIFY_COMMAND,
                  token="", gh=None):
    """Hydrate the issue for the agent.

    Returns the outputs dict (``skip``, ``branch``, ``instructions``, plus an
    optional ``notice``) — ``skip`` is always "true"/"false". Raises ``ValueError``
    for a non-numeric ``issue_number`` or an invalid ``target_branch``.
    """
    num_raw = str(issue_number or "").strip()
    if not re.fullmatch(r"[0-9]+", num_raw):
        raise ValueError(f"issue_number must be numeric, got: {num_raw!r}")

    extra = (extra_instructions or "").strip()
    if event_name == "issue_comment":
        parsed = parse_trigger(comment_body, "solve")
        if parsed is None:
            return {
                "skip": "true",
                "branch": "",
                "instructions": "",
                "notice": "::notice::Skipping comment that does not start with /solve.",
            }
        extra = parsed

    branch = (target_branch or "").strip() or f"bot/issue-{num_raw}"
    validate_branch(branch)

    client = gh or GhClient(token)
    issue = fetch_issue(client, repo, num_raw)
    issue_title = issue.get("title") or ""
    issue_body = issue.get("body") or ""
    issue_url = issue.get("html_url") or ""

    prompt = build_prompt(
        issue_number=num_raw,
        issue_title=issue_title,
        issue_body=issue_body,
        issue_url=issue_url,
        extra=extra,
        verify_command=(verify_command or DEFAULT_VERIFY_COMMAND).strip() or DEFAULT_VERIFY_COMMAND,
    )
    return {"skip": "false", "branch": branch, "instructions": prompt}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Hydrate the issue for the agent.")
    parser.parse_args(argv)

    repo = os.environ.get("REPO", "")
    token = os.environ.get("GH_TOKEN", "")
    event_name = os.environ.get("EVENT_NAME", "").strip() or "workflow_dispatch"
    issue_number = os.environ.get("ISSUE_NUMBER", "").strip()
    target_branch = os.environ.get("TARGET_BRANCH", "").strip()
    extra_instructions = os.environ.get("EXTRA_INSTRUCTIONS", "")
    comment_body = os.environ.get("COMMENT_BODY", "")
    verify_command = os.environ.get("VERIFY_COMMAND", "").strip() or DEFAULT_VERIFY_COMMAND

    try:
        vals = hydrate_issue(
            repo=repo,
            issue_number=issue_number,
            event_name=event_name,
            comment_body=comment_body,
            extra_instructions=extra_instructions,
            target_branch=target_branch,
            verify_command=verify_command,
            token=token,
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
