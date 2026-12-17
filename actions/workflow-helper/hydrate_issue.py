#!/usr/bin/env python3
"""Issue-hydration helper.

Ports the issue-hydration logic from .github/workflows/agent-solve-issue.yml into a
standalone, unit-tested Python 3 stdlib module (reusing ``gh_api``).

Validates the numeric ``issue_number``, parses ``/solve`` comment triggers (skipping
cleanly when the comment does not start with ``/solve``), validates the
target branch name (default ``bot/issue-<N>``; rejects protected ``main``/``master``/
``head`` and unsafe ref characters), fetches issue metadata, and builds the formatted
hydration prompt. Emits ``skip``, ``branch`` and ``instructions`` to ``$GITHUB_OUTPUT``.

Supports the ``/solve resume [run-id] [extra guidance]`` subcommand (and an optional
``resume-run-id`` input on ``workflow_dispatch``): when resume is requested it queries
the ``agent-wip-issue-<N>-*`` WIP artifacts uploaded by a prior failed run
(``GET /repos/{repo}/actions/artifacts``, paginated), emits ``resume_artifact_id``/``resume_artifact_name``/
``resume_run_id`` outputs, and appends a resume section to the hydrated instructions.
Artifact discovery fails open (HTTP 403 / no matches): warnings are printed and the
run continues with clean-slate, empty resume outputs.

Consecutive kill breaker (#407): with ``max_consecutive_failures`` > 0 (env
``MAX_CONSECUTIVE_FAILURES``, default 2; ``0`` disables), hydration counts the trailing
consecutive ``solve`` status rows whose outcome is ``failed`` and whose details carry an
``[end:max-turns]``/``[end:timeout]`` kill token (``kill_breaker``, shared with
``hydrate_pr_fix``). When the streak reaches the cap, the helper returns ``skip=true``
with a ``::warning::`` notice, adds ``needs-human`` (fail-open) and posts a one-time
scope-split suggestion comment (``<!-- agentrunner:breaker -->`` marker, deduped).
The ``/solve force`` subcommand (or the ``force`` parameter / ``FORCE`` env) bypasses the
breaker for that run; forced runs do not reset the streak. Comment fetch errors fail
open (breaker disabled, run proceeds).
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import urllib.error
from typing import Any

from gh_api import GhClient, write_github_output
from kill_breaker import check_kill_breaker, post_breaker_notice

DEFAULT_VERIFY_COMMAND = "just check"
DEFAULT_MAX_CONSECUTIVE_FAILURES = "2"
_BREAKER_STAGE = "solve"
PROTECTED_BRANCHES = frozenset({"main", "master", "head"})
_UNSAFE_REF_RE = re.compile(r"^(-.*|/.*|.*/|.*\.|.*\.\..*|.*//.*)$")
_SAFE_REF_RE = re.compile(r"^[A-Za-z0-9._/-]+$")
_WIP_ARTIFACT_NAME_RE = re.compile(r"^agent-wip-issue-(\d+)-(\d+)-(\d+)$")
MAX_ARTIFACT_PAGES = 10  # up to 300 recent artifacts scanned


def validate_branch(branch: str) -> str:
    """Validate a target branch/ref name. Raises ``ValueError`` on any violation."""
    if _UNSAFE_REF_RE.match(branch):
        raise ValueError(f"invalid target branch: {branch}")
    if not _SAFE_REF_RE.match(branch):
        raise ValueError(f"invalid target branch characters: {branch}")
    if branch.lower() in PROTECTED_BRANCHES:
        raise ValueError(f"refusing protected target branch: {branch}")
    return branch


def parse_trigger(comment_body: str | None, command: str) -> tuple[str, str | None, bool] | None:
    """Extract extra guidance, resume intent and the force flag from a trigger comment.

    Returns ``(guidance, resume_run_id, force)`` where ``resume_run_id`` is ``None``
    when the trigger carries no ``resume`` subcommand, else the pinned numeric run id
    (or "" when no run id was given), and ``force`` is ``True`` when the trigger
    opens with the ``force`` subcommand (bypassing the consecutive-kill breaker).
    Returns ``None`` when the comment does not start with ``/<command>`` followed by
    a space, tab, newline or end of body (skip cleanly). The trigger must appear at
    the very start of the body, mirroring the workflow-level \`startsWith\` gate, so
    a trigger later in the body is not hydrated. Guidance can still carry a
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
    return rest, resume_run_id, force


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


def fetch_issue(client: Any, repo: str, issue_number: str | int) -> dict[str, Any]:
    """Fetch issue metadata via ``gh_api``. Expected to return issue fields."""
    api_base = f"https://api.github.com/repos/{repo}"
    return client.request(f"{api_base}/issues/{issue_number}")


def build_prompt(*, issue_number: str | int, issue_title: str, issue_body: str, issue_url: str, extra: str, verify_command: str,
                 resume_section: str = "") -> str:
    """Build the formatted hydration prompt for the issue agent."""
    lines = [
        f"Implement the changes requested in GitHub Issue #{issue_number} ({issue_url}).",
        "",
        f"Title: {issue_title}",
        "",
    ]
    if issue_body:
        lines.extend(["Issue description:", issue_body, ""])
    if resume_section:
        lines.extend([resume_section, ""])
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


def _resume_section(artifact_name: str, run_id: str) -> str:
    """Concise resume notice appended to the hydrated instructions."""
    return (
        f"Resume: a WIP artifact from a prior failed run exists for this issue (WIP artifact {artifact_name}, "
        f"run {run_id or 'unknown'}). Inspect `git status` / `git diff` (and the `session-history` MCP server if "
        "available) before finishing, then run the verification command. If prior partial edits are not present "
        "in the tree, re-do the work rather than assuming they exist."
    )


def hydrate_issue(*, repo: str, issue_number: str | int, event_name: str = "workflow_dispatch", comment_body: str = "",
                  extra_instructions: str = "", target_branch: str = "", verify_command: str = DEFAULT_VERIFY_COMMAND,
                  token: str = "", gh: Any = None, resume_run_id: str = "",
                  max_consecutive_failures: str | int = DEFAULT_MAX_CONSECUTIVE_FAILURES,
                  force: bool = False) -> dict[str, Any]:
    """Hydrate the issue for the agent.

    Returns the outputs dict (``skip``, ``branch``, ``instructions``, plus an
    optional ``notice``) — ``skip`` is always "true"/"false". Raises ``ValueError``
    for a non-numeric ``issue_number``, an invalid ``target_branch``, or a
    non-numeric ``max_consecutive_failures``.
    """
    num_raw = str(issue_number or "").strip()
    if not re.fullmatch(r"[0-9]+", num_raw):
        raise ValueError(f"issue_number must be numeric, got: {num_raw!r}")
    breaker_raw = str(max_consecutive_failures if max_consecutive_failures is not None else "").strip()
    if not re.fullmatch(r"[0-9]+", breaker_raw):
        raise ValueError(f"max_consecutive_failures must be numeric, got: {breaker_raw!r}")
    max_consecutive = int(breaker_raw)

    extra = (extra_instructions or "").strip()
    resume_requested = False
    pinned_run_id = ""
    if event_name == "issue_comment":
        parsed = parse_trigger(comment_body, "solve")
        if parsed is None:
            return {
                "skip": "true",
                "branch": "",
                "instructions": "",
                "resume_artifact_id": "",
                "resume_artifact_name": "",
                "resume_run_id": "",
                "notice": "::notice::Skipping comment that does not start with /solve.",
            }
        extra, parsed_run_id, forced = parsed
        if parsed_run_id is not None:
            resume_requested = True
            pinned_run_id = parsed_run_id
        force = force or forced
    else:
        pinned_run_id = (resume_run_id or "").strip()
        if pinned_run_id and not re.fullmatch(r"[0-9]+", pinned_run_id):
            raise ValueError(f"resume_run_id must be numeric, got: {pinned_run_id!r}")
        resume_requested = bool(pinned_run_id)

    branch = (target_branch or "").strip() or f"bot/issue-{num_raw}"
    validate_branch(branch)

    client = gh or GhClient(token)

    # Consecutive kill breaker (#407): a timeout/maxTurns kill never pushes a
    # commit, so identical re-runs never trip the commit-count loop guards.
    # Count trailing consecutive kill-token failed `solve` rows and stand down
    # when the cap is reached (`/solve force` / force=True / cap 0 bypasses).
    tripped, streak, breaker_comments = check_kill_breaker(
        client, repo, num_raw, stage=_BREAKER_STAGE,
        max_consecutive=max_consecutive, force=force,
    )
    if tripped:
        warn = post_breaker_notice(
            client, repo, num_raw, kind="issue", command="/solve",
            stage=_BREAKER_STAGE, streak=streak, comments=breaker_comments,
        )
        notice = (
            f"::warning::kill breaker: {streak} consecutive `{_BREAKER_STAGE}` run(s) ended by a "
            f"timeout/maxTurns kill, reaching the cap ({max_consecutive}); skipping the identical "
            "re-run and adding needs-human. Split the scope or re-run with `/solve force` to bypass."
        )
        if warn:
            notice = f"{notice}\n{warn}"
        return {
            "skip": "true",
            "branch": "",
            "instructions": "",
            "resume_artifact_id": "",
            "resume_artifact_name": "",
            "resume_run_id": "",
            "notice": notice,
        }

    issue = fetch_issue(client, repo, num_raw)
    issue_title = issue.get("title") or ""
    issue_body = issue.get("body") or ""
    issue_url = issue.get("html_url") or ""

    resume_artifact_id = ""
    resume_artifact_name = ""
    resume_run_id_out = ""
    resume_section = ""
    notice = ""
    if resume_requested:
        artifact, err = discover_resume_artifact(
            client, repo, kind="issue", number=num_raw, run_id=pinned_run_id
        )
        if artifact is not None:
            resume_artifact_id = str(artifact.get("id") or "")
            resume_artifact_name = str(artifact.get("name") or "")
            resume_run_id_out = _resume_run_id_from_artifact(artifact, pinned_run_id)
            resume_section = _resume_section(resume_artifact_name, resume_run_id_out)
        else:
            if err:
                notice = f"::warning::{err}; continuing without resume (clean-slate run)."
            else:
                notice = (
                    f"::warning::No matching WIP artifact found for issue #{num_raw}"
                    + (f" (run-id {pinned_run_id})" if pinned_run_id else "")
                    + "; continuing without resume (clean-slate run)."
                )

    prompt = build_prompt(
        issue_number=num_raw,
        issue_title=issue_title,
        issue_body=issue_body,
        issue_url=issue_url,
        extra=extra,
        verify_command=(verify_command or DEFAULT_VERIFY_COMMAND).strip() or DEFAULT_VERIFY_COMMAND,
        resume_section=resume_section,
    )
    vals = {"skip": "false", "branch": branch, "instructions": prompt,
            "resume_artifact_id": resume_artifact_id,
            "resume_artifact_name": resume_artifact_name,
            "resume_run_id": resume_run_id_out}
    if notice:
        vals["notice"] = notice
    return vals


def main(argv: list[str] | None = None) -> int:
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
    resume_run_id = os.environ.get("RESUME_RUN_ID", "").strip()
    max_consecutive_failures = os.environ.get("MAX_CONSECUTIVE_FAILURES", "").strip() or DEFAULT_MAX_CONSECUTIVE_FAILURES
    force = os.environ.get("FORCE", "").strip().lower() in ("1", "true", "yes", "on")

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
            resume_run_id=resume_run_id,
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
