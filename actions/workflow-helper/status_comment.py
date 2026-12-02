#!/usr/bin/env python3
"""Sticky status-comment helper.

Maintains a single sticky comment per issue/PR (identified by the
``<!-- agentrunner:status -->`` marker) recording a timestamped timeline table of
agent loop stages. On every call the comment is updated in place (prior rows are
preserved and the new row appended) or created when none exists.

Optionally adds/removes labels (comma-separated) on the same issue/PR.

Fail-open: API errors (HTTP/URL errors, timeouts, malformed JSON, unexpected payload
shapes) print a ``::warning::`` and exit 0 so status reporting never breaks a workflow.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import urllib.error
import urllib.parse
from datetime import datetime, timezone
from typing import Any

from gh_api import GhClient

MARKER = "<!-- agentrunner:status -->"
MAX_ROWS = 30
MAX_PAGES = 5

_HEADER_LINE = "| Time (UTC) | Stage | Outcome | Details |"
_SEPARATOR_RE = re.compile(r"^\|[\s:\-|]+\|$")


def utc_timestamp(now: datetime | None = None) -> str:
    """Format ``now`` (or the current UTC time) as ``YYYY-MM-DD HH:MM:SSZ``."""
    now = now or datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%d %H:%M:%S") + "Z"


def sanitize_cell(text: Any) -> str:
    """Sanitize cell text so a single table row can never break."""
    s = str(text or "")
    s = s.replace("|", "\\|")
    s = re.sub(r"\s+", " ", s).strip()
    return s


def render_row(timestamp: str, stage: str, outcome: str, details: str) -> str:
    """Render a single timeline table row."""
    return (
        f"| `{sanitize_cell(timestamp)}` | `{sanitize_cell(stage)}` | "
        f"`{sanitize_cell(outcome)}` | {sanitize_cell(details)} |"
    )


def build_body(stage: str, outcome: str, rows: list[str]) -> str:
    """Render the sticky comment body (marker + header + timeline table)."""
    lines = [
        MARKER,
        f"### Agent Status: `{sanitize_cell(stage)}` — `{sanitize_cell(outcome)}`",
        "",
        _HEADER_LINE,
        "| :--- | :--- | :--- | :--- |",
    ]
    lines.extend(rows)
    return "\n".join(lines) + "\n"


def parse_rows(body: str | None) -> list[str]:
    """Extract existing timeline rows from a sticky comment body."""
    rows = []
    for line in (body or "").splitlines():
        line = line.strip()
        if not line.startswith("|"):
            continue
        if _SEPARATOR_RE.match(line):
            continue
        if line == _HEADER_LINE:
            continue
        rows.append(line)
    return rows


def build_details(details: str, run_url: str = "", session_url: str = "") -> str:
    """Build the details cell (optionally suffixed with run/session links)."""
    parts = []
    if (details or "").strip():
        parts.append(details.strip())
    if (run_url or "").strip():
        parts.append(f"[Run]({run_url.strip()})")
    if (session_url or "").strip():
        parts.append(f"[Session]({session_url.strip()})")
    return " ".join(parts)


def split_csv(value: str | None) -> list[str]:
    """Split a comma-separated list, dropping empty entries."""
    return [item.strip() for item in (value or "").split(",") if item.strip()]


def apply_label_changes(client: Any, api_base: str, issue_number: str | int, add_labels: str = "", remove_labels: str = "") -> None:
    """Apply label additions/removals. Failures propagate to the caller."""
    for label in split_csv(add_labels):
        client.request(
            f"{api_base}/issues/{issue_number}/labels",
            data={"labels": [label]},
            method="POST",
        )
    for label in split_csv(remove_labels):
        client.request(
            f"{api_base}/issues/{issue_number}/labels/{urllib.parse.quote(label, safe='')}",
            method="DELETE",
        )


def update_status(*, repo: str, issue_number: str | int, stage: str, outcome: str, details: str = "", run_url: str = "",
                  session_url: str = "", add_labels: str = "", remove_labels: str = "", token: str = "", gh: Any = None,
                  now: datetime | None = None) -> dict[str, Any]:
    """Update the sticky status comment (and optional labels).

    Returns a result dict with keys ``action`` (``created``/``updated``/``skipped``),
    ``comment_id``, ``body``, ``rows`` and ``detail``. Fail-open: API errors are
    reported in the returned ``detail`` string with ``action == "skipped"``.
    """
    client = gh or GhClient(token)
    api_base = f"https://api.github.com/repos/{repo}"
    ts = utc_timestamp(now)
    details_text = build_details(details, run_url=run_url, session_url=session_url)
    new_row = render_row(ts, stage, outcome, details_text)

    try:
        comments = client.paginate(
            f"{api_base}/issues/{issue_number}/comments", max_pages=MAX_PAGES
        )
        existing = next(
            (c for c in comments if MARKER in (c.get("body") or "")), None
        )
        if existing is not None:
            comment_id = existing.get("id")
            prior_rows = parse_rows(existing.get("body") or "")
            rows = (prior_rows + [new_row])[-MAX_ROWS:]
            body = build_body(stage, outcome, rows)
            client.request(
                f"{api_base}/issues/comments/{comment_id}",
                data={"body": body},
                method="PATCH",
            )
            action, detail = "updated", "updated existing sticky comment"
            row_count = len(rows)
        else:
            body = build_body(stage, outcome, [new_row])
            resp = client.request(
                f"{api_base}/issues/{issue_number}/comments",
                data={"body": body},
                method="POST",
            )
            comment_id = (resp or {}).get("id")
            action, detail = "created", "created new sticky comment"
            row_count = 1

        apply_label_changes(client, api_base, issue_number, add_labels, remove_labels)
        return {
            "action": action,
            "comment_id": comment_id,
            "body": body,
            "rows": row_count,
            "detail": detail,
        }
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, ValueError, TypeError) as exc:
        return {
            "action": "skipped",
            "comment_id": None,
            "body": None,
            "rows": 0,
            "detail": format_warning(exc),
        }


def format_warning(exc: Exception) -> str:
    """Format a fail-open warning line for an API error."""
    if isinstance(exc, urllib.error.HTTPError):
        code = exc.code
        if code == 403:
            return (
                f"HTTP {code}: status comment update failed "
                "(issues: write / pull-requests: write permission is needed "
                "on GITHUB_TOKEN)"
            )
        return f"HTTP {code}: status comment update failed"
    msg = str(exc).strip() or type(exc).__name__
    return f"{msg}: status comment update failed"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Update the sticky status comment.")
    parser.parse_args(argv)

    repo = os.environ.get("REPO", "").strip()
    token = os.environ.get("GH_TOKEN", "")
    issue_number = os.environ.get("ISSUE_NUMBER", "").strip()
    if not issue_number:
        issue_number = os.environ.get("PR_NUMBER", "").strip()
    stage = os.environ.get("STATUS_STAGE", "").strip()
    outcome = os.environ.get("STATUS_OUTCOME", "").strip()
    details = os.environ.get("STATUS_DETAILS", "")
    run_url = os.environ.get("STATUS_RUN_URL", "").strip()
    session_url = os.environ.get("STATUS_SESSION_URL", "").strip()
    add_labels = os.environ.get("ADD_LABELS", "")
    remove_labels = os.environ.get("REMOVE_LABELS", "")

    if not repo:
        print("::error::repo is required (set the `repo` input)")
        return 1
    if not re.fullmatch(r"[0-9]+", issue_number):
        print(f"::error::issue/pr number must be numeric, got: {issue_number!r}")
        return 1
    if not stage or not outcome:
        print("::error::status-stage and status-outcome are required for status-comment mode")
        return 1

    result = update_status(
        repo=repo,
        issue_number=issue_number,
        stage=stage,
        outcome=outcome,
        details=details,
        run_url=run_url,
        session_url=session_url,
        add_labels=add_labels,
        remove_labels=remove_labels,
        token=token,
    )
    if result["action"] == "skipped":
        print(f"::warning::{result['detail']}")
    else:
        suffix = f" (comment #{result['comment_id']})" if result["comment_id"] else ""
        print(f"::notice::{result['detail']}{suffix}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
