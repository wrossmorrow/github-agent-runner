#!/usr/bin/env python3
"""upsert-issue: generic marker-based rolling tracking issue.

Scheduled read-only workflows (periodic security/CVE audits, dependency/license
checks, doc-drift audits) need a clean, non-spammy way to surface findings in a
single GitHub issue without opening a duplicate issue every run.

The rolling issue is identified by a hidden HTML marker derived from ``marker-key``
(``<!-- agentrunner:upsert-issue:<key> -->``). Open issues are paginated via
``GET /repos/{repo}/issues?state=open`` (bounded, PRs skipped) and the first open
issue whose body contains the marker is matched.

Behavior:
  * ``has-findings == "true"``: create the rolling issue when missing (title,
    comma-separated labels, formatted body) or update its body when open,
    optionally posting a dated comment and ensuring requested labels are present.
  * ``has-findings == "false"``: no-op when no open issue exists; otherwise
    (when ``auto-close-clean`` is true) post a dated clean-run comment and close
    the issue.
  * ``dry-run == "true"`` performs zero write requests (POST/PATCH).

Fail-open: GitHub API/network errors (HTTPError/URLError/TimeoutError) are logged
as ``::warning::`` and the process exits 0 so reporting never masks the upstream
job's verdict.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import urllib.error
from datetime import datetime, timezone
from typing import Any

from gh_api import GhClient, append_step_summary, write_github_output

MAX_PAGES = 5
MARKER_PATTERN = re.compile(r"[A-Za-z0-9._-]+")


def utc_timestamp(now: datetime | None = None) -> str:
    """Format ``now`` (or the current UTC time) as ``YYYY-MM-DD HH:MM:SSZ``."""
    now = now or datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%d %H:%M:%S") + "Z"


def marker_for(marker_key: str) -> str:
    """Return the hidden HTML marker for ``marker_key``.

    Raises ``ValueError`` when ``marker_key`` is empty or contains characters
    outside ``[A-Za-z0-9._-]``.
    """
    key = (marker_key or "").strip()
    if not MARKER_PATTERN.fullmatch(key):
        raise ValueError(
            f"invalid marker-key: {marker_key!r} (allowed: [A-Za-z0-9._-]+)"
        )
    return f"<!-- agentrunner:upsert-issue:{key} -->"


def parse_bool(value: Any, default: bool = False) -> bool:
    """Parse a truthy/falsey string; fall back to ``default`` when unset."""
    s = str(value or "").strip().lower()
    if not s:
        return default
    return s in {"1", "true", "yes", "y", "on"}


def split_csv(value: Any) -> list[str]:
    return [item.strip() for item in str(value or "").split(",") if item.strip()]


def build_issue_body(*, marker: str, timestamp: str, issue_body: str = "",
                     run_url: str = "", session_url: str = "") -> str:
    """Render the rolling tracking issue body (marker + run snapshot + issue body)."""
    lines = [marker, "", f"**Run (UTC):** `{timestamp}`"]
    links = _links_markdown(run_url, session_url)
    if links:
        lines.append("Links: " + links)
    if (issue_body or "").strip():
        lines.append("")
        lines.append(issue_body.strip())
    return "\n".join(lines) + "\n"


def build_comment(*, timestamp: str, issue_body: str = "", run_url: str = "",
                  session_url: str = "", clean: bool = False) -> str:
    """Render a dated comment body (findings run or clean run)."""
    label = "Clean run" if clean else "Run"
    lines = [f"**{label} (UTC):** `{timestamp}`"]
    links = _links_markdown(run_url, session_url)
    if links:
        lines.append("Links: " + links)
    if clean:
        lines.append("")
        lines.append("No findings.")
    elif (issue_body or "").strip():
        lines.append("")
        lines.append(issue_body.strip())
    return "\n".join(lines) + "\n"


def _links_markdown(run_url: str, session_url: str) -> str:
    parts = []
    if (run_url or "").strip():
        parts.append(f"[Run]({run_url.strip()})")
    if (session_url or "").strip():
        parts.append(f"[Session]({session_url.strip()})")
    return " · ".join(parts)


def _extract_issue(items: list[Any], marker: str) -> dict[str, Any] | None:
    """Return the first open (non-PR) item whose body contains the marker."""
    for item in items or []:
        if not isinstance(item, dict):
            continue
        if "pull_request" in item:
            continue
        if marker in (item.get("body") or ""):
            return item
    return None


def format_warning(exc: Exception) -> str:
    """Format a fail-open warning line for an API error."""
    if isinstance(exc, urllib.error.HTTPError):
        code = exc.code
        if code == 403:
            return (
                f"HTTP {code}: upsert-issue failed "
                "(issues: write permission is needed on GITHUB_TOKEN)"
            )
        return f"HTTP {code}: upsert-issue failed"
    msg = str(exc).strip() or type(exc).__name__
    return f"{msg}: upsert-issue failed"


def upsert_issue(*, repo: str, marker_key: str, has_findings: bool,
                 issue_title: str = "", issue_body: str = "", issue_labels: str = "",
                 run_url: str = "", session_url: str = "",
                 append_comment: bool = True, auto_close_clean: bool = True,
                 dry_run: bool = False, token: str = "", gh: Any = None,
                 now: datetime | None = None) -> dict[str, Any]:
    """Upsert the rolling tracking issue.

    Returns a result dict with keys ``action`` (``created``/``updated``/``closed``/
    ``noop``/``dry-run``/``skipped``), ``issue_number``, ``issue_url``, ``body`` and
    ``detail``. Fail-open: API errors are reported in ``detail`` with ``action ==
    "skipped"``.
    """
    marker = marker_for(marker_key)
    client = gh or GhClient(token)
    api_base = f"https://api.github.com/repos/{repo}"
    ts = utc_timestamp(now)
    labels = split_csv(issue_labels)
    body = build_issue_body(
        marker=marker, timestamp=ts, issue_body=issue_body,
        run_url=run_url, session_url=session_url,
    )
    comment = build_comment(
        timestamp=ts, issue_body=issue_body,
        run_url=run_url, session_url=session_url, clean=False,
    )
    clean_comment = build_comment(
        timestamp=ts, run_url=run_url, session_url=session_url, clean=True,
    )

    try:
        items = client.paginate(f"{api_base}/issues?state=open", max_pages=MAX_PAGES)
        existing = _extract_issue(items, marker)

        if has_findings and not existing:
            if not issue_title.strip():
                raise ValueError("issue-title is required when creating a tracking issue")
            if dry_run:
                return {
                    "action": "dry-run", "issue_number": "", "issue_url": "",
                    "body": body,
                    "detail": f"would create rolling issue titled {issue_title!r}",
                }
            resp = client.request(
                f"{api_base}/issues",
                data={
                    "title": issue_title.strip(),
                    "body": body,
                    "labels": labels,
                },
                method="POST",
            )
            number = (resp or {}).get("number", "")
            return {
                "action": "created",
                "issue_number": str(number) if number != "" else "",
                "issue_url": (resp or {}).get("html_url", "") or "",
                "body": body,
                "detail": "created rolling tracking issue",
            }

        if has_findings and existing:
            number = existing.get("number", "")
            url = existing.get("html_url", "") or ""
            if dry_run:
                suffix = " and post dated comment" if append_comment else ""
                return {
                    "action": "dry-run",
                    "issue_number": str(number), "issue_url": url,
                    "body": body,
                    "detail": f"would update issue #{number} body{suffix}",
                }
            client.request(
                f"{api_base}/issues/{number}",
                data={"body": body},
                method="PATCH",
            )
            if append_comment:
                client.request(
                    f"{api_base}/issues/{number}/comments",
                    data={"body": comment},
                    method="POST",
                )
            # Labels are best-effort: a label failure never masks the update.
            label_warning = _ensure_labels(client, api_base, number, labels)
            detail = "updated rolling tracking issue"
            if label_warning:
                detail = f"{detail} ({label_warning})"
            return {
                "action": "updated",
                "issue_number": str(number),
                "issue_url": url,
                "body": body,
                "detail": detail,
            }

        if not has_findings and not existing:
            return {
                "action": "noop",
                "issue_number": "", "issue_url": "",
                "body": "",
                "detail": "clean run; no open tracking issue found",
            }

        # has_findings == False and an open issue exists
        number = existing.get("number", "")
        url = existing.get("html_url", "") or ""
        if not auto_close_clean:
            return {
                "action": "noop",
                "issue_number": str(number), "issue_url": url,
                "body": "",
                "detail": "clean run; auto-close-clean is disabled",
            }
        if dry_run:
            return {
                "action": "dry-run",
                "issue_number": str(number), "issue_url": url,
                "body": "",
                "detail": f"would post clean-run comment and close issue #{number}",
            }
        client.request(
            f"{api_base}/issues/{number}/comments",
            data={"body": clean_comment},
            method="POST",
        )
        client.request(
            f"{api_base}/issues/{number}",
            data={"state": "closed", "state_reason": "completed"},
            method="PATCH",
        )
        return {
            "action": "closed",
            "issue_number": str(number),
            "issue_url": url,
            "body": clean_comment,
            "detail": "posted clean-run comment and closed rolling tracking issue",
        }
    except ValueError:
        # Caller-facing validation error (e.g. missing title): propagate so
        # main() exits 1 rather than fail-open.
        raise
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError,
            TypeError) as exc:
        return {
            "action": "skipped",
            "issue_number": "", "issue_url": "",
            "body": "",
            "detail": format_warning(exc),
        }


def _ensure_labels(client: Any, api_base: str, issue_number: Any, labels: list[str]) -> str:
    """Ensure requested labels are present; returns a warning string (or "")."""
    if not labels:
        return ""
    for label in labels:
        try:
            client.request(
                f"{api_base}/issues/{issue_number}/labels",
                data={"labels": [label]},
                method="POST",
            )
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError) as exc:
            return f"label {label!r} failed: {format_warning(exc)}"
    return ""


def build_summary(result: dict[str, Any], marker_key: str) -> str:
    """Render a brief Markdown summary line block for GITHUB_STEP_SUMMARY."""
    action = result.get("action", "skipped")
    number = result.get("issue_number", "")
    url = result.get("issue_url", "")
    detail = result.get("detail", "")
    lines = [f"### Upsert issue (`{marker_key}`)", ""]
    lines.append(f"- Action: `{action}`")
    if number:
        link = f" · [{url}]({url})" if url else ""
        lines.append(f"- Issue: #{number}{link}")
    if detail:
        lines.append(f"- Detail: {detail}")
    return "\n".join(lines) + "\n"


def _parse_has_findings(raw: str) -> bool | None:
    s = (raw or "").strip().lower()
    if s == "true":
        return True
    if s == "false":
        return False
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Upsert the rolling tracking issue.")
    parser.parse_args(argv)

    repo = os.environ.get("REPO", "").strip()
    token = os.environ.get("GH_TOKEN", "")
    marker_key = os.environ.get("UPSERT_MARKER_KEY", "").strip()
    has_findings_raw = os.environ.get("HAS_FINDINGS", "").strip()
    issue_title = os.environ.get("ISSUE_TITLE", "")
    issue_body = os.environ.get("ISSUE_BODY", "")
    issue_labels = os.environ.get("ISSUE_LABELS", "")
    run_url = os.environ.get("STATUS_RUN_URL", "").strip()
    session_url = os.environ.get("STATUS_SESSION_URL", "").strip()
    append_comment = parse_bool(os.environ.get("APPEND_COMMENT", ""), default=True)
    auto_close_clean = parse_bool(os.environ.get("AUTO_CLOSE_CLEAN", ""), default=True)
    dry_run = parse_bool(os.environ.get("DRY_RUN", ""), default=False)

    if not repo:
        print("::error::repo is required (set the `repo` input)")
        return 1
    if not marker_key:
        print("::error::marker-key is required for upsert-issue mode")
        return 1
    try:
        marker_for(marker_key)
    except ValueError as exc:
        print(f"::error::{exc}")
        return 1
    has_findings = _parse_has_findings(has_findings_raw)
    if has_findings is None:
        print(
            f"::error::has-findings must be \"true\" or \"false\", got: {has_findings_raw!r}"
        )
        return 1
    if has_findings and not issue_title.strip():
        print("::error::issue-title is required when has-findings=true")
        return 1

    try:
        result = upsert_issue(
            repo=repo,
            marker_key=marker_key,
            has_findings=has_findings,
            issue_title=issue_title,
            issue_body=issue_body,
            issue_labels=issue_labels,
            run_url=run_url,
            session_url=session_url,
            append_comment=append_comment,
            auto_close_clean=auto_close_clean,
            dry_run=dry_run,
            token=token,
        )
    except ValueError as exc:
        print(f"::error::{exc}")
        return 1

    if result["action"] == "skipped":
        print(f"::warning::{result['detail']}")
    elif result["action"] == "dry-run":
        print(f"::notice::dry-run: {result['detail']}")
    else:
        suffix = f" (#{result['issue_number']})" if result["issue_number"] else ""
        print(f"::notice::{result['detail']}{suffix}")

    write_github_output({
        "issue_number": result["issue_number"],
        "issue_url": result["issue_url"],
        "upsert_action": result["action"],
    })
    append_step_summary(build_summary(result, marker_key))
    return 0


if __name__ == "__main__":
    sys.exit(main())
