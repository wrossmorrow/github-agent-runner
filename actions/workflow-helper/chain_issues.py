#!/usr/bin/env python3
"""chain-issues: find-ready-dependents mode for chained issue solving.

Stdlib-only. Follows the same GhClient/gh_request pattern as the other
workflow-helper modules (see sync_prs.py for the reference structure).

Behaviour (driven by env inputs — see action.yml):
  * trigger gate: when ``ISSUE_NUMBER`` is set, the triggering issue must be
    ``state == "closed"`` with ``state_reason == "completed"`` — closing as
    ``not_planned`` does not unblock anything; when unset, run a manual
    full-queue scan with no trigger gate;
  * queue scan: list open issues carrying the queue label (paginated),
    skipping entries that are actually PRs (the issues list includes PRs);
  * dependency parsing: strip fenced code blocks (``` / ~~~ fences) from each
    issue body, then collect bare same-repo ``#N`` refs from
    ``Depends on #N`` / ``Blocked by #N`` lines (case-insensitive); ignore
    cross-repo ``owner/repo#N`` refs and self-refs;
  * ready only when EVERY parsed dependency is closed as completed (per-dep
    GET, cached), at least one dependency exists, and — when a triggering
    issue is set — the trigger issue itself is among the dependencies;
  * skip queue issues carrying a block label, or ones that already have an
    open PR with head ref ``bot/issue-<n>`` (one open-PRs scan, compared by
    head ref);
  * atomic claim (live mode only): ``DELETE /repos/{repo}/issues/{n}/labels/
    {queue-label}``; an HTTP 404 means another run won the race — skip the
    issue and note it; dry-run logs the intended call with zero writes;
  * cap the ready list at ``MAX_DISPATCH``; fail open per issue (one failure
    never aborts the scan);
  * write ``ready_issues`` (compact JSON int array), ``ready``, ``skipped``
    and ``failed`` counts to GITHUB_OUTPUT plus a summary table in
    GITHUB_STEP_SUMMARY.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from typing import Any
from urllib.error import HTTPError
from urllib.parse import quote

from gh_api import GhClient, append_step_summary, write_github_output

DEFAULT_QUEUE_LABEL = "queued-solve"
DEFAULT_BLOCK_LABELS = "needs-human,do-not-merge,blocked"
DEFAULT_MAX_DISPATCH = 2

# ``Depends on #N`` / ``Blocked by #N`` keywords, case-insensitive, anywhere
# in the line; the rest of the line is scanned for bare ``#N`` refs.
DEP_KEYWORD_RE = re.compile(r"(?:depends\s+on|blocked\s+by)", re.IGNORECASE)
# Bare same-repo ref: a ``#N`` NOT preceded by a word char or ``/`` (the
# latter rules out cross-repo ``owner/repo#N`` references).
BARE_REF_RE = re.compile(r"(?<![A-Za-z0-9_/])#(\d+)")
ISSUE_BRANCH_PREFIX = "bot/issue-"


def parse_bool(value: Any, default: bool = False) -> bool:
    """Parse a truthy/falsey string; fall back to ``default`` when unset."""
    s = str(value or "").strip().lower()
    if not s:
        return default
    return s in {"1", "true", "yes", "y", "on"}


def split_csv(value: Any) -> list[str]:
    return [item.strip() for item in str(value or "").split(",") if item.strip()]


def parse_int(value: Any, default: int) -> int:
    try:
        n = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    return n if n > 0 else default


def resolve_options(env: dict[str, Any] | None = None) -> dict[str, Any]:
    env = env if env is not None else os.environ
    return {
        "repo": str(env.get("REPO", "")).strip(),
        "token": str(env.get("GH_TOKEN", "") or ""),
        "issue_number": str(env.get("ISSUE_NUMBER", "")).strip(),
        "queue_label": str(env.get("QUEUE_LABEL", "")).strip() or DEFAULT_QUEUE_LABEL,
        "block_labels": split_csv(env.get("BLOCK_LABELS", "")) or split_csv(DEFAULT_BLOCK_LABELS),
        "max_dispatch": parse_int(env.get("MAX_DISPATCH", ""), DEFAULT_MAX_DISPATCH),
        "dry_run": parse_bool(env.get("DRY_RUN", ""), default=True),
    }


def strip_fenced_code(body: str) -> str:
    """Remove fenced code blocks (``` and ~~~ fences) from ``body``.

    A fence line toggles fenced mode; lines between matching fences are
    dropped. Unbalanced fences drop everything after the opening fence,
    which is the safe direction (never invents dependencies).
    """
    lines = (body or "").splitlines()
    out: list[str] = []
    fence: str | None = None
    for line in lines:
        stripped = line.strip()
        marker = None
        if stripped.startswith("```"):
            marker = "```"
        elif stripped.startswith("~~~"):
            marker = "~~~"
        if fence is None:
            if marker:
                fence = marker
                continue
            out.append(line)
        elif marker == fence:
            fence = None
        # else: inside a fence — drop the line
    return "\n".join(out)


def parse_dependencies(body: str, *, self_number: int | None = None) -> list[int]:
    """Extract dependency issue numbers from an issue body.

    Only ``Depends on`` / ``Blocked by`` keyword lines count; only bare
    same-repo ``#N`` refs (cross-repo ``owner/repo#N`` and self-refs ignored)
    are collected; fenced code blocks are stripped first. Returns a
    de-duplicated, order-preserving list.
    """
    text = strip_fenced_code(body or "")
    deps: list[int] = []
    seen: set[int] = set()
    for line in text.splitlines():
        if not DEP_KEYWORD_RE.search(line):
            continue
        for match in BARE_REF_RE.findall(line):
            n = int(match)
            if self_number is not None and n == self_number:
                continue
            if n in seen:
                continue
            seen.add(n)
            deps.append(n)
    return deps


def is_completed(issue: dict[str, Any] | None) -> bool:
    """True only for ``state == "closed"`` + ``state_reason == "completed"``."""
    if not isinstance(issue, dict):
        return False
    return issue.get("state") == "closed" and issue.get("state_reason") == "completed"


def fetch_issue(client: Any, repo: str, number: int | str) -> dict[str, Any]:
    api_base = f"https://api.github.com/repos/{repo}"
    return client.request(f"{api_base}/issues/{number}")


def issue_labels(issue: dict[str, Any]) -> set[str]:
    return {
        (lb or {}).get("name", "")
        for lb in (issue.get("labels") or [])
        if isinstance(lb, dict)
    }


def open_pr_head_refs(client: Any, repo: str) -> set[str]:
    """Head refs of all open PRs (one scan; the issues list includes PRs, so
    callers cannot rely on it to detect existing work PRs)."""
    api_base = f"https://api.github.com/repos/{repo}"
    prs = client.paginate(f"{api_base}/pulls?state=open")
    return {((pr.get("head") or {}).get("ref") or "") for pr in prs if isinstance(pr, dict)}


def list_queue(client: Any, repo: str, queue_label: str) -> list[dict[str, Any]]:
    api_base = f"https://api.github.com/repos/{repo}"
    # URL-encode the label so custom labels with spaces/specials do not
    # produce a malformed query string.
    return client.paginate(f"{api_base}/issues?state=open&labels={quote(queue_label, safe='')}")


def trigger_is_completed(client: Any, repo: str, issue_number: int | str) -> bool:
    """Trigger gate: closed AND completed. ``not_planned`` does not unblock."""
    return is_completed(fetch_issue(client, repo, issue_number))


def claim_issue(client: Any, repo: str, number: int | str, queue_label: str) -> bool:
    """Atomically claim an issue by removing the queue label.

    Returns True on success. Raises on unexpected errors; the caller treats an
    HTTP 404 as "lost the claim race" and any other failure as a per-issue
    failure.
    """
    api_base = f"https://api.github.com/repos/{repo}"
    # URL-encode the label so the DELETE path is well-formed for custom
    # labels with spaces/specials (an unencoded 404 would be misreported as
    # a lost claim race).
    client.request(
        f"{api_base}/issues/{number}/labels/{quote(queue_label, safe='')}",
        method="DELETE",
    )
    return True


def find_ready_dependents(*, repo: str, token: str = "", issue_number: str = "",
                          queue_label: str = DEFAULT_QUEUE_LABEL,
                          block_labels: list[str] | set[str] | None = None,
                          max_dispatch: int = DEFAULT_MAX_DISPATCH,
                          dry_run: bool = True, gh: Any = None) -> dict[str, Any]:
    """Run one find-ready-dependents pass. Returns rows, counts and ready list.

    ``gh`` is an injectable client exposing ``request(url, data=None,
    method=None)`` and ``paginate(url, ...)``; defaults to a real client built
    from ``token``.
    """
    client = gh or GhClient(token)
    if block_labels is None:
        block_labels = split_csv(DEFAULT_BLOCK_LABELS)
    blocked = set(block_labels)
    trigger = int(issue_number) if str(issue_number).strip().isdigit() else None

    rows: list[dict[str, Any]] = []
    counts = {"ready": 0, "skipped": 0, "failed": 0}
    ready_issues: list[int] = []

    result: dict[str, Any] = {
        "rows": rows,
        "counts": counts,
        "ready_issues": ready_issues,
        "dry_run": bool(dry_run),
        "queue_label": queue_label,
        "max_dispatch": max_dispatch,
        "trigger": trigger,
        "trigger_gate": None,
    }

    # Trigger gate: only a closed+completed trigger unblocks dependents.
    if trigger is not None:
        try:
            if not trigger_is_completed(client, repo, trigger):
                result["trigger_gate"] = "not completed"
                return result
        except Exception as exc:
            result["trigger_gate"] = f"failed: {type(exc).__name__}: {exc}"
            return result
        result["trigger_gate"] = "completed"

    # One scan each: open PRs (for existing work-PR detection) and the queue.
    try:
        head_refs = open_pr_head_refs(client, repo)
    except Exception as exc:
        rows.append({
            "number": None,
            "title": "",
            "deps": [],
            "action": "failed",
            "note": f"open-PR scan failed: {type(exc).__name__}: {exc}"[:300],
        })
        counts["failed"] += 1
        return result
    try:
        queue = list_queue(client, repo, queue_label)
    except Exception as exc:
        rows.append({
            "number": None,
            "title": "",
            "deps": [],
            "action": "failed",
            "note": f"queue scan failed: {type(exc).__name__}: {exc}"[:300],
        })
        counts["failed"] += 1
        return result

    dep_cache: dict[int, bool] = {}

    def dep_completed(dep: int) -> bool:
        if dep not in dep_cache:
            dep_cache[dep] = is_completed(fetch_issue(client, repo, dep))
        return dep_cache[dep]

    for item in queue:
        if not isinstance(item, dict):
            continue
        number = item.get("number")
        title = item.get("title") or ""
        try:
            # The issues list includes PRs — skip entries carrying pull_request.
            if "pull_request" in item:
                rows.append({"number": number, "title": title, "deps": [],
                             "action": "skipped", "note": "entry is a pull request"})
                counts["skipped"] += 1
                continue
            if number is None:
                continue
            labels = issue_labels(item)
            if labels & blocked:
                rows.append({"number": number, "title": title, "deps": [],
                             "action": "skipped",
                             "note": f"blocked by label(s): {', '.join(sorted(labels & blocked))}"})
                counts["skipped"] += 1
                continue
            deps = parse_dependencies(item.get("body") or "", self_number=number)
            if not deps:
                rows.append({"number": number, "title": title, "deps": [],
                             "action": "skipped", "note": "no parsed dependencies"})
                counts["skipped"] += 1
                continue
            if trigger is not None and trigger not in deps:
                rows.append({"number": number, "title": title, "deps": deps,
                             "action": "skipped", "note": f"does not depend on trigger #{trigger}"})
                counts["skipped"] += 1
                continue
            open_deps = [d for d in deps if not dep_completed(d)]
            if open_deps:
                rows.append({"number": number, "title": title, "deps": deps,
                             "action": "skipped",
                             "note": "dependencies not completed: " + ", ".join(f"#{d}" for d in open_deps)})
                counts["skipped"] += 1
                continue
            if f"{ISSUE_BRANCH_PREFIX}{number}" in head_refs:
                rows.append({"number": number, "title": title, "deps": deps,
                             "action": "skipped",
                             "note": f"open PR exists for {ISSUE_BRANCH_PREFIX}{number}"})
                counts["skipped"] += 1
                continue
            if len(ready_issues) >= max_dispatch:
                rows.append({"number": number, "title": title, "deps": deps,
                             "action": "skipped",
                             "note": f"max-dispatch cap reached ({max_dispatch})"})
                counts["skipped"] += 1
                continue
            # Ready: claim atomically by removing the queue label (live only).
            if dry_run:
                rows.append({"number": number, "title": title, "deps": deps,
                             "action": "ready",
                             "note": f"dry-run: would claim (DELETE {queue_label!r} label)"})
            else:
                try:
                    claim_issue(client, repo, number, queue_label)
                except HTTPError as exc:
                    if exc.code == 404:
                        rows.append({"number": number, "title": title, "deps": deps,
                                     "action": "skipped",
                                     "note": "lost claim race (label already removed; 404)"})
                        counts["skipped"] += 1
                        continue
                    raise
                rows.append({"number": number, "title": title, "deps": deps,
                             "action": "ready", "note": f"claimed (removed {queue_label!r} label)"})
            counts["ready"] += 1
            ready_issues.append(int(number))
        except Exception as exc:
            rows.append({"number": number, "title": title, "deps": [],
                         "action": "failed",
                         "note": f"{type(exc).__name__}: {exc}"[:300]})
            counts["failed"] += 1
            try:
                print(f"::warning::issue #{number} failed: {type(exc).__name__}: {exc}")
            except Exception:
                pass

    return result


def render_summary(result: dict[str, Any]) -> str:
    counts = result.get("counts") or {}
    lines = [
        "### Chain Issues: Ready Dependents",
        "",
        f"- **Queue label:** `{result.get('queue_label')}`",
        f"- **Max dispatch:** `{result.get('max_dispatch')}`",
        f"- **Trigger:** " + (f"#{result.get('trigger')}" if result.get("trigger") is not None else "none (full-queue scan)"),
        f"- **Trigger gate:** {result.get('trigger_gate') or 'n/a'}",
        f"- **Mode:** {'dry-run (no mutations)' if result.get('dry_run') else 'live'}",
        "",
        "| Issue | Title | Deps | Action | Note |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for row in result.get("rows") or []:
        note = str(row.get("note") or "").replace("|", "\\|").replace("\n", " ")
        title = str(row.get("title") or "").replace("|", "\\|").replace("\n", " ")
        deps = ", ".join(f"#{d}" for d in (row.get("deps") or [])) or "—"
        issue = f"#{row.get('number')}" if row.get("number") is not None else "—"
        lines.append(f"| {issue} | {title} | {deps} | **{row.get('action')}** | {note} |")
    if not result.get("rows"):
        lines.append("| — | no queued issues considered | — | skipped | queue empty or gate closed |")
    ready = result.get("ready_issues") or []
    lines.extend([
        "",
        f"**Ready issues:** {json.dumps(ready, separators=(',', ':'))}",
        f"**Results:** {counts.get('ready', 0)} ready · {counts.get('skipped', 0)} skipped · "
        f"{counts.get('failed', 0)} failed",
        "",
    ])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Find ready dependents for chained issue solving.")
    parser.parse_args(argv)

    options = resolve_options(os.environ)
    if not options["repo"]:
        print("::error::repo is required (set the `repo` input)")
        return 1

    try:
        result = find_ready_dependents(
            repo=options["repo"],
            token=options["token"],
            issue_number=options["issue_number"],
            queue_label=options["queue_label"],
            block_labels=options["block_labels"],
            max_dispatch=options["max_dispatch"],
            dry_run=options["dry_run"],
        )
    except Exception as exc:
        print(f"::error::find-ready-dependents failed: {exc}")
        return 1

    counts = result["counts"]
    write_github_output({
        "ready_issues": json.dumps(result["ready_issues"], separators=(",", ":")),
        "ready": counts["ready"],
        "skipped": counts["skipped"],
        "failed": counts["failed"],
    })
    append_step_summary(render_summary(result))
    print(
        f"find-ready-dependents: {counts['ready']} ready, {counts['skipped']} skipped, "
        f"{counts['failed']} failed; ready_issues={json.dumps(result['ready_issues'], separators=(',', ':'))}"
        + (" (dry-run)" if result["dry_run"] else "")
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())