#!/usr/bin/env python3
"""sync-prs: server-side branch sync for behind agent PRs.

Stdlib-only. Follows the same GhClient/gh_request pattern as the other
workflow-helper modules.

Behaviour (driven by env inputs — see action.yml):
  * list open, non-draft PRs targeting the default branch whose head branch
    starts with the allowed prefix OR carries the opt-in label, and that
    carry no blocking label (cheap metadata only);
  * for PRs whose mergeability is missing/unknown (the list endpoint omits
    ``mergeable``/``mergeable_state``), fetch ``GET /pulls/{number}`` with a
    short backoff so GitHub has time to compute it, then skip PRs still
    computing or with mergeability unresolved;
  * for each PR that is not ``dirty``, call the REST Compare API
    (``GET /repos/{owner}/{repo}/compare/{base_ref}...{head_sha}``) and,
    when ``behind_by > 0``, first check ``GET /repos/{owner}/{repo}/actions/runs``
    for an in-progress or queued workflow run on the head branch and skip the
    PR when one exists (so the sync pass never moves a branch out from under a
    running writer), then call server-side
    ``PUT /repos/{owner}/{repo}/pulls/{n}/update-branch`` with the provided
    token (never ``github.token``) regardless of whether the settled
    ``mergeable_state`` is ``clean``/``has_hooks``/``unstable``/``blocked``
    (the REST enum has no ``behind`` value). PRs that already carry an
    APPROVED review on the current head SHA or a queued auto-merge are
    processed first; a Compare API or run-check failure skips the PR (no
    ``update-branch``).
  * for each ``dirty`` PR, do NOT attempt an update; log the PR number and
    optionally add a configurable label and/or post a sticky status row via
    the existing status-comment helper noting the conflict;
  * fail open per PR (one failure never aborts the loop) and write ``synced``,
    ``dirty``, ``skipped`` and ``failed`` counts to GITHUB_OUTPUT plus a
    summary table in GITHUB_STEP_SUMMARY;
  * in dry-run, log the intended calls and exit 0 without mutating anything.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from typing import Any
from urllib.parse import quote

import status_comment
from gh_api import GhClient, append_step_summary, write_github_output

DEFAULT_DEFAULT_BRANCH = "main"
DEFAULT_ALLOWED_PREFIX = "bot/"
DEFAULT_OPT_IN_LABEL = "automerge"
DEFAULT_BLOCK_LABELS = "needs-human,do-not-merge,skip-automerge"
GRAPHQL_URL = "https://api.github.com/graphql"
MAX_HYDRATE_RETRIES = 3
HYDRATE_BACKOFF_SECONDS = (1.0, 2.0, 4.0)
ACTIVE_RUN_STATUSES = frozenset({"queued", "in_progress"})

AUTO_MERGE_QUERY = """
query($owner: String!, $name: String!, $number: Int!) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $number) {
      autoMerge { enabledAt }
    }
  }
}
"""


def parse_bool(value: Any, default: bool = False) -> bool:
    """Parse a truthy/falsey string; fall back to ``default`` when unset."""
    s = str(value or "").strip().lower()
    if not s:
        return default
    return s in {"1", "true", "yes", "y", "on"}


def split_csv(value: Any) -> list[str]:
    return [item.strip() for item in str(value or "").split(",") if item.strip()]


def resolve_options(env: dict[str, Any] | None = None) -> dict[str, Any]:
    env = env if env is not None else os.environ
    return {
        "repo": str(env.get("REPO", "")).strip(),
        "token": str(env.get("GH_TOKEN", "") or ""),
        "default_branch": str(env.get("DEFAULT_BRANCH", "")).strip() or DEFAULT_DEFAULT_BRANCH,
        "allowed_branch_prefix": str(env.get("ALLOWED_BRANCH_PREFIX", "")).strip() or DEFAULT_ALLOWED_PREFIX,
        "opt_in_label": str(env.get("OPT_IN_LABEL", "")).strip() or DEFAULT_OPT_IN_LABEL,
        "block_labels": split_csv(env.get("BLOCK_LABELS", "")) or split_csv(DEFAULT_BLOCK_LABELS),
        "dry_run": parse_bool(env.get("DRY_RUN", ""), default=True),
        "dirty_label": str(env.get("DIRTY_LABEL", "")).strip(),
        "dirty_status_comment": parse_bool(env.get("DIRTY_STATUS_COMMENT", ""), default=True),
    }


def select_candidates(prs: list[dict[str, Any]] | None, *, default_branch: str = "main",
                      allowed_branch_prefix: str = "bot/", opt_in_label: str = "automerge",
                      block_labels: list[str] | set[str] | None = None) -> list[dict[str, Any]]:
    """Filter PR list down to the PRs this mode should consider.

    A candidate is: open, non-draft, targeting ``default_branch``, head branch
    starts with ``allowed_branch_prefix`` OR carries ``opt_in_label``, carrying
    NO blocking label. Mergeability is deliberately NOT filtered here: the
    list endpoint omits ``mergeable``/``mergeable_state``, so callers must
    hydrate eligible PRs via the single-PR endpoint before deciding what to do
    with the rest (behind / dirty / anything else).
    """
    if block_labels is None:
        block_labels = split_csv(DEFAULT_BLOCK_LABELS)
    blocked = set(block_labels)
    candidates: list[dict[str, Any]] = []
    for pr in prs or []:
        if not isinstance(pr, dict):
            continue
        if pr.get("state") != "open":
            continue
        if pr.get("draft"):
            continue
        if ((pr.get("base") or {}).get("ref") or "") != default_branch:
            continue
        labels = {
            (lb or {}).get("name", "")
            for lb in (pr.get("labels") or [])
            if isinstance(lb, dict)
        }
        if labels & blocked:
            continue
        head_ref = ((pr.get("head") or {}).get("ref")) or ""
        prefix = allowed_branch_prefix or ""
        if (not prefix or not head_ref.startswith(prefix)) and (not opt_in_label or opt_in_label not in labels):
            continue
        candidates.append(pr)
    return candidates


def pr_has_approved_review_on_head(pr: dict[str, Any], client: Any, api_base: str) -> bool:
    """True when an APPROVED review exists on the PR's current head SHA."""
    head_sha = ((pr.get("head") or {}).get("sha")) or ""
    reviews = client.paginate(f"{api_base}/pulls/{pr.get('number')}/reviews")
    return any(
        r.get("state") == "APPROVED" and (r.get("commit_id") == head_sha)
        for r in reviews
    )


def pr_auto_merge_queued(client: Any, repo: str, pr_number: int | str) -> bool:
    """True when the PR has native auto-merge queued. Fail-open on any error."""
    owner, _, name = str(repo).partition("/")
    if not owner or not name:
        return False
    try:
        data = client.request(
            GRAPHQL_URL,
            data={
                "query": AUTO_MERGE_QUERY,
                "variables": {"owner": owner, "name": name, "number": pr_number},
            },
        )
    except Exception:
        return False
    node = ((data or {}).get("data") or {}).get("repository") or {}
    pull_request = node.get("pullRequest") or {}
    return bool(pull_request.get("autoMerge"))


def is_priority_pr(client: Any, repo: str, pr: dict[str, Any]) -> bool:
    """True when the PR should be processed before others (approved or queued)."""
    api_base = f"https://api.github.com/repos/{repo}"
    try:
        if pr_has_approved_review_on_head(pr, client, api_base):
            return True
    except Exception:
        pass
    return pr_auto_merge_queued(client, repo, pr.get("number"))


def order_candidates(client: Any, repo: str, candidates: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Stable partition: priority PRs (approved on head / queued auto-merge) first."""
    priority: list[dict[str, Any]] = []
    rest: list[dict[str, Any]] = []
    for pr in candidates:
        try:
            is_priority = is_priority_pr(client, repo, pr)
        except Exception:
            is_priority = False
        (priority if is_priority else rest).append(pr)
    return priority + rest


def list_pull_requests(client: Any, repo: str, default_branch: str) -> list[dict[str, Any]]:
    """Fetch open PRs targeting the default branch (paginated)."""
    api_base = f"https://api.github.com/repos/{repo}"
    return client.paginate(f"{api_base}/pulls?state=open&base={default_branch}")


def fetch_pr(client: Any, repo: str, pr_number: str | int) -> dict[str, Any]:
    """Fetch a single PR via the single-PR endpoint (which computes mergeability)."""
    api_base = f"https://api.github.com/repos/{repo}"
    return client.request(f"{api_base}/pulls/{pr_number}")


def _mergeable_known(pr: dict[str, Any]) -> bool:
    """True when ``mergeable`` is resolved and ``mergeable_state`` is known."""
    return pr.get("mergeable") is not None and (pr.get("mergeable_state") or "") not in ("", "unknown")


def fetch_pr_with_retries(client: Any, repo: str, pr_number: str | int, *,
                         max_retries: int = MAX_HYDRATE_RETRIES,
                         backoff: tuple[float, ...] = HYDRATE_BACKOFF_SECONDS) -> dict[str, Any]:
    """Fetch the PR, retrying while mergeability is still computing.

    GitHub computes mergeability asynchronously, so ``mergeable``/``mergeable_state``
    start as ``None``/``"unknown"`` right after a push to the default branch;
    re-fetch with a short backoff to let it settle. The final (still unknown)
    PR is returned unchanged so the caller can exclude it.
    """
    pr = fetch_pr(client, repo, pr_number)
    for attempt in range(max_retries):
        if _mergeable_known(pr):
            return pr
        time.sleep(backoff[min(attempt, len(backoff) - 1)])
        pr = fetch_pr(client, repo, pr_number)
    return pr


def hydrate_candidate(client: Any, repo: str, pr: dict[str, Any], *,
                      max_retries: int = MAX_HYDRATE_RETRIES,
                      backoff: tuple[float, ...] = HYDRATE_BACKOFF_SECONDS) -> dict[str, Any]:
    """Return ``pr`` with mergeability hydrated from the single-PR endpoint.

    No fetch happens when the list item already carries a resolved mergeable
    state; otherwise ``GET /pulls/{number}`` is fetched (with retries) and the
    fetched fields are merged over the list item.
    """
    if _mergeable_known(pr):
        return pr
    fetched = fetch_pr_with_retries(client, repo, pr.get("number"), max_retries=max_retries, backoff=backoff)
    if not isinstance(fetched, dict):
        return pr
    return {**pr, **fetched}


def pr_is_behind(client: Any, repo: str, pr: dict[str, Any]) -> tuple[bool, int, str]:
    """Return ``(behind, behind_by, note)`` from the REST Compare API.

    Compares ``base.ref`` (candidates are already filtered to the default
    branch) against ``head.sha`` — using the SHA avoids ref-name URL-encoding
    concerns. On any HTTP/parse error, fails open: ``(False, 0, detail)`` so
    the caller skips the PR instead of guessing.
    """
    api_base = f"https://api.github.com/repos/{repo}"
    base_ref = ((pr.get("base") or {}).get("ref")) or ""
    head_sha = ((pr.get("head") or {}).get("sha")) or ""
    try:
        data = client.request(f"{api_base}/compare/{base_ref}...{head_sha}")
    except Exception as exc:
        return False, 0, f"compare check failed: {type(exc).__name__}: {exc}"
    if not isinstance(data, dict):
        return False, 0, "compare check failed: unexpected response"
    behind_by = data.get("behind_by")
    if not isinstance(behind_by, int):
        return False, 0, "compare check failed: missing behind_by"
    return behind_by > 0, behind_by, f"behind_by={behind_by}"


def head_branch_active_run(client: Any, repo: str, head_ref: str) -> tuple[bool, str]:
    """Return ``(skip, note)`` from the workflow-runs list API.

    Lists recent runs on ``head_ref``; ``skip`` is True when a queued or
    in-progress run exists (the caller must not call ``update-branch``, which
    would move the branch out from under the running writer). Fails open like
    ``pr_is_behind``: on any HTTP/parse error, returns
    ``(True, "run check failed: ...")`` so the caller skips the PR instead of
    guessing; the next sync pass picks it up.
    """
    api_base = f"https://api.github.com/repos/{repo}"
    url = f"{api_base}/actions/runs?branch={quote(head_ref, safe='')}&per_page=30"
    try:
        data = client.request(url)
    except Exception as exc:
        return True, f"run check failed: {type(exc).__name__}: {exc}"
    if not isinstance(data, dict):
        return True, "run check failed: unexpected response"
    runs = data.get("workflow_runs")
    if not isinstance(runs, list):
        return True, "run check failed: missing workflow_runs"
    for run in runs:
        if not isinstance(run, dict):
            continue
        if run.get("status") in ACTIVE_RUN_STATUSES:
            return True, f"in-progress run on head branch {head_ref} (run {run.get('id')})"
    return False, f"no in-progress run on head branch {head_ref}"


def process_pr(client: Any, repo: str, pr: dict[str, Any], *, dry_run: bool, dirty_label: str,
               dirty_status_comment: bool, token: str, default_branch: str) -> dict[str, Any]:
    """Act (or dry-run-log) on a single candidate PR. Failures propagate."""
    api_base = f"https://api.github.com/repos/{repo}"
    number = pr.get("number")
    state = pr.get("mergeable_state") or ""

    if state == "dirty":
        notes: list[str] = []
        if dry_run:
            if dirty_label:
                notes.append(f"dry-run: would add label {dirty_label!r}")
            if dirty_status_comment:
                notes.append("dry-run: would post sticky status row")
            if not notes:
                notes.append("dry-run: would not update (no dirty actions configured)")
            return {
                "number": number,
                "title": pr.get("title") or "",
                "state": state,
                "action": "dirty",
                "note": "; ".join(notes),
            }
        if dirty_label:
            client.request(
                f"{api_base}/issues/{number}/labels",
                data={"labels": [dirty_label]},
                method="POST",
            )
            notes.append(f"label {dirty_label!r}")
        if dirty_status_comment:
            status_result = status_comment.update_status(
                repo=repo,
                issue_number=number,
                stage="sync-prs",
                outcome="dirty",
                details=f"PR #{number} has conflicts with `{default_branch}`; update-branch not attempted",
                token=token,
                gh=client,
            )
            if isinstance(status_result, dict) and status_result.get("action") in {"created", "updated"}:
                notes.append("status row")
            elif isinstance(status_result, dict) and status_result.get("action") == "skipped":
                detail = status_result.get("detail") or "status row skipped"
                notes.append(f"status row skipped: {detail}")
        return {
            "number": number,
            "title": pr.get("title") or "",
            "state": state,
            "action": "dirty",
            "note": "; ".join(notes) if notes else "not attempted (no dirty actions configured)",
        }

    # Not dirty: detect behind-ness via the REST Compare API (the documented
    # mergeable_state enum has no "behind" value, so a PR that is behind its
    # base but otherwise mergeable settles to clean/has_hooks/unstable/blocked).
    behind, _behind_by, compare_note = pr_is_behind(client, repo, pr)
    if not behind:
        if compare_note.startswith("compare check failed"):
            try:
                print(f"::warning::PR #{number} {compare_note}")
            except Exception:
                pass
        return {
            "number": number,
            "title": pr.get("title") or "",
            "state": state or "unknown",
            "action": "skipped",
            "note": compare_note,
        }

    if dry_run:
        return {
            "number": number,
            "title": pr.get("title") or "",
            "state": state,
            "action": "synced",
            "note": f"dry-run: would PUT update-branch ({compare_note})",
        }
    # Live update-branch path only: never move the head branch while a queued
    # or in-progress workflow run is writing to it (the writer's
    # --force-with-lease would reject with (stale info) otherwise). Dirty-PR
    # handling does not move the branch and needs no check.
    head_ref = ((pr.get("head") or {}).get("ref")) or ""
    skip, run_note = head_branch_active_run(client, repo, head_ref)
    if skip:
        try:
            print(f"::notice::PR #{number} not updated: {run_note}")
        except Exception:
            pass
        return {
            "number": number,
            "title": pr.get("title") or "",
            "state": state,
            "action": "skipped",
            "note": run_note,
        }
    client.request(f"{api_base}/pulls/{number}/update-branch", method="PUT")
    return {
        "number": number,
        "title": pr.get("title") or "",
        "state": state,
        "action": "synced",
        "note": f"update-branch ({compare_note})",
    }


def sync_prs(*, repo: str, token: str = "", default_branch: str = "main",
             allowed_branch_prefix: str = "bot/", opt_in_label: str = "automerge",
             block_labels: list[str] | set[str] | None = None, dry_run: bool = True,
             dirty_label: str = "", dirty_status_comment: bool = True,
             gh: Any = None) -> dict[str, Any]:
    """Run one sync pass. Returns a result dict with per-PR rows and counts.

    ``gh`` is an injectable client exposing ``request(url, data=None,
    method=None)`` and ``paginate(url, ...)``; defaults to a real client built
    from ``token``.
    """
    client = gh or GhClient(token)
    if block_labels is None:
        block_labels = split_csv(DEFAULT_BLOCK_LABELS)

    prs = list_pull_requests(client, repo, default_branch)
    # Phase 1: cheap metadata-only filter (the list endpoint omits mergeability).
    candidates = select_candidates(
        prs,
        default_branch=default_branch,
        allowed_branch_prefix=allowed_branch_prefix,
        opt_in_label=opt_in_label,
        block_labels=block_labels,
    )

    rows: list[dict[str, Any]] = []
    counts = {"synced": 0, "dirty": 0, "skipped": 0, "failed": 0}

    # Phase 2: hydrate mergeability for eligible PRs, then exclude PRs that are
    # still computing (``mergeable``/``mergeable_state`` unknown). Clean-but-behind
    # PRs are NOT skipped here: the REST mergeable_state enum has no "behind"
    # value, so behind-ness is detected later via the Compare API. One hydration
    # failure must not abort the remaining PRs.
    hydrated: list[dict[str, Any]] = []
    for pr in candidates:
        try:
            pr = hydrate_candidate(client, repo, pr)
        except Exception as exc:
            rows.append({
                "number": pr.get("number"),
                "title": pr.get("title") or "",
                "state": pr.get("mergeable_state") or "unknown",
                "action": "failed",
                "note": f"{type(exc).__name__}: {exc}"[:300],
            })
            counts["failed"] += 1
            try:
                print(f"::warning::PR #{pr.get('number')} failed to load mergeability: {type(exc).__name__}: {exc}")
            except Exception:
                pass
            continue
        state = pr.get("mergeable_state") or ""
        if pr.get("mergeable") is None or state in ("", "unknown"):
            continue
        hydrated.append(pr)

    hydrated = order_candidates(client, repo, hydrated)

    for pr in hydrated:
        try:
            row = process_pr(
                client, repo, pr,
                dry_run=dry_run,
                dirty_label=dirty_label,
                dirty_status_comment=dirty_status_comment,
                token=token,
                default_branch=default_branch,
            )
        except Exception as exc:
            row = {
                "number": pr.get("number"),
                "title": pr.get("title") or "",
                "state": pr.get("mergeable_state") or "unknown",
                "action": "failed",
                "note": f"{type(exc).__name__}: {exc}"[:300],
            }
        if row["action"] == "failed":
            counts["failed"] += 1
        elif row["action"] in counts:
            counts[row["action"]] += 1
        rows.append(row)
        if row["action"] == "dirty":
            try:
                print(f"::notice::PR #{row['number']} dirty (conflicts with `{default_branch}`): {row['note']}")
            except Exception:
                pass
        elif row["action"] == "failed":
            try:
                print(f"::warning::PR #{row['number']} failed: {row['note']}")
            except Exception:
                pass

    dirty_prs = [
        int(r["number"]) for r in rows
        if r.get("action") == "dirty" and r.get("number") is not None
    ]

    return {
        "rows": rows,
        "counts": counts,
        "dirty_prs": dirty_prs,
        "dry_run": bool(dry_run),
        "default_branch": default_branch,
        "allowed_branch_prefix": allowed_branch_prefix,
        "opt_in_label": opt_in_label,
        "block_labels": list(block_labels) if isinstance(block_labels, (list, tuple)) else sorted(block_labels),
    }


def render_summary(result: dict[str, Any]) -> str:
    counts = result.get("counts") or {}
    lines = [
        "### Agent Sync PRs",
        "",
        f"- **Default branch:** `{result.get('default_branch')}`",
        f"- **Prefix / opt-in label:** `{result.get('allowed_branch_prefix')}` / `{result.get('opt_in_label')}`",
        "- **Block labels:** " + ("`" + ", ".join(result.get("block_labels") or []) + "`" if result.get("block_labels") else "`none`"),
        f"- **Mode:** {'dry-run (no mutations)' if result.get('dry_run') else 'live'}",
        "",
        "| PR | Title | mergeable_state | Action | Note |",
        "| :-- | :--- | :--- | :--- | :--- |",
    ]
    for row in result.get("rows") or []:
        note = str(row.get("note") or "").replace("|", "\\|").replace("\n", " ")
        title = str(row.get("title") or "").replace("|", "\\|").replace("\n", " ")
        lines.append(
            f"| #{row.get('number')} | {title} | {row.get('state')} | **{row.get('action')}** | {note} |"
        )
    if not result.get("rows"):
        lines.append("| — | no candidate PRs | — | skipped | no PRs to consider |")
    lines.extend([
        "",
        f"**Results:** {counts.get('synced', 0)} synced · {counts.get('dirty', 0)} dirty · "
        f"{counts.get('skipped', 0)} skipped · {counts.get('failed', 0)} failed",
        "",
    ])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sync behind agent PRs (server-side update-branch).")
    parser.parse_args(argv)

    options = resolve_options(os.environ)
    if not options["repo"]:
        print("::error::repo is required (set the `repo` input)")
        return 1

    try:
        result = sync_prs(
            repo=options["repo"],
            token=options["token"],
            default_branch=options["default_branch"],
            allowed_branch_prefix=options["allowed_branch_prefix"],
            opt_in_label=options["opt_in_label"],
            block_labels=options["block_labels"],
            dry_run=options["dry_run"],
            dirty_label=options["dirty_label"],
            dirty_status_comment=options["dirty_status_comment"],
        )
    except Exception as exc:
        print(f"::error::sync-prs failed while loading pull requests: {exc}")
        return 1

    counts = result["counts"]
    write_github_output({
        "synced": counts["synced"],
        "dirty": counts["dirty"],
        "skipped": counts["skipped"],
        "failed": counts["failed"],
        "dirty_prs": json.dumps(result["dirty_prs"], separators=(",", ":")),
    })
    append_step_summary(render_summary(result))
    print(
        f"sync-prs: {counts['synced']} synced, {counts['dirty']} dirty, "
        f"{counts['skipped']} skipped, {counts['failed']} failed"
        + (" (dry-run)" if result["dry_run"] else "")
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
