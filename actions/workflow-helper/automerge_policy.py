#!/usr/bin/env python3
"""Automerge policy-gate evaluation.

Ports the inline policy-gate logic from .github/workflows/agent-automerge.yml
into a reusable, unit-tested Python 3 stdlib module.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from typing import Any

from gh_api import GhClient, append_step_summary, write_github_output

GRAPHQL_URL = "https://api.github.com/graphql"
TRUSTED_ASSOCIATIONS = frozenset({"OWNER", "MEMBER", "COLLABORATOR"})
DEFAULT_POLICY = {
    "dryRun": True,
    "requireAgentAudit": True,
    "allowedBranchPrefixes": ["bot/"],
    "optInLabel": "automerge",
    "blockLabels": [],
    "maxChangedFiles": 10,
    "maxChangedLines": 500,
    "blockedPaths": [],
}
DEFAULT_POLICY_PATH = ".github/automerge-policy.json"

_LINKED_ISSUE_RE = re.compile(r"\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)\s+#([0-9]+)\b", re.IGNORECASE)

_REVIEW_THREADS_QUERY = """
query($owner: String!, $name: String!, $pr: Int!, $cursor: String) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $pr) {
      reviewThreads(first: 100, after: $cursor) {
        pageInfo { hasNextPage endCursor }
        nodes {
          isResolved
          comments(first: 1) {
            nodes {
              author { login }
            }
          }
        }
      }
    }
  }
}
"""


def match_glob(pattern: str, path: str) -> bool:
    """Match ``path`` against ``pattern`` supporting ``**/``, ``**``, ``*``, ``?``."""
    pat = pattern.strip().lstrip("/")
    i = 0
    out = ["^"]
    while i < len(pat):
        if pat[i:i + 3] == "**/":
            out.append("(?:.+/)?")
            i += 3
        elif pat[i:i + 2] == "**":
            out.append(".*")
            i += 2
        elif pat[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pat[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pat[i]))
            i += 1
    out.append("$")
    return re.match("".join(out), path) is not None


def extract_linked_issue(pr_body: str | None) -> str:
    """Extract the linked issue number from a PR body (empty string if none)."""
    m = _LINKED_ISSUE_RE.search(pr_body or "")
    return m.group(1) if m else ""


def load_policy(policy_path: str = DEFAULT_POLICY_PATH) -> dict[str, Any]:
    with open(policy_path, "r", encoding="utf-8") as fh:
        policy = json.load(fh)
    merged = dict(DEFAULT_POLICY)
    merged.update(policy or {})
    return merged


def count_unresolved_blocking_threads(client: Any, repo: str, pr_num: int | str, bot_login: str, bot_approved_head: bool) -> tuple[int, str]:
    """Count unresolved blocking review threads on a PR via GraphQL (paginated).

    Returns a ``(unresolved, error)`` tuple: on success ``error`` is ``""`` and
    ``unresolved`` is the number of unresolved threads that block merging. On a
    GraphQL error or missing reviewThreads payload, ``unresolved`` is 0 and
    ``error`` describes the failure so callers can fail closed.

    Threads authored by ``bot_login`` / ``bot_slug`` are ignored once
    ``bot_approved_head`` is true; all other unresolved threads count.
    """
    owner, name = repo.split("/", 1)
    bot_slug = bot_login[:-len("[bot]")] if bot_login.endswith("[bot]") else bot_login
    bot_logins = {x for x in (bot_login, bot_slug) if x}
    unresolved = 0
    cursor = None
    while True:
        gql = client.request(
            GRAPHQL_URL,
            data={
                "query": _REVIEW_THREADS_QUERY,
                "variables": {"owner": owner, "name": name, "pr": int(pr_num), "cursor": cursor},
            },
        )
        if gql.get("errors"):
            return 0, f"GraphQL reviewThreads query error: {gql['errors'][0].get('message', 'unknown')}"
        rt = (((gql.get("data") or {}).get("repository") or {}).get("pullRequest") or {}).get("reviewThreads")
        if not rt:
            return 0, "failed to read PR reviewThreads from GraphQL"
        for node in rt.get("nodes") or []:
            if node.get("isResolved"):
                continue
            c_nodes = (node.get("comments") or {}).get("nodes") or []
            root_author = ((c_nodes[0].get("author") or {}).get("login") or "") if c_nodes else ""
            if bot_approved_head and root_author and root_author in bot_logins:
                continue
            unresolved += 1
        page_info = rt.get("pageInfo") or {}
        if not page_info.get("hasNextPage"):
            break
        cursor = page_info.get("endCursor")
        if not cursor:
            return 0, "failed to read PR reviewThreads: next page cursor missing"
    return unresolved, ""


def evaluate_policy(*, repo: str, pr_num: int | str, event_name: str, token: str, policy: dict[str, Any] | None = None, policy_path: str | None = None,
                    default_branch: str = "main", bot_login: str = "", review_login: str = "",
                    review_commit_id: str = "", gh: Any = None) -> dict[str, Any]:
    """Evaluate a PR against the automerge policy.

    Returns the outputs dict (always, on decline via the same shape) with keys:
    eligible, dry_run, require_agent_audit, pr_number, head_sha, head_ref, base_ref,
    linked_issue, block_labels, require_opt_in_label, reason.

    ``gh`` is an injectable client exposing ``request(url, data=None)`` and
    ``paginate(url)``; defaults to a real REST/GraphQL client built from ``token``.
    """
    if policy is None:
        policy = load_policy(policy_path or DEFAULT_POLICY_PATH)

    dry_run = bool(policy.get("dryRun", True))
    require_audit = bool(policy.get("requireAgentAudit", True))
    allowed_prefixes = list(policy.get("allowedBranchPrefixes", ["bot/"]))
    opt_in_label = str(policy.get("optInLabel", "automerge"))
    block_labels = set(policy.get("blockLabels", []))
    max_files = int(policy.get("maxChangedFiles", 10))
    max_lines = int(policy.get("maxChangedLines", 500))
    blocked_patterns = list(policy.get("blockedPaths", []))

    client = gh or GhClient(token)
    api_base = f"https://api.github.com/repos/{repo}"

    pr = client.request(f"{api_base}/pulls/{pr_num}")

    head_sha = (pr.get("head") or {}).get("sha", "")
    head_ref = (pr.get("head") or {}).get("ref", "")
    base_ref = (pr.get("base") or {}).get("ref", "main")
    head_repo = ((pr.get("head") or {}).get("repo") or {}).get("full_name", "")
    pr_author = ((pr.get("user") or {}).get("login")) or ""
    labels = {lb.get("name", "") for lb in (pr.get("labels") or [])}
    linked_issue = extract_linked_issue(pr.get("body") or "")

    block_labels_csv = ",".join(sorted(block_labels))
    require_opt_in_label = ""

    def fail(reason: str) -> dict[str, Any]:
        return {
            "eligible": "false",
            "dry_run": str(dry_run).lower(),
            "require_agent_audit": str(require_audit).lower(),
            "pr_number": pr_num,
            "head_sha": head_sha,
            "head_ref": head_ref,
            "base_ref": base_ref,
            "linked_issue": linked_issue,
            "block_labels": block_labels_csv,
            "require_opt_in_label": require_opt_in_label,
            "reason": reason,
        }

    if pr.get("state") != "open":
        return fail(f"PR state is {pr.get('state')!r}, expected 'open'")
    if pr.get("draft"):
        return fail("PR is marked as draft")
    if head_repo != repo:
        return fail(f"PR head repo {head_repo!r} does not match {repo!r}")
    if base_ref != default_branch:
        return fail(f"PR base ref {base_ref!r} does not match default branch {default_branch!r}")
    if pr.get("mergeable_state") == "dirty":
        return fail("PR has merge conflicts (mergeable_state == 'dirty')")

    blocked_found = sorted(labels & block_labels)
    if blocked_found:
        return fail(f"PR carries blocking label(s): {', '.join(blocked_found)}")

    branch_allowed = any(head_ref.startswith(p) for p in allowed_prefixes)
    if not branch_allowed:
        if opt_in_label not in labels:
            return fail(
                f"head ref {head_ref!r} does not match allowedBranchPrefixes {allowed_prefixes} "
                f"and lacks {opt_in_label!r} label"
            )
        require_opt_in_label = opt_in_label

    bot_approved_head = False
    if event_name == "pull_request_review":
        if review_commit_id != head_sha:
            return fail(f"approval commit {review_commit_id} does not match current HEAD {head_sha}")
        bot_approved_head = bool(bot_login and review_login == bot_login)
    else:
        reviews = client.paginate(f"{api_base}/pulls/{pr_num}/reviews")
        current_approvals = [
            r for r in reviews
            if r.get("state") == "APPROVED"
            and r.get("commit_id") == head_sha
            and ((r.get("user") or {}).get("login") or "") != pr_author
            and (
                (bot_login and ((r.get("user") or {}).get("login") or "") == bot_login)
                or r.get("author_association") in TRUSTED_ASSOCIATIONS
            )
        ]
        if not current_approvals:
            return fail(f"no current-HEAD approval on {head_sha} from {bot_login or 'trusted maintainer'}")
        bot_approved_head = bool(
            bot_login and any(((r.get("user") or {}).get("login") or "") == bot_login for r in current_approvals)
        )

    changed_files = int(pr.get("changed_files") or 0)
    changed_lines = int(pr.get("additions") or 0) + int(pr.get("deletions") or 0)
    if changed_files > max_files:
        return fail(f"changed files {changed_files} exceeds maxChangedFiles ({max_files})")
    if changed_lines > max_lines:
        return fail(f"changed lines {changed_lines} exceeds maxChangedLines ({max_lines})")

    pr_files = client.paginate(f"{api_base}/pulls/{pr_num}/files")

    if len(pr_files) > max_files:
        return fail(f"enumerated changed files {len(pr_files)} exceeds maxChangedFiles ({max_files})")

    matched_blocked = []
    for f in pr_files:
        for path in filter(None, [f.get("filename"), f.get("previous_filename")]):
            for pat in blocked_patterns:
                if match_glob(pat, path):
                    matched_blocked.append(f"{path} (matches {pat})")
                    break
    if matched_blocked:
        return fail("touches blocked path(s): " + "; ".join(matched_blocked[:5]))

    # Unresolved threads blocked by the pinned review bot are ignored once that
    # bot has approved the current HEAD commit; unresolved human/other threads block.
    unresolved, threads_error = count_unresolved_blocking_threads(
        client, repo, pr_num, bot_login, bot_approved_head
    )
    if threads_error:
        return fail(threads_error)

    if unresolved > 0:
        return fail(f"PR has {unresolved} unresolved blocking review thread(s)")

    return {
        "eligible": "true",
        "dry_run": str(dry_run).lower(),
        "require_agent_audit": str(require_audit).lower(),
        "pr_number": pr_num,
        "head_sha": head_sha,
        "head_ref": head_ref,
        "base_ref": base_ref,
        "linked_issue": linked_issue,
        "block_labels": block_labels_csv,
        "require_opt_in_label": require_opt_in_label,
        "reason": f"passed all policy gates ({changed_files} files, {changed_lines} lines, 0 unresolved blocking threads)",
    }


def build_summary(vals: dict[str, Any]) -> str:
    lines = [
        "### Agent Automerge Policy Gate\n\n",
        f"- **PR:** #{vals['pr_number']}\n",
        f"- **Eligible:** `{vals['eligible']}`\n",
        f"- **Dry Run:** `{vals['dry_run']}`\n",
        f"- **Agent Audit Required:** `{vals['require_agent_audit']}`\n",
    ]
    if vals.get("linked_issue"):
        lines.append(f"- **Linked Issue:** #{vals['linked_issue']}\n")
    lines.append(f"- **Reason:** {vals['reason']}\n")
    return "".join(lines)


def write_outputs(vals: dict[str, Any], output_path: str | None = None, summary_path: str | None = None) -> None:
    write_github_output(vals, output_path=output_path)
    append_step_summary(build_summary(vals), summary_path=summary_path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate a PR against the automerge policy gate.")
    parser.add_argument("--policy", default=DEFAULT_POLICY_PATH,
                        help="path to the automerge policy JSON file")
    args = parser.parse_args(argv)

    repo = os.environ.get("REPO", "")
    token = os.environ.get("GH_TOKEN", "")
    pr_num_raw = os.environ.get("PR_NUMBER", "").strip()
    event_name = os.environ.get("EVENT_NAME", "")
    bot_login = os.environ.get("BOT_LOGIN", "").strip()
    review_login = os.environ.get("REVIEW_LOGIN", "").strip()
    review_commit_id = os.environ.get("REVIEW_COMMIT_ID", "").strip()
    default_branch = os.environ.get("DEFAULT_BRANCH", "main").strip() or "main"

    if not re.fullmatch(r"[0-9]+", pr_num_raw):
        print(f"::error::pr_number must be numeric, got: {pr_num_raw!r}")
        return 1
    pr_num = int(pr_num_raw)

    policy = load_policy(args.policy)
    vals = evaluate_policy(
        repo=repo,
        pr_num=pr_num,
        event_name=event_name,
        token=token,
        policy=policy,
        default_branch=default_branch,
        bot_login=bot_login,
        review_login=review_login,
        review_commit_id=review_commit_id,
    )
    write_outputs(vals)
    if vals["eligible"] != "true":
        print(f"Policy gate declined automerge: {vals['reason']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
