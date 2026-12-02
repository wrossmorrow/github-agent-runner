#!/usr/bin/env python3
"""Fail-open review-thread resolver for the workflow-helper gate.

Resolves GitHub review threads that were previously marked resolved by the
agent (or other allowlisted bot threads) via the ``resolveReviewThread``
GraphQL mutation. Because the mutation requires ``contents: write`` +
``pull-requests: write`` on the token, this mode is designed to be called
from an isolated job (e.g. ubuntu-latest) so the read-only review-bot never
touches thread state in-pod.

Ownership is verified server-side before any mutation: threads are paged via
``reviewThreads`` and only unresolved threads whose root comment was authored
by ``BOT_LOGIN`` are resolved. Anything else (human threads, already-resolved
threads, unknown IDs, duplicates) is silently skipped — never mutated.

Fail-open: HTTP/URL errors and GraphQL error responses (including ``FORBIDDEN``)
are reported as ``::warning::`` lines and exit 0, so a permissions or network
failure never blocks the workflow — the agent simply leaves the threads pending.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
from typing import Any

from gh_api import GhClient, write_github_output

GRAPHQL_URL = "https://api.github.com/graphql"

_REPO_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
_NUMERIC_RE = re.compile(r"[0-9]+")

# Bounded safety net against a misbehaving/absent pageInfo cursor; a PR can
# have arbitrarily many threads but this bound is far above any real PR.
_MAX_PAGES = 100

_REVIEW_THREADS_QUERY = """
query($owner: String!, $name: String!, $pr: Int!, $cursor: String) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $pr) {
      reviewThreads(first: 100, after: $cursor) {
        pageInfo { hasNextPage endCursor }
        nodes {
          id
          isResolved
          comments(first: 1) {
            nodes {
              author { __typename login }
            }
          }
        }
      }
    }
  }
}
"""

_RESOLVE_THREAD_MUTATION = """
mutation($id: ID!) {
  resolveReviewThread(input: {threadId: $id}) {
    thread {
      id
      isResolved
    }
  }
}
"""


class GraphQLError(Exception):
    """Raised when a GraphQL response is malformed or carries an errors list."""


def normalize_bot_login(typename: str | None, login: str | None) -> str:
    """Normalize a root-comment author login for bot comparison.

    Matches pkg/review/threads.go: a ``Bot`` ``__typename`` with a login that
    lacks the ``[bot]`` suffix is normalized to ``<login>[bot]``; both sides
    are compared case-insensitively.
    """
    login = (login or "").strip()
    if (typename or "").strip().lower() == "bot" and login and not login.lower().endswith("[bot]"):
        login = f"{login}[bot]"
    return login.lower()


def bot_login_variants(bot_login: str | None) -> frozenset[str]:
    """Case-insensitive variants of ``bot_login`` with/without the ``[bot]`` suffix.

    Matches automerge_policy.py: ``review-bot`` and ``review-bot[bot]`` both
    match a root comment authored by the pinned bot.
    """
    login = (bot_login or "").strip().lower()
    if not login:
        return frozenset()
    variants = {login}
    if login.endswith("[bot]"):
        variants.add(login[:-len("[bot]")])
    else:
        variants.add(f"{login}[bot]")
    return frozenset(variants)


def _author_is_bot(node_author: dict[str, Any] | None, bot_login: str) -> bool:
    variants = bot_login_variants(bot_login)
    if not variants:
        return False
    return normalize_bot_login(
        (node_author or {}).get("__typename") or "",
        (node_author or {}).get("login") or "",
    ) in variants


def fetch_unresolved_bot_thread_ids(client: Any, repo: str, pr_number: int | str, bot_login: str, max_pages: int = _MAX_PAGES) -> dict[str, bool]:
    """Return the set of unresolved review-thread IDs on the PR authored by the bot.

    Pages ``reviewThreads`` via GraphQL until ``pageInfo.hasNextPage`` is false.
    Raises ``GraphQLError`` (or propagates HTTP/URL errors) on any failure —
    callers are expected to fail open.
    """
    owner, name = repo.split("/", 1)
    verified = {}
    cursor = None
    pages = 0
    while True:
        gql = client.request(
            GRAPHQL_URL,
            data={
                "query": _REVIEW_THREADS_QUERY,
                "variables": {"owner": owner, "name": name, "pr": int(pr_number), "cursor": cursor},
            },
        )
        if not isinstance(gql, dict):
            raise GraphQLError("failed to read PR reviewThreads from GraphQL response")
        if gql.get("errors"):
            raise GraphQLError(str(gql["errors"][0].get("message", "unknown")))
        rt = (((gql.get("data") or {}).get("repository") or {}).get("pullRequest") or {}).get("reviewThreads")
        if not rt:
            raise GraphQLError("failed to read PR reviewThreads from GraphQL response")
        for node in rt.get("nodes") or []:
            if not isinstance(node, dict):
                continue
            if node.get("isResolved"):
                continue
            thread_id = str(node.get("id") or "").strip()
            if not thread_id:
                continue
            comment_nodes = ((node.get("comments") or {}).get("nodes")) or []
            root = comment_nodes[0] if comment_nodes else {}
            if not _author_is_bot((root or {}).get("author"), bot_login):
                continue
            verified[thread_id] = True
        page_info = rt.get("pageInfo") or {}
        if not page_info.get("hasNextPage"):
            break
        cursor = page_info.get("endCursor")
        if not cursor:
            raise GraphQLError("failed to read PR reviewThreads: next page cursor missing")
        pages += 1
        if pages >= max_pages:
            raise GraphQLError(f"pagination exceeded {max_pages} pages")
    return verified


def resolve_thread(client: Any, thread_id: str) -> bool:
    """Resolve a single thread. Raises on GraphQL errors or HTTP/URL failures."""
    gql = client.request(
        GRAPHQL_URL,
        data={
            "query": _RESOLVE_THREAD_MUTATION,
            "variables": {"id": thread_id},
        },
    )
    if not isinstance(gql, dict):
        raise GraphQLError("resolveReviewThread returned a malformed response")
    if gql.get("errors"):
        raise GraphQLError(str(gql["errors"][0].get("message", "unknown")))
    return True


def _format_warning(exc: Exception, context: str) -> str:
    """Format a fail-open warning line, mentioning write permissions on 403."""
    if isinstance(exc, urllib.error.HTTPError):
        code = exc.code
        if code == 403:
            return (
                "HTTP 403: " + context + " failed "
                "(contents: write + pull-requests: write permission is needed on GITHUB_TOKEN)"
            )
        return f"HTTP {code}: {context} failed"
    msg = str(exc).strip() or type(exc).__name__
    upper = msg.upper()
    if "FORBIDDEN" in upper or "RESOURCE NOT ACCESSIBLE" in upper:
        return (
            f"{msg}: {context} failed "
            "(contents: write + pull-requests: write permission is needed on GITHUB_TOKEN)"
        )
    return f"{msg}: {context} failed"


def resolve_threads(*, repo: str, pr_number: int | str, bot_login: str, thread_ids: str | None = None, resolve_all: bool = False,
                    token: str = "", gh: Any = None) -> dict[str, Any]:
    """Resolve allowlisted bot review threads on the PR.

    Returns ``{"resolved_count": int, "failed_count": int, "warnings": [str]}``.
    Never raises for API/network/GraphQL failures — those are logged as warnings
    and reported via zero mutations, so the caller can always exit 0.
    """
    result = {"resolved_count": 0, "failed_count": 0, "warnings": []}
    client = gh or GhClient(token)

    if not (bot_login or "").strip():
        result["warnings"].append("BOT_LOGIN is empty; refusing to resolve any threads (fail-open)")
        return result

    if not resolve_all:
        raw = (thread_ids or "").strip()
        if not raw:
            return result
        try:
            parsed = json.loads(raw)
        except (ValueError, TypeError) as exc:
            result["warnings"].append(
                f"could not parse THREAD_IDS as JSON ({exc}); resolving nothing"
            )
            return result
        if not isinstance(parsed, list):
            result["warnings"].append("THREAD_IDS must be a JSON array of strings; resolving nothing")
            return result
        if not parsed:
            return result

    try:
        verified = fetch_unresolved_bot_thread_ids(client, repo, pr_number, bot_login)
    except (urllib.error.HTTPError, urllib.error.URLError, GraphQLError, ValueError, TypeError) as exc:
        result["warnings"].append(_format_warning(exc, "review-thread verification"))
        return result

    if not verified:
        return result

    if resolve_all:
        targets = list(verified)
    elif parsed:
        seen = set()
        wanted = []
        for item in parsed:
            if not isinstance(item, str):
                continue
            item = item.strip()
            if not item or item in seen:
                continue
            seen.add(item)
            wanted.append(item)
        targets = [t for t in wanted if t in verified]

    for thread_id in targets:
        try:
            resolve_thread(client, thread_id)
            result["resolved_count"] += 1
        except (urllib.error.HTTPError, urllib.error.URLError, GraphQLError, ValueError, TypeError) as exc:
            result["failed_count"] += 1
            result["warnings"].append(_format_warning(exc, f"review-thread resolution (thread {thread_id})"))
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Resolve allowlisted unresolved bot review threads on a PR (fail-open)."
    )
    parser.parse_args(argv)

    repo = os.environ.get("REPO", "").strip()
    token = os.environ.get("GH_TOKEN", "")
    pr_num_raw = os.environ.get("PR_NUMBER", "").strip()
    bot_login = os.environ.get("BOT_LOGIN", "").strip()
    thread_ids_raw = os.environ.get("THREAD_IDS", "").strip()
    resolve_all_raw = os.environ.get("RESOLVE_ALL_BOT_THREADS", "").strip().lower()
    resolve_all = resolve_all_raw == "true"

    if not _REPO_RE.fullmatch(repo):
        print(f"::error::repo must be owner/name, got: {repo!r}")
        return 1
    if not _NUMERIC_RE.fullmatch(pr_num_raw):
        print(f"::error::pr_number must be numeric, got: {pr_num_raw!r}")
        return 1
    pr_num = int(pr_num_raw)

    result = resolve_threads(
        repo=repo,
        pr_number=pr_num,
        bot_login=bot_login,
        thread_ids=thread_ids_raw,
        resolve_all=resolve_all,
        token=token,
    )

    for warning in result["warnings"]:
        print(f"::warning::{warning}")
    print(
        f"::notice::resolved {result['resolved_count']} review thread(s), "
        f"{result['failed_count']} failed"
    )
    write_github_output({
        "resolved_count": result["resolved_count"],
        "failed_count": result["failed_count"],
    })
    return 0


if __name__ == "__main__":
    sys.exit(main())
