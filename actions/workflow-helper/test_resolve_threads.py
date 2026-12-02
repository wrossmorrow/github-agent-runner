#!/usr/bin/env python3
"""Unit tests for the workflow-helper resolve-threads helper."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stdout
from typing import Any
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import resolve_threads

REPO = "owner/repo"
PR_NUMBER = 7
BOT_LOGIN = "review-bot[bot]"
BOT_LOGIN_PLAIN = "review-bot"


def thread_node(thread_id: str, *, resolved: bool = False, login: str = "review-bot[bot]", typename: str = "Bot") -> dict[str, Any]:
    return {
        "id": thread_id,
        "isResolved": resolved,
        "comments": {"nodes": [{"author": {"__typename": typename, "login": login}}]},
    }


def human_thread_node(thread_id: str, *, resolved: bool = False, login: str = "human1") -> dict[str, Any]:
    return thread_node(thread_id, resolved=resolved, login=login, typename="User")


def threads_page(nodes: list[dict[str, Any]], has_next: bool = False, end_cursor: str | None = None) -> dict[str, Any]:
    return {
        "data": {
            "repository": {
                "pullRequest": {
                    "reviewThreads": {
                        "pageInfo": {"hasNextPage": has_next, "endCursor": end_cursor},
                        "nodes": nodes,
                    }
                }
            }
        }
    }


def http_error(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(
        "https://api.github.com/graphql", code, "reason", {}, None,
    )


def forbidden_errors(message: str = "Resource not accessible by integration") -> dict[str, list[dict[str, str]]]:
    return {"errors": [{"message": message}]}


class FakeGh:
    """Test double exposing request/paginate (same interface as GhClient).

    ``pages`` is the list of reviewThreads GraphQL responses served in order;
    each query request is recorded in self.graphql_requests. ``fail_with`` makes
    every thread-page query raise the given exception. ``resolve_fail_with`` and
    ``resolve_errors`` make ``resolveReviewThread`` mutations fail (with the given
    exception or a GraphQL errors response); when ``resolve_fail_ids`` is set,
    only mutations for those thread IDs fail (the rest succeed).
    """

    def __init__(self, pages: list[dict[str, Any]] | None = None, fail_with: Exception | None = None,
                 resolve_fail_with: Exception | None = None, resolve_errors: dict[str, Any] | None = None,
                 resolve_fail_ids: list[str] | set[str] | None = None) -> None:
        self.pages = list(pages if pages is not None else [threads_page([])])
        self.fail_with = fail_with
        self.resolve_fail_with = resolve_fail_with
        self.resolve_errors = resolve_errors
        self.resolve_fail_ids = set(resolve_fail_ids or ())
        self.resolved = []
        self.graphql_requests = []
        self._page = 0

    def request(self, url: str, data: dict[str, Any] | None = None, method: str | None = None) -> Any:
        query = (data or {}).get("query", "")
        if "resolveReviewThread" in query:
            thread_id = (data or {}).get("variables", {}).get("id")
            self.resolved.append(thread_id)
            should_fail = thread_id in self.resolve_fail_ids
            if should_fail and self.resolve_fail_with is not None:
                raise self.resolve_fail_with
            if should_fail and self.resolve_errors is not None:
                return self.resolve_errors
            return {"data": {"resolveReviewThread": {"thread": {"id": thread_id, "isResolved": True}}}}
        self.graphql_requests.append(data or {})
        if self.fail_with is not None:
            raise self.fail_with
        page = self.pages[min(self._page, len(self.pages) - 1)]
        self._page += 1
        return page

    def paginate(self, url: str, page_size: int = 100, max_pages: int | None = None) -> list[Any]:  # unused
        return []


def call_resolve(fake: FakeGh, **overrides: Any) -> dict[str, Any]:
    kwargs = dict(
        repo=REPO,
        pr_number=PR_NUMBER,
        bot_login=BOT_LOGIN,
        thread_ids="",
        resolve_all=False,
        gh=fake,
    )
    kwargs.update(overrides)
    return resolve_threads.resolve_threads(**kwargs)


class TestExplicitThreadIds(unittest.TestCase):
    def test_resolves_only_allowlisted_unresolved_bot_threads(self) -> None:
        page = threads_page([
            thread_node("t1"),                       # bot, unresolved -> resolve
            human_thread_node("t2"),                 # human -> skip
            thread_node("t3", resolved=True),        # already resolved -> skip
            thread_node("t4", login="review-bot", typename="Bot"),  # normalized -> resolve
        ])
        fake = FakeGh(pages=[page])
        result = call_resolve(fake, thread_ids=json.dumps(["t1", "t2", "t3", "unknown", "t4"]))
        self.assertEqual(fake.resolved, ["t1", "t4"])
        self.assertEqual(result["resolved_count"], 2)
        self.assertEqual(result["failed_count"], 0)
        self.assertEqual(result["warnings"], [])

    def test_duplicates_are_deduplicated(self) -> None:
        page = threads_page([thread_node("t1")])
        fake = FakeGh(pages=[page])
        result = call_resolve(fake, thread_ids=json.dumps(["t1", "t1", "t1"]))
        self.assertEqual(fake.resolved, ["t1"])
        self.assertEqual(result["resolved_count"], 1)

    def test_malformed_thread_ids_json_resolves_nothing(self) -> None:
        page = threads_page([thread_node("t1")])
        fake = FakeGh(pages=[page])
        result = call_resolve(fake, thread_ids="not json")
        self.assertEqual(fake.resolved, [])
        self.assertEqual(result["resolved_count"], 0)
        self.assertEqual(result["failed_count"], 0)
        self.assertTrue(any("THREAD_IDS" in w for w in result["warnings"]))

    def test_non_list_thread_ids_resolves_nothing(self) -> None:
        page = threads_page([thread_node("t1")])
        fake = FakeGh(pages=[page])
        result = call_resolve(fake, thread_ids=json.dumps({"thread_id": "t1"}))
        self.assertEqual(fake.resolved, [])
        self.assertEqual(result["resolved_count"], 0)

    def test_empty_thread_ids_resolves_nothing(self) -> None:
        page = threads_page([thread_node("t1")])
        fake = FakeGh(pages=[page])
        result = call_resolve(fake, thread_ids="")
        self.assertEqual(fake.resolved, [])
        self.assertEqual(result["resolved_count"], 0)
        self.assertEqual(result["failed_count"], 0)
        self.assertEqual(result["warnings"], [])


class TestPaginationAndNormalization(unittest.TestCase):
    def test_paginates_review_threads_and_normalizes_bot_typename(self) -> None:
        page1 = threads_page(
            [thread_node("t1", login="review-bot", typename="Bot")],
            has_next=True, end_cursor="cursor-1",
        )
        page2 = threads_page(
            [thread_node("t2", login="review-bot[bot]", typename="Bot")],
        )
        fake = FakeGh(pages=[page1, page2])
        result = call_resolve(fake, thread_ids=json.dumps(["t1", "t2"]))
        self.assertEqual(fake.resolved, ["t1", "t2"])
        self.assertEqual(result["resolved_count"], 2)
        self.assertEqual(len(fake.graphql_requests), 2)
        # The second page was requested with the endCursor from page 1.
        self.assertEqual(fake.graphql_requests[1]["variables"]["cursor"], "cursor-1")

    def test_bot_login_without_suffix_matches_suffixed_author(self) -> None:
        page = threads_page([thread_node("t1", login="review-bot[bot]", typename="Bot")])
        fake = FakeGh(pages=[page])
        result = call_resolve(fake, bot_login=BOT_LOGIN_PLAIN, thread_ids=json.dumps(["t1"]))
        self.assertEqual(fake.resolved, ["t1"])

    def test_human_typename_login_with_bot_suffix_is_not_treated_as_bot_when_login_differs(self) -> None:
        # A User-typename author whose login happens to carry the [bot] suffix
        # still resolves only when the pinned bot login matches exactly; a
        # *different* bot login must not match at all.
        page = threads_page([thread_node("t1", login="someone[bot]", typename="User")])
        fake = FakeGh(pages=[page])
        result = call_resolve(fake, thread_ids=json.dumps(["t1"]))
        self.assertEqual(fake.resolved, [])
        self.assertEqual(result["resolved_count"], 0)


class TestResolveAllBotThreads(unittest.TestCase):
    def test_resolves_all_unresolved_bot_threads_and_ignores_human_threads(self) -> None:
        page = threads_page([
            thread_node("t1"),
            thread_node("t2", login="review-bot", typename="Bot"),
            human_thread_node("t3"),
            thread_node("t4", resolved=True),
        ])
        fake = FakeGh(pages=[page])
        result = call_resolve(fake, resolve_all=True, thread_ids="")
        self.assertEqual(fake.resolved, ["t1", "t2"])
        self.assertEqual(result["resolved_count"], 2)
        self.assertEqual(result["failed_count"], 0)


class TestEmptyInputs(unittest.TestCase):
    def test_missing_bot_login_refuses_and_exits_zero(self) -> None:
        page = threads_page([thread_node("t1")])
        fake = FakeGh(pages=[page])
        result = call_resolve(fake, bot_login="", thread_ids=json.dumps(["t1"]))
        self.assertEqual(fake.resolved, [])
        self.assertEqual(result["resolved_count"], 0)
        self.assertEqual(result["failed_count"], 0)
        self.assertTrue(any("BOT_LOGIN" in w for w in result["warnings"]))

    def test_whitespace_bot_login_refuses(self) -> None:
        page = threads_page([thread_node("t1")])
        fake = FakeGh(pages=[page])
        result = call_resolve(fake, bot_login="   ", thread_ids=json.dumps(["t1"]))
        self.assertEqual(fake.resolved, [])
        self.assertEqual(result["resolved_count"], 0)

    def test_empty_thread_ids_with_resolve_all_false_resolves_nothing(self) -> None:
        page = threads_page([thread_node("t1")])
        fake = FakeGh(pages=[page])
        result = call_resolve(fake, thread_ids="", resolve_all=False)
        self.assertEqual(fake.resolved, [])
        self.assertEqual(result["resolved_count"], 0)
        self.assertEqual(result["warnings"], [])


class TestFailOpen(unittest.TestCase):
    def test_graphql_forbidden_on_resolve_fails_open(self) -> None:
        page = threads_page([thread_node("t1")])
        fake = FakeGh(pages=[page], resolve_errors=forbidden_errors(), resolve_fail_ids={"t1"})
        result = call_resolve(fake, thread_ids=json.dumps(["t1"]))
        self.assertEqual(result["resolved_count"], 0)
        self.assertEqual(result["failed_count"], 1)
        self.assertTrue(any("contents: write" in w and "pull-requests: write" in w
                            for w in result["warnings"]))

    def test_http_403_on_resolve_fails_open(self) -> None:
        page = threads_page([thread_node("t1")])
        fake = FakeGh(pages=[page], resolve_fail_with=http_error(403), resolve_fail_ids={"t1"})
        result = call_resolve(fake, thread_ids=json.dumps(["t1"]))
        self.assertEqual(result["resolved_count"], 0)
        self.assertEqual(result["failed_count"], 1)
        self.assertTrue(any("contents: write" in w and "pull-requests: write" in w
                            for w in result["warnings"]))

    def test_http_403_on_verification_fails_open_with_zero_mutations(self) -> None:
        fake = FakeGh(fail_with=http_error(403))
        result = call_resolve(fake, thread_ids=json.dumps(["t1"]))
        self.assertEqual(fake.resolved, [])
        self.assertEqual(result["resolved_count"], 0)
        self.assertEqual(result["failed_count"], 0)
        self.assertTrue(any("contents: write" in w and "pull-requests: write" in w
                            for w in result["warnings"]))

    def test_graphql_error_on_verification_fails_open_with_zero_mutations(self) -> None:
        page = forbidden_errors()
        fake = FakeGh(pages=[page])
        result = call_resolve(fake, thread_ids=json.dumps(["t1"]))
        self.assertEqual(fake.resolved, [])
        self.assertEqual(result["resolved_count"], 0)
        self.assertEqual(result["failed_count"], 0)
        self.assertTrue(any("contents: write" in w and "pull-requests: write" in w
                            for w in result["warnings"]))

    def test_url_error_on_verification_fails_open(self) -> None:
        fake = FakeGh(fail_with=urllib.error.URLError("connection refused"))
        result = call_resolve(fake, thread_ids=json.dumps(["t1"]))
        self.assertEqual(fake.resolved, [])
        self.assertEqual(result["resolved_count"], 0)
        self.assertEqual(result["failed_count"], 0)

    def test_url_error_on_resolve_fails_open_per_thread(self) -> None:
        page = threads_page([thread_node("t1"), thread_node("t2")])
        fake = FakeGh(
            pages=[page],
            resolve_fail_with=urllib.error.URLError("boom"),
            resolve_fail_ids={"t1", "t2"},
        )
        result = call_resolve(fake, thread_ids=json.dumps(["t1", "t2"]))
        self.assertEqual(result["resolved_count"], 0)
        self.assertEqual(result["failed_count"], 2)

    def test_mixed_success_and_failure_counts_accurate(self) -> None:
        page = threads_page([thread_node("t1"), thread_node("t2")])
        fake = FakeGh(
            pages=[page],
            resolve_errors=forbidden_errors(),
            resolve_fail_ids={"t2"},
        )
        result = call_resolve(fake, thread_ids=json.dumps(["t1", "t2"]))
        self.assertEqual(fake.resolved, ["t1", "t2"])
        self.assertEqual(result["resolved_count"], 1)
        self.assertEqual(result["failed_count"], 1)


class TestCliMain(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.output = os.path.join(self.tmp.name, "gh_output.txt")
        self.env_keys = ["REPO", "GH_TOKEN", "PR_NUMBER", "BOT_LOGIN", "THREAD_IDS",
                         "RESOLVE_ALL_BOT_THREADS", "GITHUB_OUTPUT"]
        self._saved = {k: os.environ.get(k) for k in self.env_keys}
        for key in self.env_keys:
            os.environ.pop(key, None)
        os.environ["REPO"] = REPO
        os.environ["GH_TOKEN"] = "token"
        os.environ["PR_NUMBER"] = str(PR_NUMBER)
        os.environ["BOT_LOGIN"] = BOT_LOGIN
        os.environ["THREAD_IDS"] = ""
        os.environ["RESOLVE_ALL_BOT_THREADS"] = "false"
        os.environ["GITHUB_OUTPUT"] = self.output

    def tearDown(self) -> None:
        for key, value in self._saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        self.tmp.cleanup()

    def _capture(self, argv: list[str] | None = None) -> tuple[int, str]:
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = resolve_threads.main(list(argv or []))
        return code, stdout.getvalue()

    def _fake_client(self, fake: FakeGh) -> Any:
        return patch.object(resolve_threads, "GhClient", lambda token: fake)

    def test_main_writes_outputs_and_exits_zero(self) -> None:
        page = threads_page([thread_node("t1")])
        fake = FakeGh(pages=[page])
        os.environ["THREAD_IDS"] = json.dumps(["t1"])
        with self._fake_client(fake):
            code, out = self._capture()
        self.assertEqual(code, 0)
        self.assertEqual(fake.resolved, ["t1"])
        self.assertIn("::notice::", out)
        with open(self.output, encoding="utf-8") as fh:
            content = fh.read()
        self.assertIn("resolved_count=1", content)
        self.assertIn("failed_count=0", content)

    def test_main_empty_thread_ids_exits_zero_with_zero_counts(self) -> None:
        page = threads_page([thread_node("t1")])
        fake = FakeGh(pages=[page])
        with self._fake_client(fake):
            code, out = self._capture()
        self.assertEqual(code, 0)
        self.assertEqual(fake.resolved, [])
        with open(self.output, encoding="utf-8") as fh:
            content = fh.read()
        self.assertIn("resolved_count=0", content)
        self.assertIn("failed_count=0", content)

    def test_main_missing_bot_login_exits_zero_with_warning(self) -> None:
        os.environ["BOT_LOGIN"] = ""
        os.environ["THREAD_IDS"] = json.dumps(["t1"])
        fake = FakeGh(pages=[threads_page([thread_node("t1")])])
        with self._fake_client(fake):
            code, out = self._capture()
        self.assertEqual(code, 0)
        self.assertEqual(fake.resolved, [])
        self.assertIn("::warning::", out)
        self.assertIn("BOT_LOGIN", out)

    def test_main_resolve_all_bot_threads_env_true(self) -> None:
        page = threads_page([
            thread_node("t1"),
            human_thread_node("t2"),
        ])
        fake = FakeGh(pages=[page])
        os.environ["RESOLVE_ALL_BOT_THREADS"] = "true"
        with self._fake_client(fake):
            code, out = self._capture()
        self.assertEqual(code, 0)
        self.assertEqual(fake.resolved, ["t1"])

    def test_main_http_403_fail_open_exits_zero(self) -> None:
        fake = FakeGh(fail_with=http_error(403))
        os.environ["THREAD_IDS"] = json.dumps(["t1"])
        with self._fake_client(fake):
            code, out = self._capture()
        self.assertEqual(code, 0)
        self.assertIn("::warning::", out)
        self.assertIn("contents: write", out)
        with open(self.output, encoding="utf-8") as fh:
            content = fh.read()
        self.assertIn("resolved_count=0", content)
        self.assertIn("failed_count=0", content)

    def test_main_invalid_repo_fails_fast(self) -> None:
        os.environ["REPO"] = "not-a-repo"
        with self._fake_client(FakeGh([])):
            code, out = self._capture()
        self.assertEqual(code, 1)
        self.assertIn("::error::", out)

    def test_main_invalid_pr_number_fails_fast(self) -> None:
        os.environ["PR_NUMBER"] = "abc"
        with self._fake_client(FakeGh([])):
            code, out = self._capture()
        self.assertEqual(code, 1)
        self.assertIn("::error::", out)


if __name__ == "__main__":
    unittest.main()
