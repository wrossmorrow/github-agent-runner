#!/usr/bin/env python3
"""Unit tests for the workflow-helper status-comment helper."""

from __future__ import annotations

import io
import json
import os
import re
import sys
import unittest
import urllib.error
import urllib.parse
from contextlib import redirect_stdout
from datetime import datetime, timezone
from typing import Any
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import status_comment

REPO = "owner/repo"
NOW = datetime(2026, 11, 29, 15, 54, 18, tzinfo=timezone.utc)


def make_comment(rows: tuple[str, ...] = (), body_override: str | None = None) -> dict[str, Any]:
    body = body_override if body_override is not None else status_comment.build_body(
        "solve", "started", list(rows)
    )
    return {"id": 77, "body": body}


class FakeGh:
    """Test double exposing request/paginate (same interface as GhClient)."""

    def __init__(self, comments: list[dict[str, Any]] | None = None, fail_with: Exception | None = None, fail_when: Any = None) -> None:
        self.comments = list(comments or [])
        self.fail_with = fail_with
        self.fail_when = fail_when
        self.requests = []

    def _maybe_fail(self, method: str | None, url: str) -> None:
        if self.fail_when and self.fail_when(method, url):
            raise self.fail_with

    def paginate(self, url: str, page_size: int = 100, max_pages: int | None = None) -> list[dict[str, Any]]:
        self._maybe_fail("GET", url)
        return list(self.comments)

    def request(self, url: str, data: dict[str, Any] | None = None, method: str | None = None) -> Any:
        self._maybe_fail(method, url)
        self.requests.append({"method": method, "url": url, "data": data})
        if method == "PATCH":
            return {"id": 555}
        if method == "POST" and url.rstrip("/").endswith("/comments"):
            return {"id": 4321}
        if method == "POST" and url.rstrip("/").endswith("/labels"):
            return []
        if method == "DELETE":
            return {}
        return {}

    def calls(self, method: str | None = None, url_part: str | None = None) -> list[dict[str, Any]]:
        return [
            r for r in self.requests
            if (method is None or r["method"] == method)
            and (url_part is None or url_part in r["url"])
        ]


def http_error(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(
        "https://api.github.com/repos/owner/repo/issues/12/comments",
        code, "reason", {}, None,
    )


def url_error() -> urllib.error.URLError:
    return urllib.error.URLError("connection refused")


def call(fake: FakeGh, **kwargs: Any) -> dict[str, Any]:
    args = dict(
        repo=REPO,
        issue_number="12",
        stage="automerge",
        outcome="declined",
        token="tok",
        gh=fake,
        now=NOW,
    )
    args.update(kwargs)
    return status_comment.update_status(**args)


class TestParseRows(unittest.TestCase):
    def test_skips_exact_header_line(self) -> None:
        body = "| Time (UTC) | Stage | Outcome | Details |\n| :--- | :--- | :--- | :--- |\n"
        self.assertEqual(status_comment.parse_rows(body), [])

    def test_preserves_row_whose_details_mentions_time_utc(self) -> None:
        row = "| `2026-11-29 15:43:10Z` | `solve` | `started` | see Time (UTC) column docs |"
        body = status_comment.build_body("solve", "started", [row])
        self.assertEqual(status_comment.parse_rows(body), [row])


class TestUpdateStatus(unittest.TestCase):
    def test_creates_new_sticky_comment_when_none_exists(self) -> None:
        fake = FakeGh()
        result = call(fake, details="Policy gate: changed lines 718 exceeds maxChangedLines (500)")
        self.assertEqual(result["action"], "created")
        self.assertEqual(result["comment_id"], 4321)
        self.assertEqual(result["rows"], 1)

        posts = fake.calls(method="POST", url_part="/issues/12/comments")
        self.assertEqual(len(posts), 1)
        body = posts[0]["data"]["body"]
        self.assertIn(status_comment.MARKER, body)
        self.assertIn("### Agent Status: `automerge` — `declined`", body)
        self.assertIn("| Time (UTC) | Stage | Outcome | Details |", body)
        self.assertIn("| `2026-11-29 15:54:18Z` | `automerge` | `declined` | Policy gate: changed lines 718 exceeds maxChangedLines (500) |", body)
        self.assertEqual(len(status_comment.parse_rows(body)), 1)

    def test_patches_existing_sticky_comment_preserving_prior_rows(self) -> None:
        prior_body = status_comment.build_body("solve", "started", [
            "| `2026-11-29 15:43:10Z` | `solve` | `started` | [Run](https://example.com/run) |",
        ])
        fake = FakeGh(comments=[make_comment(body_override=prior_body)])
        result = call(fake, details="Policy gate: declined")
        self.assertEqual(result["action"], "updated")
        self.assertEqual(result["comment_id"], 77)
        self.assertEqual(result["rows"], 2)

        patches = fake.calls(method="PATCH", url_part="/issues/comments/77")
        self.assertEqual(len(patches), 1)
        body = patches[0]["data"]["body"]
        rows = status_comment.parse_rows(body)
        self.assertEqual(len(rows), 2)
        self.assertIn("2026-11-29 15:43:10Z", rows[0])
        self.assertIn("[Run](https://example.com/run)", rows[0])
        self.assertIn("2026-11-29 15:54:18Z", rows[1])
        self.assertIn("Policy gate: declined", rows[1])
        # New header reflects the latest stage/outcome; marker is kept.
        self.assertIn(status_comment.MARKER, body)
        self.assertIn("### Agent Status: `automerge` — `declined`", body)

    def test_preserves_prior_row_whose_details_mentions_time_utc(self) -> None:
        row = "| `2026-11-29 15:43:10Z` | `solve` | `started` | see Time (UTC) column docs |"
        prior_body = status_comment.build_body("solve", "started", [row])
        fake = FakeGh(comments=[make_comment(body_override=prior_body)])
        result = call(fake, details="new row")
        self.assertEqual(result["action"], "updated")
        body = fake.calls(method="PATCH")[0]["data"]["body"]
        rows = status_comment.parse_rows(body)
        self.assertEqual(len(rows), 2)
        self.assertIn("see Time (UTC) column docs", rows[0])
        self.assertIn("new row", rows[1])

    def test_ignores_non_sticky_comments(self) -> None:
        fake = FakeGh(comments=[
            {"id": 1, "body": "Just a regular comment with a | table | and fake rows"},
            make_comment(body_override=status_comment.build_body(
                "solve", "started",
                ["| `2026-11-29 15:43:10Z` | `solve` | `started` | [Run](https://example.com/run) |"],
            )),
        ])
        result = call(fake, details="declined")
        self.assertEqual(result["action"], "updated")
        self.assertEqual(result["comment_id"], 77)

    def test_sanitizes_pipes_and_newlines_in_details(self) -> None:
        fake = FakeGh()
        call(fake, details="line one | line two\nline three\r\nline four")
        body = fake.calls(method="POST")[0]["data"]["body"]
        rows = status_comment.parse_rows(body)
        self.assertEqual(len(rows), 1)
        self.assertIn("line one \\| line two line three line four", rows[0])
        self.assertNotIn("line one | line two", rows[0])

    def test_caps_rows_at_max(self) -> None:
        prior_rows = [
            f"| `2026-11-29 15:{i:02d}:00Z` | `solve` | `started` | row {i} |" for i in range(30)
        ]
        fake = FakeGh(comments=[make_comment(body_override=status_comment.build_body("solve", "started", prior_rows))])
        result = call(fake, details="new row")
        self.assertEqual(result["rows"], 30)
        body = fake.calls(method="PATCH")[0]["data"]["body"]
        rows = status_comment.parse_rows(body)
        self.assertEqual(len(rows), 30)
        # Oldest prior row dropped; new row appended at the end.
        self.assertNotIn("row 0 |", rows[0])
        self.assertIn("row 1 |", rows[0])
        self.assertIn("new row", rows[-1])

    def test_appends_run_and_session_links(self) -> None:
        fake = FakeGh()
        call(
            fake,
            details="Policy gate declined",
            run_url="https://example.com/run/1",
            session_url="https://example.com/session/2",
        )
        body = fake.calls(method="POST")[0]["data"]["body"]
        self.assertIn("[Run](https://example.com/run/1)", body)
        self.assertIn("[Session](https://example.com/session/2)", body)
        self.assertIn("Policy gate declined", body)

    def test_links_only_without_details_when_details_missing(self) -> None:
        fake = FakeGh()
        result = call(fake, run_url="https://example.com/run/1", session_url="https://example.com/session/2")
        self.assertEqual(result["action"], "created")
        body = fake.calls(method="POST")[0]["data"]["body"]
        rows = status_comment.parse_rows(body)
        self.assertEqual(len(rows), 1)
        self.assertIn("[Run](https://example.com/run/1)", rows[0])
        self.assertIn("[Session](https://example.com/session/2)", rows[0])

    def test_fails_open_on_http_403(self) -> None:
        fake = FakeGh(fail_with=http_error(403), fail_when=lambda m, u: True)
        result = call(fake)
        self.assertEqual(result["action"], "skipped")
        self.assertIn("issues: write", result["detail"])
        self.assertIn("pull-requests: write", result["detail"])

    def test_fails_open_on_http_404(self) -> None:
        fake = FakeGh(fail_with=http_error(404), fail_when=lambda m, u: True)
        result = call(fake)
        self.assertEqual(result["action"], "skipped")
        self.assertIn("HTTP 404", result["detail"])

    def test_fails_open_on_url_error(self) -> None:
        fake = FakeGh(fail_with=url_error(), fail_when=lambda m, u: True)
        result = call(fake)
        self.assertEqual(result["action"], "skipped")

    def test_fails_open_on_malformed_json_body(self) -> None:
        fake = FakeGh(
            fail_with=json.JSONDecodeError("Expecting value: line 1 column 1 (char 0)", "<html></html>", 0),
            fail_when=lambda m, u: True,
        )
        result = call(fake)
        self.assertEqual(result["action"], "skipped")
        self.assertIn("status comment update failed", result["detail"])

    def test_fails_open_on_read_timeout(self) -> None:
        fake = FakeGh(fail_with=TimeoutError("read timed out"), fail_when=lambda m, u: True)
        result = call(fake)
        self.assertEqual(result["action"], "skipped")
        self.assertIn("read timed out", result["detail"])

    def test_fails_open_on_unexpected_payload_shape(self) -> None:
        fake = FakeGh(
            fail_with=TypeError("expected a JSON list from https://api.github.com/repos/owner/repo/issues/12/comments, got dict"),
            fail_when=lambda m, u: True,
        )
        result = call(fake)
        self.assertEqual(result["action"], "skipped")
        self.assertIn("expected a JSON list", result["detail"])

    def test_format_warning_falls_back_to_exception_type_name(self) -> None:
        self.assertIn("TimeoutError", status_comment.format_warning(TimeoutError()))

    def test_adds_and_removes_labels(self) -> None:
        fake = FakeGh()
        call(fake, add_labels="needs-review, no-automerge", remove_labels="blocked")
        add_posts = fake.calls(method="POST", url_part="/labels")
        self.assertEqual(len(add_posts), 2)
        self.assertEqual(add_posts[0]["data"], {"labels": ["needs-review"]})
        self.assertEqual(add_posts[1]["data"], {"labels": ["no-automerge"]})
        deletes = fake.calls(method="DELETE", url_part="/labels/")
        self.assertEqual(len(deletes), 1)
        self.assertEqual(deletes[0]["url"].rstrip("/"),
                         f"https://api.github.com/repos/{REPO}/issues/12/labels/blocked")

    def test_label_names_are_url_encoded(self) -> None:
        fake = FakeGh()
        call(fake, remove_labels="needs|review")
        deletes = fake.calls(method="DELETE", url_part="/labels/")
        self.assertEqual(
            deletes[0]["url"].rstrip("/"),
            f"https://api.github.com/repos/{REPO}/issues/12/labels/needs%7Creview",
        )

    def test_empty_labels_are_noop(self) -> None:
        fake = FakeGh()
        call(fake, add_labels="", remove_labels="")
        self.assertEqual(fake.calls(method="POST", url_part="/labels"), [])
        self.assertEqual(fake.calls(method="DELETE", url_part="/labels"), [])

    def test_fails_open_when_label_operation_fails(self) -> None:
        fake = FakeGh(
            fail_with=http_error(403),
            fail_when=lambda m, u: "/labels" in u,
        )
        result = call(fake, add_labels="needs-review")
        self.assertEqual(result["action"], "skipped")
        self.assertIn("issues: write", result["detail"])

    def test_fails_open_when_label_delete_fails_on_404(self) -> None:
        fake = FakeGh(
            fail_with=http_error(404),
            fail_when=lambda m, u: m == "DELETE",
        )
        result = call(fake, remove_labels="blocked")
        self.assertEqual(result["action"], "skipped")
        self.assertIn("HTTP 404", result["detail"])

    def test_timestamp_is_utc_and_formatted(self) -> None:
        self.assertEqual(status_comment.utc_timestamp(NOW), "2026-11-29 15:54:18Z")


class TestMainCli(unittest.TestCase):
    def setUp(self) -> None:
        self.env_keys = [
            "REPO", "GH_TOKEN", "ISSUE_NUMBER", "PR_NUMBER",
            "STATUS_STAGE", "STATUS_OUTCOME", "STATUS_DETAILS",
            "STATUS_RUN_URL", "STATUS_SESSION_URL", "ADD_LABELS", "REMOVE_LABELS",
        ]
        self._saved = {k: os.environ.get(k) for k in self.env_keys}
        for k in self.env_keys:
            os.environ.pop(k, None)
        os.environ["REPO"] = REPO
        os.environ["GH_TOKEN"] = "token"
        os.environ["ISSUE_NUMBER"] = "12"
        os.environ["STATUS_STAGE"] = "solve"
        os.environ["STATUS_OUTCOME"] = "started"

    def tearDown(self) -> None:
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def _capture(self, module: Any, argv: list[str] | None = None) -> tuple[int, str]:
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = module.main(list(argv or []))
        return code, stdout.getvalue()

    def test_main_creates_comment_and_exits_zero(self) -> None:
        fake = FakeGh()
        with patch.object(status_comment, "GhClient") as cls:
            cls.side_effect = lambda token: fake
            code, out = self._capture(status_comment)
        self.assertEqual(code, 0)
        self.assertIn("created new sticky comment", out)

    def test_main_fails_open_on_403_with_warning(self) -> None:
        fake = FakeGh(fail_with=http_error(403), fail_when=lambda m, u: True)
        with patch.object(status_comment, "GhClient") as cls:
            cls.side_effect = lambda token: fake
            code, out = self._capture(status_comment)
        self.assertEqual(code, 0)
        self.assertIn("::warning::", out)
        self.assertIn("issues: write", out)

    def test_main_fails_open_on_404_with_warning(self) -> None:
        fake = FakeGh(fail_with=http_error(404), fail_when=lambda m, u: True)
        with patch.object(status_comment, "GhClient") as cls:
            cls.side_effect = lambda token: fake
            code, out = self._capture(status_comment)
        self.assertEqual(code, 0)
        self.assertIn("::warning::", out)
        self.assertIn("HTTP 404", out)

    def test_main_fails_open_on_timeout_with_warning(self) -> None:
        fake = FakeGh(fail_with=TimeoutError("read timed out"), fail_when=lambda m, u: True)
        with patch.object(status_comment, "GhClient") as cls:
            cls.side_effect = lambda token: fake
            code, out = self._capture(status_comment)
        self.assertEqual(code, 0)
        self.assertIn("::warning::", out)
        self.assertIn("read timed out", out)

    def test_main_prefers_issue_number_and_falls_back_to_pr_number(self) -> None:
        os.environ.pop("ISSUE_NUMBER")
        os.environ["PR_NUMBER"] = "7"
        fake = FakeGh()
        with patch.object(status_comment, "GhClient") as cls:
            cls.side_effect = lambda token: fake
            code, out = self._capture(status_comment)
        self.assertEqual(code, 0)
        posts = fake.calls(method="POST", url_part="/issues/7/comments")
        self.assertEqual(len(posts), 1)

    def test_main_errors_on_missing_stage_outcome(self) -> None:
        os.environ["STATUS_STAGE"] = ""
        code, out = self._capture(status_comment)
        self.assertEqual(code, 1)
        self.assertIn("status-stage", out)

    def test_main_errors_on_non_numeric_issue_number(self) -> None:
        os.environ["ISSUE_NUMBER"] = "abc"
        code, out = self._capture(status_comment)
        self.assertEqual(code, 1)
        self.assertIn("must be numeric", out)


if __name__ == "__main__":
    unittest.main()
