#!/usr/bin/env python3
"""Unit tests for sync_prs.py (sync-prs mode).

Pure stdlib + injected fake client; no live API calls.
"""

from __future__ import annotations

import io
import os
import re
import tempfile
import unittest
import unittest.mock
import urllib.parse
from contextlib import redirect_stdout

import sync_prs


def make_pr(number: int, *, draft: bool = False, state: str = "open",
            base: str = "main", head: str = "bot/feat-x", head_sha: str | None = None,
            mergeable: bool | None = True, mergeable_state: str = "clean",
            labels: list[str] | None = None, title: str = "Sample PR") -> dict:
    return {
        "number": number,
        "title": f"{title} #{number}",
        "draft": draft,
        "state": state,
        "mergeable": mergeable,
        "mergeable_state": mergeable_state,
        "base": {"ref": base},
        "head": {"ref": head, "sha": head_sha or f"sha-{number}"},
        "labels": [{"name": n} for n in (labels or [])],
    }


def make_list_pr(number: int, *, draft: bool = False, state: str = "open",
                 base: str = "main", head: str = "bot/feat-x", head_sha: str | None = None,
                 labels: list[str] | None = None, title: str = "Sample PR") -> dict:
    """Realistic list-endpoint dict: mergeable/mergeable_state omitted entirely."""
    return {
        "number": number,
        "title": f"{title} #{number}",
        "draft": draft,
        "state": state,
        "base": {"ref": base},
        "head": {"ref": head, "sha": head_sha or f"sha-{number}"},
        "labels": [{"name": n} for n in (labels or [])],
    }


class FakeGh:
    """Injectable double for GhClient.

    ``reviews_by_url`` maps paginated-reviews URL -> list of review dicts.
    ``auto_merge_numbers`` contains PR numbers that have native auto-merge queued.
    ``compare_by`` maps PR number -> ``behind_by`` value returned by the REST
    Compare API (default 0, i.e. current with the base). ``compare_errors``
    maps PR number -> exception raised by the Compare request.
    ``runs_by_branch`` maps head-branch name -> list of workflow-run dicts
    returned by the runs list API (default empty). ``runs_errors`` maps
    head-branch name -> exception raised by the runs list request.
    """

    def __init__(self, *, prs=None, reviews=None, auto_merge_numbers=None,
                 single_pr_responses=None, compare_by=None, compare_errors=None,
                 runs_by_branch=None, runs_errors=None):
        self.prs = prs or []
        self.reviews = reviews or {}
        self.auto_merge_numbers = set(auto_merge_numbers or ())
        self.single_pr_responses = single_pr_responses or {}
        self.compare_by = dict(compare_by or {})
        self.compare_errors = dict(compare_errors or {})
        self.runs_by_branch = dict(runs_by_branch or {})
        self.runs_errors = dict(runs_errors or {})
        self.auto_merge_count = 0
        self.requests: list[dict] = []
        self.pr_numbers_seen: list[int] = []
        self.single_pr_fetches: list[int] = []
        self.compare_calls: list[str] = []
        self.runs_calls: list[str] = []

    def paginate(self, url, **kwargs):
        if "/pulls?state=open" in url:
            return list(self.prs)
        if "/reviews" in url:
            return self.reviews.get(url, [])
        raise AssertionError(f"unexpected paginate call: {url}")

    def _pr_number_for_head(self, head_sha: str) -> int | None:
        for pr in self.prs:
            if ((pr.get("head") or {}).get("sha") or "") == head_sha:
                return pr.get("number")
        return None

    def request(self, url, data=None, method=None):
        method = method or "GET"
        self.requests.append({"url": url, "method": method, "data": data})
        m = re.match(r".*/actions/runs\?branch=([^&]*)&(.*)$", url)
        if m and method == "GET":
            branch = urllib.parse.unquote(m.group(1))
            self.runs_calls.append(url)
            if branch in self.runs_errors:
                raise self.runs_errors[branch]
            runs = self.runs_by_branch.get(branch, [])
            return {"workflow_runs": list(runs)}
        m = re.match(r".*/compare/([^/]+)\.\.\.(.+)$", url)
        if m and method == "GET":
            head_sha = m.group(2)
            self.compare_calls.append(url)
            number = self._pr_number_for_head(head_sha)
            if number is not None and number in self.compare_errors:
                raise self.compare_errors[number]
            behind_by = self.compare_by.get(number, 0)
            return {
                "status": "behind" if behind_by else "identical",
                "ahead_by": 0,
                "behind_by": behind_by,
                "base_sha": "base-sha",
                "head_sha": head_sha,
            }
        m = re.search(r"/pulls/([0-9]+)$", url)
        if m and method == "GET":
            number = int(m.group(1))
            self.single_pr_fetches.append(number)
            response = self.single_pr_responses.get(number)
            if response is None:
                raise AssertionError(f"unexpected single-PR fetch: {url}")
            if isinstance(response, Exception):
                raise response
            if isinstance(response, list):
                if len(response) > 1:
                    return response.pop(0)
                return response[0]
            return response
        if url.endswith("/update-branch"):
            self.pr_numbers_seen.append(url.split("/pulls/")[1].split("/")[0])
            return {"status": "queued"}
        if url.endswith("/labels"):
            return {"ok": True}
        if "api.github.com/graphql" in url:
            owner = (data or {}).get("variables", {}).get("owner")
            number = (data or {}).get("variables", {}).get("number")
            self.auto_merge_count += 1
            queued = number in self.auto_merge_numbers
            auto = {"enabledAt": "now"} if queued else None
            return {"data": {"repository": {"pullRequest": {"autoMerge": auto}}}}
        return {"ok": True}

    def calls(self, method=None, url_substring=None):
        out = []
        for call in self.requests:
            if method and call["method"] != method:
                continue
            if url_substring and url_substring not in call["url"]:
                continue
            out.append(call)
        return out


def call(gh, prs=None, **kwargs):
    defaults = dict(repo="o/r", token="merge-bot-token", default_branch="main",
                    dry_run=False, dirty_label="", dirty_status_comment=False, gh=gh)
    defaults.update(kwargs)
    if prs is not None:
        gh.prs = prs
    if "compare_by" in defaults:
        gh.compare_by.update(defaults.pop("compare_by"))
    if "compare_errors" in defaults:
        gh.compare_errors.update(defaults.pop("compare_errors"))
    if "runs_by_branch" in defaults:
        gh.runs_by_branch.update(defaults.pop("runs_by_branch"))
    if "runs_errors" in defaults:
        gh.runs_errors.update(defaults.pop("runs_errors"))
    return sync_prs.sync_prs(**defaults)


class TestOptions(unittest.TestCase):
    def test_defaults(self):
        opts = sync_prs.resolve_options({})
        self.assertEqual(opts["default_branch"], "main")
        self.assertEqual(opts["allowed_branch_prefix"], "bot/")
        self.assertEqual(opts["opt_in_label"], "automerge")
        self.assertEqual(sorted(opts["block_labels"]), ["do-not-merge", "needs-human", "skip-automerge"])
        self.assertTrue(opts["dry_run"])
        self.assertEqual(opts["dirty_label"], "")
        self.assertTrue(opts["dirty_status_comment"])

    def test_env_parsing(self):
        opts = sync_prs.resolve_options({
            "REPO": "o/r",
            "GH_TOKEN": "tok",
            "DEFAULT_BRANCH": "develop",
            "ALLOWED_BRANCH_PREFIX": "feature/",
            "OPT_IN_LABEL": "auto",
            "BLOCK_LABELS": "x,y",
            "DRY_RUN": "false",
            "DIRTY_LABEL": "conflict",
            "DIRTY_STATUS_COMMENT": "0",
        })
        self.assertEqual(opts["repo"], "o/r")
        self.assertEqual(opts["token"], "tok")
        self.assertEqual(opts["default_branch"], "develop")
        self.assertEqual(opts["allowed_branch_prefix"], "feature/")
        self.assertEqual(opts["opt_in_label"], "auto")
        self.assertEqual(opts["block_labels"], ["x", "y"])
        self.assertFalse(opts["dry_run"])
        self.assertEqual(opts["dirty_label"], "conflict")
        self.assertFalse(opts["dirty_status_comment"])


class TestSelection(unittest.TestCase):
    def test_default_selection_rules(self):
        prs = [
            make_pr(1, head="bot/feat-a"),
            make_pr(2, head="nope", labels=["automerge"]),
            make_pr(3, head="bot/feat-a", mergeable_state="blocked"),
            make_pr(4, head="bot/feat-a", mergeable=None, mergeable_state="clean"),
            make_pr(5, head="bot/feat-a", labels=["needs-human"]),
            make_pr(6, draft=True, head="bot/feat-a", mergeable_state="dirty"),
            make_pr(7, head="bot/feat-a", state="closed"),
            make_pr(8, head="bot/feat-a", base="other"),
            make_pr(9, head="nope", labels=["automerge"], mergeable_state="dirty"),
        ]
        out = sync_prs.select_candidates(prs)
        # Phase 1 filters on cheap metadata only: mergeability/clean are
        # excluded later, after hydration.
        self.assertEqual(sorted(pr["number"] for pr in out), [1, 2, 3, 4, 9])

    def test_prefix_opt_out_via_block_label_even_if_prefix_matches(self):
        prs = [make_pr(1, head="bot/feat-a", labels=["do-not-merge"])]
        self.assertEqual(sync_prs.select_candidates(prs), [])

    def test_opt_in_label_absent_rejects_non_prefix(self):
        prs = [make_pr(2, head="nope", labels=[])]
        self.assertEqual(sync_prs.select_candidates(prs), [])

    def test_empty_prefix_matches_nothing_but_opt_in_still_works(self):
        prs = [
            make_pr(2, head="nope", labels=["automerge"]),
            make_pr(3, head="nope", labels=[]),
            make_pr(4, head="bot/feat-x", labels=[]),
        ]
        out = sync_prs.select_candidates(prs, allowed_branch_prefix="")
        self.assertEqual([p["number"] for p in out], [2])


class TestOrdering(unittest.TestCase):
    def test_approved_on_head_and_queued_automerge_first(self):
        approved_pr = make_pr(9, head_sha="sha-base")
        queued_pr = make_pr(1)
        plain_pr = make_pr(2)

        reviews = {
            "https://api.github.com/repos/o/r/pulls/9/reviews": [
                {"state": "APPROVED", "commit_id": "sha-base"},
            ],
        }
        gh = FakeGh(reviews=reviews, auto_merge_numbers={1})
        ordered = sync_prs.order_candidates(gh, "o/r", [plain_pr, queued_pr, approved_pr])
        self.assertEqual([p["number"] for p in ordered], [1, 9, 2])

    def test_approved_on_stale_head_is_not_priority(self):
        stale_pr = make_pr(1, head_sha="sha-new")
        reviews = {
            "https://api.github.com/repos/o/r/pulls/1/reviews": [
                {"state": "APPROVED", "commit_id": "sha-base"},
            ],
        }
        gh = FakeGh(reviews=reviews)
        ordered = sync_prs.order_candidates(gh, "o/r", [stale_pr])
        self.assertEqual(ordered, [stale_pr])


class TestPerPRAction(unittest.TestCase):
    def test_behind_pr_triggers_update_branch_with_provided_token(self):
        gh = FakeGh(compare_by={3: 2})
        result = call(gh, prs=[make_pr(3)])
        self.assertEqual(result["counts"]["synced"], 1)
        put = gh.calls(method="PUT")
        self.assertEqual(len(put), 1)
        self.assertTrue(put[0]["url"].endswith("/pulls/3/update-branch"))
        self.assertIn("behind_by=2", result["rows"][0]["note"])

    def test_compare_call_uses_base_ref_and_head_sha(self):
        gh = FakeGh(compare_by={1: 1})
        call(gh, prs=[make_pr(1, head_sha="abc123")])
        self.assertEqual(
            gh.compare_calls,
            ["https://api.github.com/repos/o/r/compare/main...abc123"],
        )

    def test_behind_but_clean_pr_is_synced(self):
        # The documented mergeable_state enum has no "behind" value: a PR that
        # is behind its base but otherwise mergeable settles to "clean".
        gh = FakeGh(compare_by={1: 3})
        result = call(gh, prs=[make_pr(1, mergeable_state="clean")])
        self.assertEqual(result["counts"]["synced"], 1)
        self.assertEqual(result["rows"][0]["state"], "clean")
        self.assertEqual(len(gh.calls(method="PUT")), 1)

    def test_behind_has_hooks_unstable_or_blocked_prs_are_synced(self):
        gh = FakeGh(compare_by={1: 1, 2: 2, 3: 1})
        result = call(gh, prs=[
            make_pr(1, mergeable_state="has_hooks"),
            make_pr(2, mergeable_state="unstable"),
            make_pr(3, mergeable_state="blocked"),
        ])
        self.assertEqual(result["counts"]["synced"], 3)
        self.assertEqual(len(gh.calls(method="PUT")), 3)

    def test_clean_and_current_pr_is_skipped(self):
        gh = FakeGh(compare_by={1: 0})
        result = call(gh, prs=[make_pr(1, mergeable_state="clean")])
        self.assertEqual(result["counts"]["skipped"], 1)
        self.assertEqual(result["rows"][0]["action"], "skipped")
        self.assertIn("behind_by=0", result["rows"][0]["note"])
        self.assertEqual(gh.calls(method="PUT"), [])

    def test_compare_failure_skips_pr_without_update_branch(self):
        gh = FakeGh(compare_errors={1: Exception("404 Not Found")})
        result = call(gh, prs=[make_pr(1)])
        self.assertEqual(result["counts"]["skipped"], 1)
        self.assertEqual(result["counts"]["failed"], 0)
        self.assertEqual(result["rows"][0]["action"], "skipped")
        self.assertIn("compare check failed", result["rows"][0]["note"])
        self.assertIn("404 Not Found", result["rows"][0]["note"])
        self.assertEqual(gh.calls(method="PUT"), [])

    def test_dry_run_is_zero_mutation(self):
        gh = FakeGh(compare_by={8: 1})
        call(gh, dry_run=True, prs=[
            make_pr(8),
            make_pr(9, mergeable_state="dirty"),
        ])
        self.assertEqual(gh.calls(method="PUT"), [])
        self.assertEqual(gh.calls(method="POST"), [])
        # The in-progress-run check applies only to the live update-branch
        # path; dry-run never queries the runs API.
        self.assertEqual(gh.runs_calls, [])

    def test_in_progress_run_on_head_branch_skips_update_branch(self):
        gh = FakeGh(compare_by={5: 2}, runs_by_branch={
            "bot/feat-x": [
                {"id": 101, "status": "completed"},
                {"id": 102, "status": "in_progress"},
            ],
        })
        result = call(gh, prs=[make_pr(5)])
        self.assertEqual(result["counts"]["skipped"], 1)
        self.assertEqual(result["counts"]["synced"], 0)
        self.assertEqual(result["rows"][0]["action"], "skipped")
        self.assertIn("in-progress run on head branch bot/feat-x", result["rows"][0]["note"])
        self.assertIn("run 102", result["rows"][0]["note"])
        self.assertEqual(gh.calls(method="PUT"), [])

    def test_queued_run_on_head_branch_skips_update_branch(self):
        gh = FakeGh(compare_by={6: 1}, runs_by_branch={
            "bot/feat-x": [{"id": 202, "status": "queued"}],
        })
        result = call(gh, prs=[make_pr(6)])
        self.assertEqual(result["counts"]["skipped"], 1)
        self.assertEqual(result["rows"][0]["action"], "skipped")
        self.assertIn("in-progress run on head branch bot/feat-x", result["rows"][0]["note"])
        self.assertIn("run 202", result["rows"][0]["note"])
        self.assertEqual(gh.calls(method="PUT"), [])

    def test_no_active_runs_on_head_branch_updates_branch(self):
        gh = FakeGh(compare_by={7: 1}, runs_by_branch={
            "bot/feat-x": [
                {"id": 301, "status": "completed"},
                {"id": 302, "status": "waiting"},
            ],
        })
        result = call(gh, prs=[make_pr(7)])
        self.assertEqual(result["counts"]["synced"], 1)
        self.assertEqual(len(gh.calls(method="PUT")), 1)
        self.assertEqual(
            gh.runs_calls,
            ["https://api.github.com/repos/o/r/actions/runs?branch=bot%2Ffeat-x&per_page=30"],
        )

    def test_runs_api_failure_skips_pr_without_update_branch(self):
        gh = FakeGh(compare_by={10: 1}, runs_errors={
            "bot/feat-x": Exception("403 Resource not accessible by integration"),
        })
        result = call(gh, prs=[make_pr(10)])
        self.assertEqual(result["counts"]["skipped"], 1)
        self.assertEqual(result["counts"]["failed"], 0)
        self.assertEqual(result["rows"][0]["action"], "skipped")
        self.assertIn("run check failed", result["rows"][0]["note"])
        self.assertIn("403", result["rows"][0]["note"])
        self.assertEqual(gh.calls(method="PUT"), [])

    def test_behind_priority_ordering_applies_to_update_branch(self):
        gh = FakeGh(auto_merge_numbers={1}, compare_by={1: 1, 2: 1})
        result = call(gh, prs=[make_pr(2), make_pr(1)])
        put_numbers = [int(p) for p in gh.pr_numbers_seen]
        self.assertEqual(put_numbers, [1, 2])

    def test_dirty_pr_no_update_label_and_status_row(self):
        status_calls = []

        def fake_update(*, repo, issue_number, stage, outcome, details, token, gh):
            status_calls.append({"issue_number": issue_number, "token": token})
            return {"action": "created", "detail": "created new sticky comment"}

        original = sync_prs.status_comment.update_status
        sync_prs.status_comment.update_status = fake_update
        try:
            gh = FakeGh()
            result = call(gh, dirty_label="conflict", dirty_status_comment=True,
                          prs=[make_pr(4, mergeable_state="dirty")])
        finally:
            sync_prs.status_comment.update_status = original
        self.assertEqual(result["counts"]["dirty"], 1)
        self.assertEqual(gh.calls(method="PUT"), [])
        self.assertEqual(len(gh.calls(method="POST")), 1)
        self.assertEqual(status_calls[0]["token"], "merge-bot-token")
        self.assertEqual(status_calls[0]["issue_number"], 4)
        self.assertIn("status row", result["rows"][0]["note"])

    def test_dirty_pr_status_row_note_absent_when_status_comment_skips(self):
        def fake_update(*, repo, issue_number, stage, outcome, details, token, gh):
            return {"action": "skipped", "detail": "403 Forbidden"}

        original = sync_prs.status_comment.update_status
        sync_prs.status_comment.update_status = fake_update
        try:
            gh = FakeGh()
            result = call(gh, dirty_status_comment=True,
                          prs=[make_pr(4, mergeable_state="dirty")])
        finally:
            sync_prs.status_comment.update_status = original
        note = result["rows"][0]["note"]
        self.assertNotIn("status row;", note)
        self.assertNotIn("status row,", note)
        self.assertNotEqual(note, "status row")
        self.assertIn("status row skipped", note)
        self.assertIn("403 Forbidden", note)

    def test_other_mergeable_state_is_counted_skipped(self):
        gh = FakeGh(compare_by={1: 0})
        result = call(gh, dry_run=False, prs=[make_pr(1, mergeable=True, mergeable_state="blocked")])
        self.assertEqual(result["counts"]["skipped"], 1)
        self.assertEqual(result["rows"][0]["action"], "skipped")
        self.assertEqual(gh.calls(method="PUT"), [])


class TestPerPRFailureIsolation(unittest.TestCase):
    def test_one_failure_does_not_abort_loop(self):
        class FlakyGh(FakeGh):
            def request(self, url, data=None, method=None):
                if "/pulls/1/update-branch" in url:
                    raise Exception("boom")
                return super().request(url, data=data, method=method)

        gh = FlakyGh()
        result = call(gh, prs=[
            make_pr(1),
            make_pr(2),
        ], compare_by={1: 1, 2: 1})
        acts = {r["number"]: r["action"] for r in result["rows"]}
        self.assertEqual(acts[1], "failed")
        self.assertEqual(acts[2], "synced")
        self.assertEqual(result["counts"]["failed"], 1)
        self.assertEqual(result["counts"]["synced"], 1)


class TestCountsAndOutputs(unittest.TestCase):
    def test_outputs_and_summary_files_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_out = os.environ.get("GITHUB_OUTPUT")
            old_summary = os.environ.get("GITHUB_STEP_SUMMARY")
            out = os.path.join(tmp, "gh_output")
            summary = os.path.join(tmp, "summary.md")
            os.environ["GITHUB_OUTPUT"] = out
            os.environ["GITHUB_STEP_SUMMARY"] = summary
            try:
                gh = FakeGh(compare_by={2: 1})
                result = call(gh, prs=[
                    make_pr(2),
                    make_pr(3, mergeable_state="dirty"),
                ])
                sync_prs.write_github_output({
                    "synced": result["counts"]["synced"],
                    "dirty": result["counts"]["dirty"],
                    "skipped": result["counts"]["skipped"],
                    "failed": result["counts"]["failed"],
                })
                sync_prs.append_step_summary(sync_prs.render_summary(result))
                with open(out) as fh:
                    out_text = fh.read()
                self.assertIn("synced", out_text)
                with open(summary) as fh:
                    summary_text = fh.read()
                self.assertIn("### Agent Sync PRs", summary_text)
                self.assertIn("#2", summary_text)
            finally:
                self._restore("GITHUB_OUTPUT", old_out)
                self._restore("GITHUB_STEP_SUMMARY", old_summary)

    @staticmethod
    def _restore(key, value):
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value


class TestMain(unittest.TestCase):
    def test_missing_repo_errors_and_returns_1(self):
        old = os.environ.get("REPO")
        os.environ.pop("REPO", None)
        try:
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = sync_prs.main([])
            self.assertEqual(code, 1)
            self.assertIn("repo is required", buf.getvalue())
        finally:
            if old is not None:
                os.environ["REPO"] = old

    def test_main_runs_and_reports_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            keys = ["GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY", "REPO", "GH_TOKEN", "DRY_RUN"]
            old = {k: os.environ.get(k) for k in keys}
            os.environ["GITHUB_OUTPUT"] = os.path.join(tmp, "out")
            os.environ["GITHUB_STEP_SUMMARY"] = os.path.join(tmp, "sum")
            os.environ["REPO"] = "o/r"
            os.environ["GH_TOKEN"] = "t"
            os.environ["DRY_RUN"] = "true"
            gh = FakeGh(compare_by={1: 1}, prs=[
                make_pr(1),
                make_pr(4, mergeable_state="dirty"),
                make_pr(7, mergeable_state="dirty"),
            ])
            synced = {}

            original_sync_prs = sync_prs.sync_prs

            def fake_sync(**kwargs):
                result = original_sync_prs(gh=gh, **kwargs)
                synced["result"] = result
                return result

            sync_prs.sync_prs = fake_sync
            try:
                buf = io.StringIO()
                with redirect_stdout(buf):
                    code = sync_prs.main([])
                self.assertEqual(code, 0)
                self.assertIn("1 synced, 2 dirty", buf.getvalue())
                self.assertEqual(synced["result"]["dirty_prs"], [4, 7])
                with open(os.environ["GITHUB_OUTPUT"], encoding="utf-8") as fh:
                    out_text = fh.read()
                self.assertIn("dirty_prs=[4,7]", out_text)
            finally:
                sync_prs.sync_prs = original_sync_prs
                for k, v in old.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v

    def test_main_writes_empty_dirty_prs_array_when_none_dirty(self):
        with tempfile.TemporaryDirectory() as tmp:
            keys = ["GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY", "REPO", "GH_TOKEN", "DRY_RUN"]
            old = {k: os.environ.get(k) for k in keys}
            os.environ["GITHUB_OUTPUT"] = os.path.join(tmp, "out")
            os.environ["GITHUB_STEP_SUMMARY"] = os.path.join(tmp, "sum")
            os.environ["REPO"] = "o/r"
            os.environ["GH_TOKEN"] = "t"
            os.environ["DRY_RUN"] = "true"
            gh = FakeGh(compare_by={1: 1}, prs=[make_pr(1)])
            original_sync_prs = sync_prs.sync_prs
            sync_prs.sync_prs = lambda **kwargs: original_sync_prs(gh=gh, **kwargs)
            try:
                buf = io.StringIO()
                with redirect_stdout(buf):
                    code = sync_prs.main([])
                self.assertEqual(code, 0)
                with open(os.environ["GITHUB_OUTPUT"], encoding="utf-8") as fh:
                    out_text = fh.read()
                self.assertIn("dirty_prs=[]", out_text)
            finally:
                sync_prs.sync_prs = original_sync_prs
                for k, v in old.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v



class TestHydration(unittest.TestCase):
    """Two-phase candidate filtering for realistic list-endpoint payloads."""

    def setUp(self):
        # keep retries instant
        patcher = unittest.mock.patch("sync_prs.time.sleep", lambda *_: None)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_list_endpoint_payloads_fetch_single_pr_for_eligible_prs(self):
        gh = FakeGh(
            prs=[make_list_pr(1, head="bot/feat-a"), make_list_pr(2, head="bot/feat-b")],
            single_pr_responses={
                1: make_pr(1, mergeable_state="clean"),
                2: make_pr(2, mergeable_state="clean"),
            },
            compare_by={1: 2, 2: 1},
        )
        result = call(gh)
        self.assertEqual(sorted(gh.single_pr_fetches), [1, 2])
        self.assertEqual(result["counts"]["synced"], 2)

    def test_no_single_pr_fetch_for_draft_blocked_or_non_matching_prs(self):
        gh = FakeGh(
            prs=[
                make_list_pr(1, draft=True),
                make_list_pr(2, labels=["needs-human"]),
                make_list_pr(3, head="nope", labels=[]),
                make_list_pr(4, base="other"),
                make_list_pr(5, state="closed"),
            ],
            single_pr_responses={},
        )
        result = call(gh)
        self.assertEqual(gh.single_pr_fetches, [])
        self.assertEqual(result["counts"], {"synced": 0, "dirty": 0, "skipped": 0, "failed": 0})
        self.assertEqual(result["rows"], [])

    def test_no_single_pr_fetch_when_list_item_already_resolved(self):
        gh = FakeGh(
            prs=[make_pr(1, mergeable=True, mergeable_state="clean")],
            single_pr_responses={},
            compare_by={1: 2},
        )
        result = call(gh)
        self.assertEqual(gh.single_pr_fetches, [])
        self.assertEqual(result["counts"]["synced"], 1)

    def test_retry_backoff_then_settles_clean_dirty_current(self):
        gh = FakeGh(
            prs=[make_list_pr(1), make_list_pr(2), make_list_pr(3)],
            compare_by={1: 2, 3: 0},
            single_pr_responses={
                1: [
                    make_pr(1, mergeable=None, mergeable_state="unknown"),
                    make_pr(1, mergeable=True, mergeable_state="clean"),
                ],
                2: [
                    make_pr(2, mergeable=None, mergeable_state="unknown"),
                    make_pr(2, mergeable=True, mergeable_state="dirty"),
                ],
                3: [
                    make_pr(3, mergeable=None, mergeable_state="unknown"),
                    make_pr(3, mergeable=True, mergeable_state="clean"),
                ],
            },
        )
        result = call(gh)
        actions = {r["number"]: r["action"] for r in result["rows"]}
        # clean-but-behind PR now reaches the Compare call and is synced
        self.assertEqual(actions.get(1), "synced")
        self.assertEqual(actions.get(2), "dirty")
        # clean and current PR is compared, found up to date, and skipped
        self.assertEqual(actions.get(3), "skipped")
        self.assertIn("behind_by=0", next(r["note"] for r in result["rows"] if r["number"] == 3))
        self.assertEqual(sorted(gh.single_pr_fetches), [1, 1, 2, 2, 3, 3])

    def test_retries_exhausted_while_unknown_excludes_pr(self):
        gh = FakeGh(
            prs=[make_list_pr(1)],
            single_pr_responses={
                1: make_pr(1, mergeable=None, mergeable_state="unknown"),
            },
        )
        result = call(gh)
        self.assertEqual(gh.single_pr_fetches, [1, 1, 1, 1])  # initial + 3 retries
        self.assertEqual(result["rows"], [])
        self.assertEqual(result["counts"], {"synced": 0, "dirty": 0, "skipped": 0, "failed": 0})

    def test_single_pr_fetch_failure_isolated_to_one_pr(self):
        gh = FakeGh(
            prs=[make_list_pr(1), make_list_pr(2)],
            compare_by={2: 1},
            single_pr_responses={
                1: Exception("boom"),
                2: make_pr(2, mergeable=True, mergeable_state="clean"),
            },
        )
        result = call(gh)
        actions = {r["number"]: r["action"] for r in result["rows"]}
        self.assertEqual(actions[1], "failed")
        self.assertEqual(actions[2], "synced")
        self.assertEqual(result["counts"]["failed"], 1)
        self.assertEqual(result["counts"]["synced"], 1)


if __name__ == "__main__":
    unittest.main()
