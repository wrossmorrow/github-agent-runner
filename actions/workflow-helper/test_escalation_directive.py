#!/usr/bin/env python3
"""Unit tests for the workflow-helper escalation-directive helper (issue #401).

Covers the fail-closed directive schema validation (malformed JSON, unknown
verdicts, wrong types, model-string rejection, size bounds), the escalated
fix-prompt builder (actionable/wontfix triage + direction), the sticky-summary
builder (table-cell-safe), and the fail-soft ``main()`` entry point.
"""

from __future__ import annotations

import io
import json
import os
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import escalation_directive


def make_raw(**overrides) -> str:
    data = {
        "actionable": True,
        "triage": [
            {"thread_id": "PRRT_1", "verdict": "actionable", "rationale": "Fix the nil check."},
            {"thread_id": "PRRT_2", "verdict": "wontfix", "rationale": "Style nit; not worth churn."},
        ],
        "direction": "Fix actionable items; keep the diff scoped.",
    }
    data.update(overrides)
    return json.dumps(data)


def valid_directive():
    directive, err = escalation_directive.parse_directive(make_raw())
    assert err == "", err
    return directive


class TestParseDirective(unittest.TestCase):
    def test_valid_round_trip(self):
        raw = make_raw()
        directive, err = escalation_directive.parse_directive(raw)
        self.assertEqual(err, "")
        self.assertIsNotNone(directive)
        self.assertTrue(directive["actionable"])
        self.assertEqual(len(directive["triage"]), 2)
        # triage is sorted by thread_id (deterministic ordering)
        self.assertEqual([t["thread_id"] for t in directive["triage"]], ["PRRT_1", "PRRT_2"])
        self.assertEqual(directive["triage"][0]["verdict"], "actionable")
        self.assertEqual(directive["triage"][1]["verdict"], "wontfix")
        self.assertEqual(directive["direction"], "Fix actionable items; keep the diff scoped.")
        # normalized JSON round-trips
        reparsed, err2 = escalation_directive.parse_directive(
            escalation_directive.normalize_directive_json(directive)
        )
        self.assertEqual(err2, "")
        self.assertEqual(reparsed, directive)

    def test_valid_minimal(self):
        directive, err = escalation_directive.parse_directive(
            json.dumps({"actionable": False, "triage": [], "direction": ""})
        )
        self.assertEqual(err, "")
        self.assertFalse(directive["actionable"])
        self.assertEqual(directive["triage"], [])
        self.assertEqual(directive["direction"], "")

    def test_malformed_json(self):
        directive, err = escalation_directive.parse_directive("{not json")
        self.assertIsNone(directive)
        self.assertIn("malformed JSON", err)

    def test_recursion_error_from_json_loads_rejected_fail_closed(self):
        # RecursionError (a RuntimeError, not a ValueError) can escape the
        # json C scanner for adversarial nesting depths — it must be converted
        # into a fail-closed "malformed JSON" error rather than crashing
        # main(). Patch json.loads so the except clause is exercised
        # deterministically on every CPython build.
        with mock.patch.object(
            escalation_directive.json, "loads", side_effect=RecursionError("depth")
        ):
            directive, err = escalation_directive.parse_directive('{"actionable": true}')
        self.assertIsNone(directive)
        self.assertIn("malformed JSON", err)

    def test_deeply_nested_json_rejected_fail_closed(self):
        # deeply nested adversarial JSON must be rejected fail-closed and must
        # never raise out of parse_directive. The exact rejection path is
        # runtime-dependent (RecursionError inside json.loads -> "malformed
        # JSON", or a successful parse of the array -> rejected as a non-object
        # list), so only the fail-closed contract itself is asserted here.
        deep = "[" * 2000 + "]" * 2000
        self.assertLess(len(deep.encode("utf-8")), escalation_directive.MAX_DIRECTIVE_BYTES)
        directive, err = escalation_directive.parse_directive(deep)
        self.assertIsNone(directive)
        self.assertTrue(err.strip(), "parse_directive must reject the payload with an error")

    def test_empty_payload(self):
        directive, err = escalation_directive.parse_directive("   ")
        self.assertIsNone(directive)
        self.assertIn("empty", err)

    def test_top_level_not_object(self):
        directive, err = escalation_directive.parse_directive('["a"]')
        self.assertIsNone(directive)
        self.assertIn("JSON object", err)

    def test_unknown_verdict(self):
        raw = json.dumps({"actionable": True, "direction": "", "triage": [
            {"thread_id": "T1", "verdict": "ignore", "rationale": "r"},
        ]})
        directive, err = escalation_directive.parse_directive(raw)
        self.assertIsNone(directive)
        self.assertIn("verdict", err)

    def test_verdict_case_normalized(self):
        raw = json.dumps({"actionable": True, "direction": "", "triage": [
            {"thread_id": "T1", "verdict": "WonTfix", "rationale": "r"},
        ]})
        directive, err = escalation_directive.parse_directive(raw)
        self.assertEqual(err, "")
        self.assertEqual(directive["triage"][0]["verdict"], "wontfix")

    def test_wrong_types(self):
        cases = [
            (json.dumps({"actionable": "yes", "triage": [], "direction": ""}), "actionable"),
            (json.dumps({"actionable": 1, "triage": [], "direction": ""}), "actionable"),
            (json.dumps({"actionable": True, "triage": {}, "direction": ""}), "triage"),
            (json.dumps({"actionable": True, "triage": [1], "direction": ""}), "triage[0]"),
            (json.dumps({"actionable": True, "triage": [
                {"thread_id": 5, "verdict": "wontfix", "rationale": "r"}],
                "direction": ""}), "thread_id"),
            (json.dumps({"actionable": True, "triage": [
                {"thread_id": "", "verdict": "wontfix", "rationale": "r"}],
                "direction": ""}), "thread_id"),
            (json.dumps({"actionable": True, "triage": [
                {"thread_id": "T1", "verdict": "wontfix", "rationale": 7}],
                "direction": ""}), "rationale"),
            (json.dumps({"actionable": True, "triage": [], "direction": 42}), "direction"),
        ]
        for raw, needle in cases:
            with self.subTest(needle=needle):
                directive, err = escalation_directive.parse_directive(raw)
                self.assertIsNone(directive)
                self.assertIn(needle, err)

    def test_model_string_fields_rejected(self):
        # top-level model string
        raw = json.dumps({"actionable": True, "triage": [], "direction": "",
                          "model": "gpt-9-turbo"})
        directive, err = escalation_directive.parse_directive(raw)
        self.assertIsNone(directive)
        self.assertIn("model", err)
        # model field inside a triage entry
        raw = json.dumps({"actionable": True, "direction": "", "triage": [
            {"thread_id": "T1", "verdict": "wontfix", "rationale": "r",
             "model_id": "claude-x"}]})
        directive, err = escalation_directive.parse_directive(raw)
        self.assertIsNone(directive)
        self.assertIn("model_id", err)
        # any unknown key is rejected, not just model-like ones
        raw = json.dumps({"actionable": True, "triage": [], "direction": "", "notes": "x"})
        directive, err = escalation_directive.parse_directive(raw)
        self.assertIsNone(directive)
        self.assertIn("notes", err)

    def test_duplicate_thread_ids_rejected(self):
        raw = json.dumps({"actionable": True, "direction": "", "triage": [
            {"thread_id": "T1", "verdict": "wontfix", "rationale": "a"},
            {"thread_id": "T1", "verdict": "actionable", "rationale": "b"},
        ]})
        directive, err = escalation_directive.parse_directive(raw)
        self.assertIsNone(directive)
        self.assertIn("duplicate", err)

    def test_triage_entry_count_bound(self):
        triage = [
            {"thread_id": f"T{i}", "verdict": "wontfix", "rationale": "r"}
            for i in range(escalation_directive.MAX_TRIAGE_ENTRIES + 1)
        ]
        raw = json.dumps({"actionable": True, "triage": triage, "direction": ""})
        directive, err = escalation_directive.parse_directive(raw)
        self.assertIsNone(directive)
        self.assertIn(str(escalation_directive.MAX_TRIAGE_ENTRIES), err)

    def test_rationale_length_bound(self):
        raw = json.dumps({"actionable": True, "triage": [
            {"thread_id": "T1", "verdict": "wontfix", "rationale": "x"
             * (escalation_directive.MAX_RATIONALE_LEN + 1)}], "direction": ""})
        directive, err = escalation_directive.parse_directive(raw)
        self.assertIsNone(directive)
        self.assertIn("rationale", err)

    def test_direction_length_bound(self):
        raw = json.dumps({"actionable": True, "triage": [], "direction":
                          "x" * (escalation_directive.MAX_DIRECTION_LEN + 1)})
        directive, err = escalation_directive.parse_directive(raw)
        self.assertIsNone(directive)
        self.assertIn("direction", err)

    def test_thread_id_length_bound(self):
        raw = json.dumps({"actionable": True, "triage": [
            {"thread_id": "T" * (escalation_directive.MAX_THREAD_ID_LEN + 1),
             "verdict": "wontfix", "rationale": "r"}], "direction": ""})
        directive, err = escalation_directive.parse_directive(raw)
        self.assertIsNone(directive)
        self.assertIn("thread_id", err)

    def test_payload_byte_cap(self):
        raw = json.dumps({"actionable": True, "triage": [
            {"thread_id": "T1", "verdict": "wontfix",
             "rationale": "x" * escalation_directive.MAX_DIRECTIVE_BYTES}]})
        directive, err = escalation_directive.parse_directive(raw)
        self.assertIsNone(directive)
        self.assertIn(f"{escalation_directive.MAX_DIRECTIVE_BYTES} bytes", err)


class TestBuildEscalatedFixPrompt(unittest.TestCase):
    def setUp(self):
        self.directive = valid_directive()

    def test_includes_actionable_wontfix_and_direction(self):
        prompt = escalation_directive.build_escalated_fix_prompt(
            directive=self.directive, pr_number="42", pr_url="https://example/pr/42",
            verify_command="just check")
        self.assertIn("Pull Request #42", prompt)
        self.assertIn("https://example/pr/42", prompt)
        self.assertIn("PRRT_1", prompt)
        self.assertIn("Fix the nil check.", prompt)
        self.assertIn("PRRT_2", prompt)
        self.assertIn("Style nit; not worth churn.", prompt)
        self.assertIn("Fix actionable items; keep the diff scoped.", prompt)

    def test_wontfix_reply_instructions(self):
        prompt = escalation_directive.build_escalated_fix_prompt(directive=self.directive)
        self.assertIn("review reply", prompt)
        self.assertIn("wontfix", prompt.lower())
        self.assertIn("resolve-threads", prompt)

    def test_verify_command_and_extra(self):
        prompt = escalation_directive.build_escalated_fix_prompt(
            directive=self.directive, verify_command="make test",
            extra="Do not touch the docs.")
        self.assertIn("make test", prompt)
        self.assertIn("Do not touch the docs.", prompt)

    def test_empty_triage_sections(self):
        directive, err = escalation_directive.parse_directive(
            json.dumps({"actionable": False, "triage": [], "direction": "hand off"}))
        self.assertEqual(err, "")
        prompt = escalation_directive.build_escalated_fix_prompt(directive=directive)
        self.assertIn("Actionable threads (0):", prompt)
        self.assertIn("Wontfix threads (0):", prompt)
        self.assertIn("hand off", prompt)


class TestBuildStickySummary(unittest.TestCase):
    def test_summary_counts(self):
        summary = escalation_directive.build_sticky_summary(valid_directive())
        self.assertIn("1 actionable", summary)
        self.assertIn("1 wontfix", summary)
        self.assertIn("direction:", summary)

    def test_summary_is_table_cell_safe(self):
        directive, err = escalation_directive.parse_directive(json.dumps({
            "actionable": True, "triage": [
                {"thread_id": "T|1", "verdict": "wontfix", "rationale": "a | b"},
            ], "direction": "line one\nline two | pipe",
        }))
        self.assertEqual(err, "")
        summary = escalation_directive.build_sticky_summary(directive)
        # single line; every pipe is escaped (sanitize_cell convention) so the
        # string can never break a status-comment table row
        self.assertNotIn("\n", summary)
        self.assertIsNone(re.search(r"(?<!\\)\|", summary))
        self.assertIn("\\|", summary)

    def test_summary_length_bounded(self):
        directive, err = escalation_directive.parse_directive(json.dumps({
            "actionable": True, "triage": [], "direction": "x" * 5000}))
        self.assertEqual(err, "")
        summary = escalation_directive.build_sticky_summary(directive)
        self.assertLessEqual(len(summary), escalation_directive.MAX_SUMMARY_LEN)


class TestRunAndMain(unittest.TestCase):
    def test_run_valid_writes_normalized_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "sub", "directive.json")
            vals = escalation_directive.run(make_raw(), out)
            self.assertEqual(vals["valid"], "true")
            self.assertEqual(vals["actionable"], "true")
            self.assertEqual(vals["directive_path"], out)
            with open(out, encoding="utf-8") as fh:
                written = json.load(fh)
            self.assertEqual(written["triage"][0]["verdict"], "actionable")
            self.assertIn("Actionable threads (1):", vals["instructions"])

    def test_run_unwritable_directive_out_is_fail_closed(self):
        # directive_out pointing at an existing directory makes the open fail
        # with OSError; run() must fail closed (valid=false + warning) rather
        # than raising and aborting the composite step.
        with tempfile.TemporaryDirectory() as tmp:
            blocker = os.path.join(tmp, "blocker")
            os.makedirs(blocker)
            vals = escalation_directive.run(make_raw(), blocker)
            self.assertEqual(vals["valid"], "false")
            self.assertEqual(vals["actionable"], "false")
            self.assertEqual(vals["directive_path"], "")
            self.assertEqual(vals["instructions"], "")
            self.assertIn("::warning::", vals["notice"])
            self.assertIn("could not write directive", vals["notice"])

    def test_run_valid_without_directive_out_warns(self):
        vals = escalation_directive.run(make_raw(), "")
        self.assertEqual(vals["valid"], "true")
        self.assertEqual(vals["directive_path"], "")
        self.assertIn("::warning::", vals["notice"])
        self.assertIn("no directive-out", vals["notice"])
        self.assertIn("Actionable threads (1):", vals["instructions"])

    def test_run_invalid_is_fail_closed(self):
        vals = escalation_directive.run("{nope")
        self.assertEqual(vals["valid"], "false")
        self.assertEqual(vals["directive_path"], "")
        self.assertEqual(vals["instructions"], "")
        self.assertIn("::warning::", vals["notice"])

    def _main_env(self, response_body: str | None):
        tmp = tempfile.mkdtemp()
        response_path = os.path.join(tmp, "response.json")
        directive_path = os.path.join(tmp, "directive.json")
        github_output = os.path.join(tmp, "output")
        if response_body is not None:
            with open(response_path, "w", encoding="utf-8") as fh:
                fh.write(response_body)
        old_env = dict(os.environ)
        os.environ["AGENT_RESPONSE_PATH"] = response_path
        os.environ["DIRECTIVE_OUT_PATH"] = directive_path
        os.environ["GITHUB_OUTPUT"] = github_output
        return tmp, response_path, directive_path, github_output, old_env

    def _restore(self, old_env):
        os.environ.clear()
        os.environ.update(old_env)

    def _read_outputs(self, github_output: str) -> dict[str, str]:
        out = {}
        with open(github_output, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        i = 0
        while i < len(lines):
            line = lines[i]
            i += 1
            if "<<" in line and line.endswith(">") is False:
                key, _, delim = line.partition("<<")
                block = []
                while i < len(lines) and lines[i] != delim:
                    block.append(lines[i])
                    i += 1
                out[key] = "\n".join(block)
                i += 1
                continue
            if "=" in line:
                key, _, value = line.partition("=")
                out[key] = value
        return out

    def test_main_valid(self):
        _, response_path, directive_path, github_output, old_env = self._main_env(make_raw())
        try:
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = escalation_directive.main([])
            self.assertEqual(rc, 0)
            self.assertNotIn("::warning::", buf.getvalue())
            outputs = self._read_outputs(github_output)
            self.assertEqual(outputs["valid"], "true")
            self.assertEqual(outputs["actionable"], "true")
            self.assertEqual(outputs["directive_path"], directive_path)
            self.assertIn("escalation triage", outputs["summary"])
            with open(directive_path, encoding="utf-8") as fh:
                json.load(fh)  # normalized JSON written
        finally:
            self._restore(old_env)

    def test_main_invalid_prints_warning_and_exits_zero(self):
        _, _, directive_path, github_output, old_env = self._main_env("{bad json")
        try:
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = escalation_directive.main([])
            self.assertEqual(rc, 0)
            self.assertIn("::warning::", buf.getvalue())
            outputs = self._read_outputs(github_output)
            self.assertEqual(outputs["valid"], "false")
            self.assertFalse(os.path.exists(directive_path))
        finally:
            self._restore(old_env)

    def test_main_valid_without_directive_out_warns(self):
        tmp, response_path, directive_path, github_output, old_env = self._main_env(make_raw())
        try:
            os.environ["DIRECTIVE_OUT_PATH"] = ""
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = escalation_directive.main([])
            self.assertEqual(rc, 0)
            self.assertIn("::warning::", buf.getvalue())
            outputs = self._read_outputs(github_output)
            self.assertEqual(outputs["valid"], "true")
            self.assertEqual(outputs["directive_path"], "")
            self.assertFalse(os.path.exists(directive_path))
        finally:
            self._restore(old_env)

    def test_main_oversized_response_rejected_fail_soft(self):
        # a response file larger than the byte cap must be rejected without
        # reading the whole file into memory first
        huge = json.dumps({"actionable": True, "triage": [
            {"thread_id": "T1", "verdict": "wontfix",
             "rationale": "x" * (escalation_directive.MAX_DIRECTIVE_BYTES + 10)}],
            "direction": ""})
        _, _, _, github_output, old_env = self._main_env(huge)
        try:
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = escalation_directive.main([])
            self.assertEqual(rc, 0)
            self.assertIn("::warning::", buf.getvalue())
            outputs = self._read_outputs(github_output)
            self.assertEqual(outputs["valid"], "false")
            self.assertIn("bytes", buf.getvalue())
        finally:
            self._restore(old_env)

    def test_main_invalid_utf8_response_rejected_fail_soft(self):
        # binary garbage in the response file raises UnicodeDecodeError (a
        # ValueError, not an OSError) from fh.read() — the fail-soft contract
        # must still hold: warning + valid=false outputs, exit 0
        tmp, response_path, _, github_output, old_env = self._main_env(None)
        try:
            with open(response_path, "wb") as fh:
                fh.write(b"\xff\xfe\x00\x80\x81 not valid utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = escalation_directive.main([])
            self.assertEqual(rc, 0)
            self.assertIn("::warning::", buf.getvalue())
            outputs = self._read_outputs(github_output)
            self.assertEqual(outputs["valid"], "false")
        finally:
            self._restore(old_env)

    def test_main_missing_response_file(self):
        _, _, _, github_output, old_env = self._main_env(None)
        try:
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = escalation_directive.main([])
            self.assertEqual(rc, 0)
            self.assertIn("::warning::", buf.getvalue())
            self.assertEqual(self._read_outputs(github_output)["valid"], "false")
        finally:
            self._restore(old_env)

    def test_main_threads_verify_command_and_extra_instructions(self):
        _, _, _, github_output, old_env = self._main_env(
            json.dumps({
                "actionable": True,
                "triage": [{"thread_id": "T1", "verdict": "actionable", "rationale": "Fix bug"}],
                "direction": "Keep it simple",
            })
        )
        old_verify = os.environ.get("VERIFY_COMMAND")
        old_extra = os.environ.get("EXTRA_INSTRUCTIONS")
        os.environ["VERIFY_COMMAND"] = "cargo test"
        os.environ["EXTRA_INSTRUCTIONS"] = "Focus on zero-copy path"
        try:
            rc = escalation_directive.main([])
            self.assertEqual(rc, 0)
            outputs = self._read_outputs(github_output)
            self.assertEqual(outputs["valid"], "true")
            self.assertIn("cargo test", outputs["instructions"])
            self.assertNotIn("just check", outputs["instructions"])
            self.assertIn("Focus on zero-copy path", outputs["instructions"])
        finally:
            if old_verify is None:
                os.environ.pop("VERIFY_COMMAND", None)
            else:
                os.environ["VERIFY_COMMAND"] = old_verify
            if old_extra is None:
                os.environ.pop("EXTRA_INSTRUCTIONS", None)
            else:
                os.environ["EXTRA_INSTRUCTIONS"] = old_extra
            self._restore(old_env)


if __name__ == "__main__":
    unittest.main()