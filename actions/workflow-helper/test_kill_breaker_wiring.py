#!/usr/bin/env python3
"""Wiring tests for the consecutive-kill circuit breaker (#407).

Text-shape assertions (no YAML parser is available in the test image) that
the pieces the bot branch owns are wired up:

* ``action/action.yml`` surfaces the result trailer's ``.error`` as an
  ``error`` output;
* ``actions/workflow-helper/action.yml`` exposes the ``max-consecutive-failures``
  and ``force`` inputs and passes them to the hydrate modules as
  ``MAX_CONSECUTIVE_FAILURES`` / ``FORCE`` env vars;
* both hydrate modules agree on the default cap of 2 (with 0 disabling the
  breaker) and on the breaker's stage/marker/label constants.

The ``.github/workflows/**`` reusable/dispatch workflow wiring (max-consecutive-
failures and force inputs, the end_reason classification step, and the force
workflow_dispatch input) is intentionally not asserted here: bot branches may
not edit workflow files, so that wiring is applied by a human/maintainer pass
and documented in docs/REUSABLE_WORKFLOWS.md.
"""

from __future__ import annotations

import os
import unittest

_ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


class TestActionYmlErrorOutput(unittest.TestCase):
    def setUp(self) -> None:
        self.text = _read(os.path.join(_ROOT, "action", "action.yml"))

    def test_error_output_declared(self) -> None:
        self.assertIn("  error:\n    description:", self.text)

    def test_error_output_sourced_from_run_step(self) -> None:
        self.assertIn("value: ${{ steps.run.outputs.error }}", self.text)

    def test_error_emitted_in_results_step(self) -> None:
        self.assertIn(
            'error="$(printf \'%s\' "$result_json" | jq -r \'.error // ""\')"',
            self.text,
        )
        self.assertIn(
            'printf \'error<<%s\\n%s\\n%s\\n\' "$eof_delim" "$error" "$eof_delim"',
            self.text,
        )

    def test_error_extracted_before_status_fallback(self) -> None:
        # The status fallback reads $error under `set -u`, so the extraction
        # must precede the fallback block or the step aborts with an unbound
        # variable and emits no outputs at all.
        self.assertLess(self.text.index('error="$(printf'), self.text.index('if [ -z "$status" ]'))


class TestHelperActionDefaults(unittest.TestCase):
    def test_workflow_helper_action_exposes_breaker_inputs(self) -> None:
        text = _read(os.path.join(_ROOT, "actions", "workflow-helper", "action.yml"))
        self.assertIn("  max-consecutive-failures:\n    description:", text)
        self.assertIn('    default: "2"\n', text)
        self.assertIn("  force:\n    description:", text)
        self.assertIn("MAX_CONSECUTIVE_FAILURES:", text)
        self.assertIn("FORCE:", text)

    def test_hydrate_defaults_agree(self) -> None:
        import hydrate_issue
        import hydrate_pr_fix
        import kill_breaker

        self.assertEqual(hydrate_issue.DEFAULT_MAX_CONSECUTIVE_FAILURES, "2")
        self.assertEqual(hydrate_pr_fix.DEFAULT_MAX_CONSECUTIVE_FAILURES, "2")
        self.assertEqual(hydrate_issue._BREAKER_STAGE, "solve")
        self.assertEqual(hydrate_pr_fix._BREAKER_STAGE, "fix")
        self.assertEqual(kill_breaker.BREAKER_LABEL, "needs-human")
        self.assertEqual(kill_breaker.BREAKER_MARKER, "<!-- agentrunner:breaker -->")
        self.assertEqual(kill_breaker.MAX_COMMENT_PAGES, 5)


if __name__ == "__main__":
    unittest.main()