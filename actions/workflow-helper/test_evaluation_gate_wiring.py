#!/usr/bin/env python3
"""Wiring tests for the evaluation-gate mode (issue #504).

Text-shape assertions (no YAML parser is available in the test image;
precedent: ``test_kill_breaker_wiring.py``) that ``actions/workflow-helper/action.yml``
wires the new mode:

* ``evaluation-gate`` appears in the ``mode`` input description, the dispatch
  ``case`` block, and the unsupported-mode error list;
* the ``gate-workflow`` and ``session-hub-bot`` inputs are declared and passed
  to the script via the ``GATE_WORKFLOW`` / ``SESSION_HUB_BOT`` env block
  (EGR-13a env hygiene);
* the ``should_run`` action output is declared and sourced from the helper
  step, and the shared ``reason`` output description covers evaluation-gate;
* the ``run:`` body contains no ``${{ inputs. }}`` interpolation.
"""

from __future__ import annotations

import os
import unittest

_ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _run_body(text: str) -> str:
    marker = "      run: |\n"
    assert marker in text, "run step not found in action.yml"
    return text[text.index(marker) + len(marker):]


class TestEvaluationGateActionWiring(unittest.TestCase):
    def setUp(self) -> None:
        self.text = _read(os.path.join(_ROOT, "actions", "workflow-helper", "action.yml"))

    def test_mode_included_in_mode_description(self) -> None:
        self.assertIn("escalation-directive | evaluation-gate", self.text)

    def test_dispatch_case_block(self) -> None:
        body = _run_body(self.text)
        self.assertIn("evaluation-gate)", body)
        self.assertIn('python3 "$ACTION_PATH/evaluation_gate.py"', body)

    def test_unsupported_mode_error_lists_evaluation_gate(self) -> None:
        body = _run_body(self.text)
        self.assertIn("expected hydrate-issue", body)
        self.assertIn("| evaluation-gate)", body)

    def test_new_inputs_declared(self) -> None:
        self.assertIn("  gate-workflow:\n    description:", self.text)
        self.assertIn("  session-hub-bot:\n    description:", self.text)

    def test_new_inputs_passed_via_env_block(self) -> None:
        self.assertIn("GATE_WORKFLOW: ${{ inputs['gate-workflow'] }}", self.text)
        self.assertIn("SESSION_HUB_BOT: ${{ inputs['session-hub-bot'] }}", self.text)

    def test_run_body_has_no_input_interpolation(self) -> None:
        # EGR-13a env hygiene: inputs reach the script through env vars only.
        self.assertNotIn("${{ inputs.", _run_body(self.text))

    def test_should_run_output_declared_and_sourced(self) -> None:
        self.assertIn("  should_run:\n    description:", self.text)
        self.assertIn("value: ${{ steps.helper.outputs.should_run }}", self.text)

    def test_reason_output_description_covers_evaluation_gate(self) -> None:
        self.assertIn("(automerge-policy, evaluation-gate)", self.text)


class TestEvaluationGateModuleShape(unittest.TestCase):
    def test_module_exists_and_is_stdlib_only(self) -> None:
        path = os.path.join(_ROOT, "actions", "workflow-helper", "evaluation_gate.py")
        text = _read(path)
        for name in ("json", "os", "argparse", "sys"):
            self.assertIn(f"import {name}", text)
        self.assertIn('if __name__ == "__main__":', text)
        self.assertIn("def main(", text)
        self.assertIn("def evaluate(", text)


if __name__ == "__main__":
    unittest.main()