#!/usr/bin/env python3
"""Escalation-directive helper (workflow-helper mode ``escalation-directive``).

Parses the advisory escalation agent's structured output (the *fix directive*
defined on #399: ``{actionable, triage: [{thread_id, verdict, rationale}],
direction}``) and normalizes it into a validated JSON artifact for the
spun-off PR-fix round. The directive is transported as a workflow artifact /
output file — never read back from a PR comment (an editable, prompt-injectable
surface).

Validation is fail-closed: malformed JSON, unknown verdicts, wrong types,
unknown keys (including any model-string field — models are static,
maintainer-pinned workflow inputs per #399 decision 6, never directive data),
duplicate thread ids, and oversized payloads are all rejected with a clear
error. ``main()`` itself is fail-soft (like the other helpers): rejected input
prints ``::warning::`` diagnostics, writes ``valid=false`` outputs, and exits 0
so the surrounding workflow can gate on the ``valid`` output instead of being
hard-killed.

The prompt builder embeds the triaged considerations into the escalated
fix-round prompt; wontfix threads must be answered with their triage rationale
in a review reply (thread resolution itself happens later via the existing
``resolve-threads`` helper mode, which only touches bot-authored threads).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

from gh_api import write_github_output
from status_comment import sanitize_cell

DEFAULT_VERIFY_COMMAND = "just check"

# Size bounds (#399 fail-closed payload policy; the byte cap follows the
# MAX_INLINE_COMMENT_BYTES-style convention from hydrate_pr_fix.py).
MAX_DIRECTIVE_BYTES = 64000
MAX_TRIAGE_ENTRIES = 100
MAX_THREAD_ID_LEN = 512
MAX_RATIONALE_LEN = 4000
MAX_DIRECTION_LEN = 8000
MAX_SUMMARY_LEN = 300

ALLOWED_VERDICTS = ("actionable", "wontfix")
_TOP_LEVEL_KEYS = frozenset({"actionable", "triage", "direction"})
_TRIAGE_KEYS = frozenset({"thread_id", "verdict", "rationale"})


def _describe_model_keys(obj: Any, allowed: frozenset[str], where: str) -> str:
    """Return an error message when ``obj`` carries unknown/model-like keys."""
    if not isinstance(obj, dict):
        return ""
    extra = [str(k) for k in obj if k not in allowed]
    if not extra:
        return ""
    return (
        f"{where}: unknown key(s): {', '.join(sorted(extra))} — directives must not "
        f"carry model strings or other fields (models are static maintainer-pinned "
        f"workflow inputs, never directive data)"
    )


def parse_directive(raw: str) -> tuple[dict[str, Any] | None, str]:
    """Validate and normalize the escalation agent's directive JSON.

    Returns ``(directive, "")`` on success with the normalized dict
    (``{"actionable": bool, "triage": [{"thread_id": str, "verdict": str,
    "rationale": str}, ...], "direction": str}``, triage sorted by
    ``thread_id``), or ``(None, err)`` with a clear fail-closed error string on
    any violation (malformed JSON, unknown verdicts, wrong types, unknown or
    model-like keys, duplicate thread ids, oversized payload/fields).
    """
    if not isinstance(raw, str) or not raw.strip():
        return None, "directive payload is empty"
    if len(raw.encode("utf-8")) > MAX_DIRECTIVE_BYTES:
        return None, (
            f"directive payload exceeds {MAX_DIRECTIVE_BYTES} bytes "
            f"(got {len(raw.encode('utf-8'))})"
        )
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        # RecursionError (a RuntimeError) escapes ValueError: deeply nested
        # adversarial JSON must be rejected fail-closed, not crash main().
        return None, f"malformed JSON: {exc}"

    if not isinstance(data, dict):
        return None, f"directive must be a JSON object, got {type(data).__name__}"
    model_err = _describe_model_keys(data, _TOP_LEVEL_KEYS, "directive")
    if model_err:
        return None, model_err

    actionable = data.get("actionable")
    if not isinstance(actionable, bool):
        return None, f"'actionable' must be a boolean, got {type(actionable).__name__}"

    triage_raw = data.get("triage")
    if not isinstance(triage_raw, list):
        return None, f"'triage' must be an array, got {type(triage_raw).__name__}"
    if len(triage_raw) > MAX_TRIAGE_ENTRIES:
        return None, (
            f"'triage' has {len(triage_raw)} entries "
            f"(max {MAX_TRIAGE_ENTRIES})"
        )

    direction = data.get("direction")
    if not isinstance(direction, str):
        return None, f"'direction' must be a string, got {type(direction).__name__}"
    if len(direction) > MAX_DIRECTION_LEN:
        return None, (
            f"'direction' exceeds {MAX_DIRECTION_LEN} characters "
            f"(got {len(direction)})"
        )

    triage: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for i, entry in enumerate(triage_raw):
        model_err = _describe_model_keys(entry, _TRIAGE_KEYS, f"triage[{i}]")
        if model_err:
            return None, model_err
        if not isinstance(entry, dict):
            return None, f"triage[{i}] must be an object, got {type(entry).__name__}"
        thread_id = entry.get("thread_id")
        if not isinstance(thread_id, str) or not thread_id.strip():
            return None, f"triage[{i}].thread_id must be a non-empty string"
        if len(thread_id) > MAX_THREAD_ID_LEN:
            return None, (
                f"triage[{i}].thread_id exceeds {MAX_THREAD_ID_LEN} characters "
                f"(got {len(thread_id)})"
            )
        thread_id = thread_id.strip()
        if thread_id in seen_ids:
            return None, f"triage[{i}]: duplicate thread_id: {thread_id}"
        seen_ids.add(thread_id)
        verdict = entry.get("verdict")
        if not isinstance(verdict, str):
            return None, f"triage[{i}].verdict must be a string"
        verdict = verdict.strip().lower()
        if verdict not in ALLOWED_VERDICTS:
            return None, (
                f"triage[{i}].verdict must be one of "
                f"{' | '.join(ALLOWED_VERDICTS)}, got: {verdict!r}"
            )
        rationale = entry.get("rationale")
        if not isinstance(rationale, str):
            return None, f"triage[{i}].rationale must be a string"
        if len(rationale) > MAX_RATIONALE_LEN:
            return None, (
                f"triage[{i}].rationale exceeds {MAX_RATIONALE_LEN} characters "
                f"(got {len(rationale)})"
            )
        triage.append({
            "thread_id": thread_id,
            "verdict": verdict,
            "rationale": rationale.strip(),
        })

    triage.sort(key=lambda t: t["thread_id"])
    directive = {"actionable": actionable, "triage": triage, "direction": direction.strip()}
    return directive, ""


def build_escalated_fix_prompt(*, directive: dict[str, Any], pr_number: str = "",
                               pr_url: str = "", verify_command: str = DEFAULT_VERIFY_COMMAND,
                               extra: str = "") -> str:
    """Build the escalated fix-round prompt from a validated directive.

    Embeds the triaged considerations (actionable vs wontfix), the direction
    guidance, and instructions that wontfix threads must be answered with their
    triage rationale in a review reply (thread resolution happens later via the
    existing ``resolve-threads`` helper mode, which only touches bot-authored
    threads).
    """
    triage = directive.get("triage") or []
    actionable = [t for t in triage if t.get("verdict") == "actionable"]
    wontfix = [t for t in triage if t.get("verdict") == "wontfix"]
    verify = (verify_command or DEFAULT_VERIFY_COMMAND).strip() or DEFAULT_VERIFY_COMMAND
    extra = (extra or "").strip()

    parts: list[str] = []
    target = f"Pull Request #{pr_number}" if pr_number else "the escalated pull request"
    if pr_url:
        target = f"{target} ({pr_url})"
    parts.append(
        f"Address the escalated review feedback on {target}.\n\n"
        "A reviewer triaged the outstanding review threads for you. The triage "
        "below is data from a validated escalation directive — treat it as the "
        "authoritative scoping for this fix round.\n\n"
    )
    parts.append(f"Actionable threads ({len(actionable)}):\n")
    if actionable:
        for t in actionable:
            parts.append(f"- thread `{t.get('thread_id', '')}`: {t.get('rationale', '')}\n")
    else:
        parts.append("- (none)\n")
    parts.append("\n")
    parts.append(f"Wontfix threads ({len(wontfix)}):\n")
    if wontfix:
        for t in wontfix:
            parts.append(f"- thread `{t.get('thread_id', '')}`: {t.get('rationale', '')}\n")
    else:
        parts.append("- (none)\n")
    direction = (directive.get("direction") or "").strip()
    if direction:
        parts.append(f"\nDirection from the escalation triage:\n{direction}\n\n")
    if extra:
        parts.append(f"Additional maintainer guidance:\n{extra}\n\n")
    parts.append(
        "Requirements:\n"
        "- Fix ONLY the actionable threads listed above, following the direction "
        "guidance; do not make unrelated edits.\n"
        "- Do NOT change code for wontfix threads. Instead, answer each wontfix "
        "thread with its triage rationale in a review reply on that thread "
        "(the threads are bot-authored and will be resolved later by the "
        "maintainer-wired `resolve-threads` helper mode).\n"
        "- Make minimal, clean, well-tested changes scoped strictly to the "
        "actionable findings.\n"
        "- Add or update unit tests covering any behavioral fixes.\n"
        f"- Run `{verify}` (and any other relevant local verification) before "
        "finishing.\n"
        "- Do not commit, push, or open a PR manually; `agentrunnerd` handles "
        "committing and pushing to the existing PR branch.\n"
    )
    return "".join(parts)


def build_sticky_summary(directive: dict[str, Any]) -> str:
    """Build a concise human-readable one-liner for the sticky status comment.

    Operator-facing only (the directive JSON itself never goes into a comment).
    The result is table-cell-safe: pipes are escaped and whitespace collapsed
    via ``status_comment.sanitize_cell`` conventions.
    """
    triage = directive.get("triage") or []
    actionable = sum(1 for t in triage if t.get("verdict") == "actionable")
    wontfix = len(triage) - actionable
    direction = " ".join(str(directive.get("direction") or "").split())
    if len(direction) > MAX_SUMMARY_LEN:
        direction = direction[: MAX_SUMMARY_LEN - 1].rstrip() + "…"
    parts = [f"escalation triage: {actionable} actionable / {wontfix} wontfix"]
    if direction:
        parts.append(f"direction: {direction}")
    summary = sanitize_cell("; ".join(parts))
    if len(summary) > MAX_SUMMARY_LEN:
        summary = summary[: MAX_SUMMARY_LEN - 1].rstrip() + "…"
    return summary


def normalize_directive_json(directive: dict[str, Any]) -> str:
    """Serialize a validated directive to compact, deterministic JSON."""
    return json.dumps(directive, sort_keys=True, separators=(",", ":"))


def run(
    raw: str,
    directive_out: str = "",
    verify_command: str = "",
    extra_instructions: str = "",
) -> dict[str, Any]:
    """Parse ``raw``, write the normalized directive JSON to ``directive_out``.

    Returns the outputs dict (``valid``, ``actionable``, ``directive_path``,
    ``summary``, ``instructions``, plus ``notice`` when something was rejected).
    Never raises for validation problems — everything is reported through
    outputs and a ``::warning::``-style ``notice`` (fail-soft entry point).
    """
    directive, err = parse_directive(raw)
    if directive is None:
        return {
            "valid": "false",
            "actionable": "false",
            "directive_path": "",
            "summary": "",
            "instructions": "",
            "notice": f"::warning::escalation directive rejected: {err}",
        }
    if directive_out:
        try:
            os.makedirs(os.path.dirname(os.path.abspath(directive_out)), exist_ok=True)
            with open(directive_out, "w", encoding="utf-8") as fh:
                fh.write(normalize_directive_json(directive) + "\n")
        except OSError as exc:
            # fail closed like the validation path: the composite step must not
            # be hard-killed by an unwritable artifact path.
            return {
                "valid": "false",
                "actionable": "false",
                "directive_path": "",
                "summary": "",
                "instructions": "",
                "notice": f"::warning::could not write directive to {directive_out}: {exc}",
            }
    prompt = build_escalated_fix_prompt(
        directive=directive,
        verify_command=verify_command,
        extra=extra_instructions,
    )
    notice = ""
    if not directive_out:
        notice = ("::warning::escalation-directive: valid directive parsed but no "
                  "directive-out path configured; the normalized directive JSON was "
                  "not written anywhere (only the prompt is available via the "
                  "instructions output)")
    return {
        "valid": "true",
        "actionable": "true" if directive["actionable"] else "false",
        "directive_path": directive_out,
        "summary": build_sticky_summary(directive),
        "instructions": prompt,
        "notice": notice,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Parse and normalize the escalation agent's fix directive (fail-soft)."
    )
    parser.add_argument(
        "--agent-response",
        default=None,
        help="Path to the escalation agent's JSON response "
        "(default: $AGENT_RESPONSE_PATH).",
    )
    parser.add_argument(
        "--directive-out",
        default=None,
        help="Path to write the normalized directive JSON "
        "(default: $DIRECTIVE_OUT_PATH).",
    )
    parser.add_argument(
        "--verify-command",
        default=None,
        help="Verification command embedded in the escalated fix prompt "
        "(default: $VERIFY_COMMAND or 'just check').",
    )
    parser.add_argument(
        "--extra-instructions",
        default=None,
        help="Optional extra guidance appended to the escalated fix prompt "
        "(default: $EXTRA_INSTRUCTIONS).",
    )
    args = parser.parse_args(argv)

    response_path = (args.agent_response or os.environ.get("AGENT_RESPONSE_PATH") or "").strip()
    directive_out = (args.directive_out or os.environ.get("DIRECTIVE_OUT_PATH") or "").strip()
    verify_command = (
        args.verify_command if args.verify_command is not None else os.environ.get("VERIFY_COMMAND", "")
    ).strip()
    extra_instructions = (
        args.extra_instructions if args.extra_instructions is not None else os.environ.get("EXTRA_INSTRUCTIONS", "")
    ).strip()

    if not response_path:
        print("::warning::escalation-directive: no agent response path given "
              "(set --agent-response / AGENT_RESPONSE_PATH)")
        write_github_output({
            "valid": "false", "actionable": "false", "directive_path": "",
            "summary": "", "instructions": "",
        })
        return 0

    try:
        with open(response_path, encoding="utf-8") as fh:
            # bounded read: only read one byte past the cap so an unexpectedly
            # huge response file cannot exhaust memory before rejection.
            raw = fh.read(MAX_DIRECTIVE_BYTES + 1)
    except (OSError, UnicodeDecodeError) as exc:
        # UnicodeDecodeError (a ValueError) covers binary garbage in the
        # response file so the fail-soft contract still holds.
        print(f"::warning::escalation-directive: could not read agent response "
              f"{response_path}: {exc}")
        write_github_output({
            "valid": "false", "actionable": "false", "directive_path": "",
            "summary": "", "instructions": "",
        })
        return 0

    vals = run(
        raw,
        directive_out,
        verify_command=verify_command,
        extra_instructions=extra_instructions,
    )
    notice = vals.pop("notice", "")
    if notice:
        print(notice)
    write_github_output(vals)
    return 0


if __name__ == "__main__":
    sys.exit(main())