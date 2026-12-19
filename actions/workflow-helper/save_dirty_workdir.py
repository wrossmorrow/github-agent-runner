#!/usr/bin/env python3
"""Fail-open dirty-workdir capture helper for the workflow-helper gate.

Snapshots the working tree state of a (possibly dirty) checkout into a pure
``git apply`` patch (``wip.patch``) plus a sibling ``manifest.json`` so that
in-progress work from a failed run (maxTurns/maxDuration limits, model/network
errors, sidecar crashes, job timeouts) can be preserved and recovered later.

The patch is produced by copying ``.git/index`` to a temp file (cleaned up in a
``finally`` block) and running ``git add -A -- . ":(exclude)metrics.jsonl"`` /
``git diff --cached --binary HEAD`` with ``GIT_INDEX_FILE`` pointed at the temp
copy — the real ``.git/index`` is never touched, so this works even with a
read-only ``.git/``. Telemetry collector artifacts (``metrics.jsonl``) are
excluded from staging and from the reported status/path lists: they are never a
dirty-patch input (see ``COLLECTOR_ARTIFACTS`` below), and the snapshot runs
under the ARC pod's UID/GID gap, so an unreadable ``0600`` collector file owned
by the agent container must not fail the snapshot. Every git call
passes ``-c safe.directory=<workdir>`` so the agent (UID 1000) -> runner (UID 1001)
ownership gap in the ARC pod topology still resolves, plus
``-c core.hooksPath=/dev/null -c core.fsmonitor=false`` (EGR-13a) so a
prompt-injected agent cannot pivot into the unproxied runner container via
planted git hooks or a ``core.fsmonitor`` command in the agent-writable
``.git/config``; ``--no-ext-diff --no-textconv`` on every diff invocation so a
planted ``diff.external`` or ``diff.<driver>.textconv`` program cannot execute
(or blank out the patch) mid-run; and empty-value ``filter.<driver>.clean`` /
``.smudge`` / ``.process`` overrides (classified by git config *scope*: a
driver defined in a non-system/non-global scope — including via files pulled
in with ``include.path`` — is overridden, so trusted system/global drivers
like ``filter.lfs.*`` are left intact) so a ``filter.<driver>.clean``/``.process``
command planted via ``.git/config`` + a worktree ``.gitattributes`` cannot
execute during ``git add`` / ``git status`` either. The overrides ride in
``GIT_CONFIG_KEY_n``/``GIT_CONFIG_VALUE_n`` env vars rather than ``-c`` flags:
git splits a ``-c`` argument on the FIRST ``=``, so a driver name that legally
contains ``=`` (quoted subsections like ``[filter "ev=il"]``) could not be
expressed with ``-c`` — the override would parse as a different key and the
planted filter would still run; env-carried keys are not ``=``-split.

Fail-open: git errors, missing/non-git workdir, read-only failures, or a patch
exceeding the size cap all print ``::warning::`` and exit 0 with
``has-changes=false`` so a snapshot failure never blocks a workflow.

A workdir on an unborn branch (no commits yet) is still captured: the patch is
diffed against git's empty tree and ``base_ref``/``head_sha`` are reported as
``empty-tree``/blank. When the run does not write a patch (clean, cap_exceeded,
or an error), any pre-existing ``wip.patch`` left in the out dir by an earlier
run is removed so consumers never apply stale content.

Before ``wip.patch`` is written, its body is scanned for known credential
patterns (``ghs_``/``ghp_`` GitHub tokens, ``github_pat_`` fine-grained PATs,
``AKIA``-style AWS access key ids, plus any bearer/token values listed in the
``AGENTRUNNER_REDACT_TOKENS`` env var — newline/semicolon/comma separated,
each entry either a bare token value or ``name=value``) and every match is
replaced with a ``[REDACTED:<kind>]`` marker. A ``::warning::`` names the
redacted pattern kinds (never the values). If redaction itself fails, the
snapshot is discarded (no patch written) with a ``::warning::`` so credentials
are never uploaded — the fail-open contract (exit 0) is preserved.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any

from gh_api import write_github_output, append_step_summary

DEFAULT_MAX_PATCH_BYTES = 5 * 1024 * 1024  # 5 MiB
# EGR-13a: runner-side git invocations must never execute hooks or an
# fsmonitor/diff.external program from the (agent-writable) checkout's .git.
SANDBOX_GIT_FLAGS = ["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false"]
# EGR-13a: 'filter.<driver>.clean|smudge|process|required' keys found in the
# effective git config; each driver is overridden with empty clean/smudge/
# process values plus required=false so git never runs the (possibly
# agent-planted) command during add/status. 'required' is matched so a driver
# that exists ONLY as filter.<driver>.required=true is collected too.
FILTER_DRIVER_KEY_RE = re.compile(r"^filter\.(.+)\.(?:clean|smudge|process|required)$", re.IGNORECASE)
FILTER_DRIVER_VARS = ("clean", "smudge", "process")
WIP_PATCH_NAME = "wip.patch"
# Telemetry collector artifacts that must never be staged, committed, or
# counted as dirty-patch input. Mirrors the Go-side convention
# (`collectorArtifactName` in pkg/review/gitops.go, staged around with
# `git add -A -- . ":(exclude)metrics.jsonl"` in pkg/review/archive.go) and the
# metrics telemetry row in docs/ARCHITECTURE.md; keep the two sides in sync.
# The snapshot runs runner-side under the ARC pod's UID/GID gap, so file modes
# cannot be relied on to skip these files — the exclusion is enforced here.
COLLECTOR_ARTIFACTS: tuple[str, ...] = ("metrics.jsonl",)
# Well-known git empty-tree object id (diff base when HEAD cannot resolve).
EMPTY_TREE_SHA = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
MANIFEST_NAME = "manifest.json"

# Env var listing extra token values to redact from the patch, separated by
# newlines, semicolons, or commas. Each entry is either a bare token value or
# ``name=value`` (the value half is redacted; if that value half is too short
# to be a token — e.g. base64 padding on a bare token — the whole entry is
# kept as a bare token so padded secrets are never silently dropped).
# Entries shorter than _MIN_CONFIGURED_TOKEN_LEN bytes are ignored to avoid
# corrupting benign text.
REDACT_TOKENS_ENV = "AGENTRUNNER_REDACT_TOKENS"
_MIN_CONFIGURED_TOKEN_LEN = 8

# Known credential patterns matched against the raw patch bytes (the prefixes
# are ASCII, so byte-level matching is safe even for binary patches; a
# credential-shaped run inside a base85-encoded GIT binary payload is
# overwhelmingly unlikely to occur by chance, and if one ever did match, the
# affected binary hunk would simply fail to apply — a fail-closed outcome for
# that file). Order matters: the fine-grained-PAT pattern must be tried before
# the classic ghp_/ghs_ pattern in case of overlap.
_KNOWN_CREDENTIAL_PATTERNS: list[tuple[str, re.Pattern[bytes]]] = [
    ("github-pat", re.compile(rb"github_pat_[0-9A-Za-z_]{22,250}")),
    ("github-token", re.compile(rb"gh[ps]_[A-Za-z0-9]{36}")),
    ("aws-access-key", re.compile(rb"AKIA[0-9A-Z]{16}")),
]
_CONFIGURED_TOKEN_KIND = "configured-token"


def _redaction_marker(kind: str) -> bytes:
    return b"[REDACTED:" + kind.encode("utf-8") + b"]"


def _configured_tokens() -> list[bytes]:
    """Parse configured token values from ``$AGENTRUNNER_REDACT_TOKENS``."""
    raw = os.environ.get(REDACT_TOKENS_ENV, "")
    tokens: list[bytes] = []
    for chunk in re.split(r"[\n;,]", raw):
        entry = chunk.strip()
        if not entry:
            continue
        if "=" in entry:
            # ``name=value`` form: redact the value half only. If the part
            # after the first '=' is too short to be a token (e.g. base64
            # padding on a bare token like a Fernet key), keep the whole
            # entry as a bare token value instead of dropping it.
            value = entry.split("=", 1)[1].strip()
            if len(value) >= _MIN_CONFIGURED_TOKEN_LEN:
                entry = value
        if len(entry) < _MIN_CONFIGURED_TOKEN_LEN:
            continue
        tokens.append(entry.encode("utf-8"))
    return tokens


def redact_patch_bytes(data: bytes) -> tuple[bytes, list[str]]:
    """Replace known credential patterns in a patch with ``[REDACTED:<kind>]``.

    Returns the redacted bytes and the ordered, de-duplicated list of pattern
    kinds that were redacted. Patch framing (diff headers, ``@@`` hunk counts,
    ``+``/``-``/context markers) is preserved byte-for-byte apart from the
    replaced credential substrings. Matches on ``+`` (added) lines therefore
    still apply cleanly, but a match on a context or ``-`` (removed) line
    rewrites the hunk's pre-image: a clean ``git apply`` then fails for that
    file and recovery needs ``git apply --reject`` or manual fixes. Callers
    detect the latter case via :func:`_redaction_touched_non_addition` and
    warn accordingly.
    """
    kinds: list[str] = []
    for kind, pattern in _KNOWN_CREDENTIAL_PATTERNS:
        data, count = pattern.subn(_redaction_marker(kind), data)
        if count and kind not in kinds:
            kinds.append(kind)
    marker = _redaction_marker(_CONFIGURED_TOKEN_KIND)
    for token in _configured_tokens():
        if token in data:
            data = data.replace(token, marker)
            if _CONFIGURED_TOKEN_KIND not in kinds:
                kinds.append(_CONFIGURED_TOKEN_KIND)
    return data, kinds


def _redaction_touched_non_addition(data: bytes, configured: list[bytes]) -> bool:
    """Return True when a credential match sits on a context or removal line.

    A match on a ``+`` (added) line leaves ``git apply`` happy — there is no
    pre-image to mismatch. A match on a context (`` ``) or removal (``-``)
    line rewrites the hunk's pre-image, so a clean ``git apply`` fails for
    that file; recovery then needs ``git apply --reject`` or manual fixes.
    """
    for line in data.split(b"\n"):
        if not line or line[:1] not in (b" ", b"-"):
            continue
        if any(pattern.search(line) for _, pattern in _KNOWN_CREDENTIAL_PATTERNS):
            return True
        if any(token in line for token in configured):
            return True
    return False


class SnapshotError(Exception):
    """Raised internally when a run cannot be completed; fail-open."""


def _git_cmd(workdir: str, *args: str, config: tuple[str, ...] = ()) -> list[str]:
    return ["git", "-c", f"safe.directory={workdir}", *SANDBOX_GIT_FLAGS, *config, *args]


def _git_env(
    workdir: str,
    index_file: str | None = None,
    object_dir: str | None = None,
    alt_object_dir: str | None = None,
    config_overrides: tuple[tuple[str, str], ...] = (),
) -> dict[str, str]:
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    if index_file:
        env["GIT_INDEX_FILE"] = index_file
    if object_dir:
        # Redirect the object store to a temp dir: 'git add' stages blobs, and
        # those objects must not land in the real (possibly read-only) .git/.
        # HEAD objects are still read via the alternates.
        env["GIT_OBJECT_DIRECTORY"] = object_dir
        if alt_object_dir:
            env["GIT_ALTERNATE_OBJECT_DIRECTORIES"] = alt_object_dir
    if config_overrides:
        # Carry config overrides via GIT_CONFIG_COUNT/KEY_n/VALUE_n env vars
        # instead of '-c' argv flags: git splits a '-c' argument on the FIRST
        # '=', so a key whose name legitimately contains '=' (e.g. a quoted
        # git-config subsection like [filter "ev=il"]) cannot be expressed as
        # '-c filter.ev=il.clean=' — git would parse it as key 'filter.ev'
        # and the planted driver would survive. Env-carried keys/values are
        # not '='-split, so such drivers can be overridden too.
        existing = env.get("GIT_CONFIG_COUNT", "")
        try:
            base = int(existing) if existing else 0
        except ValueError:
            base = 0
        for i, (key, value) in enumerate(config_overrides, start=base):
            env[f"GIT_CONFIG_KEY_{i}"] = key
            env[f"GIT_CONFIG_VALUE_{i}"] = value
        env["GIT_CONFIG_COUNT"] = str(base + len(config_overrides))
    return env


def _git(workdir: str, args: list[str], env: dict[str, str] | None = None, text: bool = True, config: tuple[str, ...] = ()) -> subprocess.CompletedProcess[Any]:
    proc = subprocess.run(
        _git_cmd(workdir, *args, config=config),
        cwd=workdir,
        capture_output=True,
        text=text,
        env=env,
    )
    return proc


def _git_stdout(workdir: str, args: list[str], env: dict[str, str] | None = None) -> str:
    proc = _git(workdir, args, env=env, text=True)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()
        raise SnapshotError(
            detail[0] if detail else f"git {' '.join(args)} failed (exit {proc.returncode})"
        )
    return proc.stdout.strip()


# Scopes emitted by 'git config --list --show-scope'. Filter drivers whose
# listing entry carries any *other* scope (e.g. 'local') are treated as
# untrusted and neutralized; entries pulled in via include.path/includeIf
# inherit the scope of the file that included them, so a repo-local config
# that includes a file anywhere on disk is covered automatically.
_TRUSTED_CONFIG_SCOPES = frozenset({b"system", b"global"})


def _driver_neutralizing_overrides(workdir: str) -> list[tuple[str, str]]:
    """Build config overrides that neutralize clean/smudge/process filter
    drivers defined in the repo's own git config.

    Returns ``(key, value)`` pairs — empty clean/smudge/process values plus
    ``required=false`` — meant to be carried via the ``GIT_CONFIG_KEY_n`` /
    ``GIT_CONFIG_VALUE_n`` env vars (see :func:`_git_env`), *not* ``-c`` argv
    flags: git splits a ``-c`` argument on the FIRST ``=``, so a driver name
    containing ``=`` (legal in a quoted subsection, e.g.
    ``[filter "ev=il"]``) cannot be expressed with ``-c`` — the override
    would parse as a different key and the planted filter would still run.
    Env-carried keys are not ``=``-split, so such drivers are neutralizable.

    EGR-13a: ``git add`` and ``git status`` run ``filter.<driver>.clean`` /
    ``filter.<driver>.process`` for files matched by an agent-writable
    ``.gitattributes`` whose driver is defined in the (agent-writable)
    ``.git/config`` — and there is no flag to disable filters wholesale.
    Overriding each driver found in the repo's config with an empty value
    makes git treat the filter as identity without executing anything.
    Overriding ``filter.<driver>.required=false`` as well keeps git from
    failing fatally when a planted ``filter.<driver>.required=true`` would
    otherwise abort ``git add`` (the empty clean override leaves the filter
    command missing, and a required filter with a missing command is a fatal
    error; a driver that exists only as ``required=true`` is collected the
    same way).

    The scan is scoped by git config *scope* (``--show-scope``), not by
    origin path prefixing: an agent that controls ``.git/config`` also controls
    any file ``include.path`` pulls in, and for linked worktrees ``config``
    lives in the common dir, so prefix-matching the git dir was bypassable.
    Includes inherit the scope of the file that included them, so every entry
    reachable from a non-system/non-global config is neutralized — including
    includes with absolute paths outside the git dir and per-worktree configs.
    Drivers defined only in trusted system/global config (e.g.
    ``filter.lfs.clean``/``.process`` from ``/etc/gitconfig`` or
    ``~/.gitconfig``) are deliberately left alone, because overriding them
    with empty values would make git stage raw LFS file content instead of LFS
    pointers. On git without ``--show-scope``/``--show-origin``, fall back to
    overriding every driver in the effective config (fail-safe: nothing
    planted can run, at the cost of the LFS behavior for that run).
    """
    try:
        # Read as bytes: a planted config value may contain arbitrary
        # non-UTF-8 bytes, and decoding stdout as text would raise
        # UnicodeDecodeError (which is neither OSError nor SubprocessError
        # and would escape this fail-open handler).
        proc = _git(
            workdir,
            ["config", "--list", "--show-scope", "--show-origin", "--null"],
            text=False,
        )
        scope_aware = proc.returncode == 0 and isinstance(proc.stdout, bytes)
        if not scope_aware:
            # Older git without --show-scope/--show-origin: fall back to the
            # effective config (fail-safe: trusted drivers get overridden
            # too, but a planted driver can never run).
            proc = _git(workdir, ["config", "--list", "--null"], text=False)
    except (OSError, subprocess.SubprocessError):
        return []
    if proc.returncode != 0 or not isinstance(proc.stdout, bytes):
        return []
    drivers: set[str] = set()
    fields = proc.stdout.split(b"\0")
    if scope_aware:
        # With --show-scope --show-origin --null, git emits each entry as a
        # NUL-terminated triple: 'scope' \0 'origin' \0 'key\nvalue' \0. The
        # origin is positional and deliberately unused: only the scope
        # decides trust (see _TRUSTED_CONFIG_SCOPES). Decode keys with
        # 'surrogateescape', not 'replace': git matches filter driver names
        # as raw bytes, and a planted driver whose name contains non-UTF-8
        # bytes (e.g. [filter "\xff\xfeevil"]) would otherwise be mangled to
        # U+FFFD garbage and its -c override would match nothing — letting the
        # planted filter run. The surrogate-escaped name round-trips the
        # original bytes through os.fsencode() when the argv list is passed
        # to subprocess on POSIX.
        i = 0
        while i + 2 < len(fields):
            scope = fields[i]
            raw_key = fields[i + 2]
            i += 3
            if scope in _TRUSTED_CONFIG_SCOPES:
                continue
            key = raw_key.split(b"\n", 1)[0].decode("utf-8", "surrogateescape").strip()
            if not key:
                continue
            match = FILTER_DRIVER_KEY_RE.match(key)
            if match:
                drivers.add(match.group(1))
    else:
        # Effective-config fallback: each field is 'key\nvalue'.
        for raw_key in fields:
            if not raw_key:
                continue
            key = raw_key.split(b"\n", 1)[0].decode("utf-8", "surrogateescape").strip()
            if not key:
                continue
            match = FILTER_DRIVER_KEY_RE.match(key)
            if match:
                drivers.add(match.group(1))
    overrides: list[tuple[str, str]] = []
    for driver in sorted(drivers):
        for var in FILTER_DRIVER_VARS:
            overrides.append((f"filter.{driver}.{var}", ""))
        overrides.append((f"filter.{driver}.required", "false"))
    return overrides


def _resolve_path(workdir: str, path: str) -> str:
    """Resolve a possibly relative path against the workdir."""
    if not os.path.isabs(path):
        path = os.path.join(workdir, path)
    return os.path.normpath(path)


def _result() -> dict[str, Any]:
    return {
        "status": "error",  # error | clean | cap_exceeded | ok
        "has_changes": False,
        "warning": "",
        "workdir": "",
        "base_ref": "HEAD",
        "branch": "",
        "head_sha": "",
        "head_short_sha": "",
        "porcelain": [],
        "files": [],
        "patch_bytes": 0,
        "max_patch_bytes": 0,
        "patch_path": "",
        "manifest_path": "",
        "cap_exceeded": False,
        "diff_stat": "",
        "error": "",
        "redacted_kinds": [],
        "redacted_non_addition_lines": False,
    }


def _unquote_path(path: str) -> str:
    """Decode a C-quoted porcelain path into a plain string."""
    if len(path) < 2 or path[0] != '"' or path[-1] != '"':
        return path
    inner = path[1:-1]
    escapes = {'n': 0x0A, 't': 0x09, 'r': 0x0D, 'a': 0x07, 'b': 0x08,
               'v': 0x0B, 'f': 0x0C, '"': 0x22, '\\': 0x5C}
    data = bytearray()
    i = 0
    while i < len(inner):
        if inner[i] == '\\' and i + 1 < len(inner) and inner[i + 1] in '01234567':
            m = re.match(r'\\([0-7]{1,3})', inner[i:])
            data.append(int(m.group(1), 8))
            i += 1 + len(m.group(1))
            continue
        if inner[i] == '\\' and i + 1 < len(inner) and inner[i + 1] in escapes:
            data.append(escapes[inner[i + 1]])
            i += 2
            continue
        data.extend(inner[i].encode('utf-8'))
        i += 1
    return data.decode('utf-8', 'replace')


def _remove_stale_patch(out_dir_abs: str) -> None:
    """Remove a pre-existing wip.patch left in the out dir (best-effort)."""
    try:
        stale = os.path.join(out_dir_abs, WIP_PATCH_NAME)
        if os.path.isfile(stale):
            os.remove(stale)
    except OSError:
        pass


def _porcelain_paths(lines: list[str]) -> list[str]:
    paths = []
    for line in lines:
        if len(line) < 3:
            continue
        rest = line[3:]
        if " -> " in rest:
            rest = rest.split(" -> ", 1)[1]
        rest = _unquote_path(rest.strip())
        if rest and rest not in paths:
            paths.append(rest)
    return paths


def _default_out_dir() -> str:
    runner_temp = os.environ.get("RUNNER_TEMP", "").strip()
    if runner_temp:
        return os.path.join(runner_temp, "agent-dirty-workdir")
    return os.path.join(tempfile.gettempdir(), "agent-dirty-workdir")


def _write_manifest(result: dict[str, Any], out_dir: str) -> None:
    manifest_path = os.path.join(out_dir, MANIFEST_NAME)
    manifest = {
        "workdir": result["workdir"],
        "base_ref": result["base_ref"],
        "branch": result["branch"],
        "head_sha": result["head_sha"],
        "head_short_sha": result["head_short_sha"],
        "porcelain": result["porcelain"],
        "files": result["files"],
        "patch_bytes": result["patch_bytes"],
        "max_patch_bytes": result["max_patch_bytes"],
        "has_changes": result["has_changes"],
        "status": result["status"],
        "patch_path": result["patch_path"],
        "manifest_path": manifest_path,
    }
    if result["cap_exceeded"]:
        manifest["cap_exceeded"] = True
    if result.get("redacted_kinds"):
        manifest["redacted_kinds"] = result["redacted_kinds"]
    if result.get("redacted_non_addition_lines"):
        manifest["redacted_non_addition_lines"] = True
    if result["error"]:
        manifest["error"] = result["error"]
    if result["warning"]:
        manifest["warning"] = result["warning"]
    with open(manifest_path, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2, sort_keys=False)
    result["manifest_path"] = manifest_path


def _append_summary(result: dict[str, Any]) -> None:
    if result["status"] == "ok":
        stat = result.get("diff_stat", "").strip()
        lines = ["### Dirty workdir captured", ""]
        if stat:
            lines.append("```text")
            lines.append(stat)
            lines.append("```")
            lines.append("")
        base = result["head_short_sha"] or "the manifest's HEAD"
        if result.get("redacted_non_addition_lines"):
            lines.append(
                "Recovery: `git apply --reject wip.patch` in a fresh checkout at "
                f"{base} (credential redaction rewrote context/removed lines, so a "
                "clean apply will fail — resolve the `.rej` files by hand)"
            )
        else:
            lines.append(f"Recovery: `git apply wip.patch` in a fresh checkout at {base}")
        append_step_summary("\n".join(lines) + "\n")
    elif result["status"] == "clean":
        append_step_summary("### Dirty workdir capture — no changes detected\n")
    elif result["status"] == "cap_exceeded":
        append_step_summary(
            "### Dirty workdir capture skipped\n\n"
            f"Patch would exceed the {result['max_patch_bytes']}-byte cap "
            f"({result['patch_bytes']} bytes); see `manifest.json` for details.\n"
        )


def snapshot(workdir: str, out_dir: str, max_patch_bytes: int = DEFAULT_MAX_PATCH_BYTES) -> dict[str, Any]:
    """Snapshot the dirty workdir. Always returns a result dict.

    Never raises for git/IO/permission failures; those are reported via
    ``result[\"error\"]`` / ``result[\"warning\"]`` with ``has_changes=False``.
    """
    result = _result()
    result["max_patch_bytes"] = max_patch_bytes
    abs_workdir = os.path.abspath(workdir.strip()) if workdir and workdir.strip() else ""
    result["workdir"] = abs_workdir
    out_dir_abs = os.path.abspath(out_dir)
    if not abs_workdir or not os.path.isdir(abs_workdir):
        result["error"] = f"workdir not found or not a directory: {workdir!r}"
        result["warning"] = result["error"]
        _remove_stale_patch(out_dir_abs)
        return result
    if not isinstance(max_patch_bytes, int) or max_patch_bytes <= 0:
        result["error"] = f"invalid max-patch-bytes: {max_patch_bytes!r}"
        result["warning"] = result["error"]
        _remove_stale_patch(out_dir_abs)
        return result
    try:
        os.makedirs(out_dir_abs, exist_ok=True)
    except OSError as exc:
        result["error"] = f"could not create out-dir {out_dir_abs!r}: {exc}"
        result["warning"] = result["error"]
        _remove_stale_patch(out_dir_abs)
        return result

    tmp_index = None
    tmp_patch = None
    objdir = None
    try:
        objdir = tempfile.mkdtemp(prefix="save-dirty-workdir-objects-")
        git_dir_rel = _git_stdout(abs_workdir, ["rev-parse", "--git-dir"], env=_git_env(abs_workdir))
        git_dir = _resolve_path(abs_workdir, git_dir_rel)
        if not os.path.isdir(git_dir):
            raise SnapshotError(f"not a git worktree (git-dir: {git_dir!r})")

        # EGR-13a: neutralize any filter.<driver>.clean/.smudge/.process
        # commands defined in the effective config before any command that
        # can invoke them (git add / git status).
        driver_overrides = tuple(_driver_neutralizing_overrides(abs_workdir))

        try:
            full_sha = _git_stdout(abs_workdir, ["rev-parse", "HEAD"], env=_git_env(abs_workdir))
        except SnapshotError:
            full_sha = ""
        if full_sha:
            result["head_sha"] = full_sha
            try:
                result["head_short_sha"] = _git_stdout(
                    abs_workdir, ["rev-parse", "--short", "HEAD"], env=_git_env(abs_workdir)
                )
            except SnapshotError:
                result["head_short_sha"] = ""
            base_ref = "HEAD"
        else:
            # Unborn branch (no commits yet): the WIP is still capturable —
            # diff against the empty tree.
            result["base_ref"] = "empty-tree"
            base_ref = EMPTY_TREE_SHA
        branch = ""
        try:
            branch = _git_stdout(abs_workdir, ["symbolic-ref", "--short", "HEAD"], env=_git_env(abs_workdir))
        except SnapshotError:
            branch = ""  # detached HEAD — leave blank
        result["branch"] = branch

        try:
            index_rel = _git_stdout(abs_workdir, ["rev-parse", "--git-path", "index"], env=_git_env(abs_workdir))
            index_path = _resolve_path(abs_workdir, index_rel)
        except SnapshotError:
            index_path = os.path.join(git_dir, "index")

        fd, tmp_index = tempfile.mkstemp(prefix="save-dirty-workdir-index-", suffix=".idx")
        os.close(fd)
        if os.path.isfile(index_path):
            shutil.copy2(index_path, tmp_index)
        else:
            # Real index absent (e.g. fresh/unborn repo): drop the empty temp
            # index file and let git create a fresh one at that path instead
            # of choking on a 0-byte index.
            os.unlink(tmp_index)

        # Resolve the true object store (correct for worktrees, where objects
        # live in the main repo's .git), falling back to <git_dir>/objects.
        try:
            real_objects = _resolve_path(
                abs_workdir,
                _git_stdout(abs_workdir, ["rev-parse", "--git-path", "objects"], env=_git_env(abs_workdir)),
            )
        except SnapshotError:
            real_objects = os.path.join(git_dir, "objects")
        env_idx = _git_env(
            abs_workdir,
            index_file=tmp_index,
            object_dir=objdir,
            alt_object_dir=real_objects if os.path.isdir(real_objects) else None,
            config_overrides=driver_overrides,
        )

        add_args: list[str] = ["add", "-A", "--", "."]
        for artifact in COLLECTOR_ARTIFACTS:
            add_args.append(f":(exclude){artifact}")
        proc = subprocess.run(
            _git_cmd(abs_workdir, *add_args),
            cwd=abs_workdir,
            capture_output=True,
            text=True,
            env=env_idx,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip().splitlines()
            raise SnapshotError(
                detail[0] if detail else f"git add -A failed (exit {proc.returncode})"
            )

        # Stream the patch to a temp file; never write an over-cap patch.
        patch_tmp_dir = out_dir_abs
        fd, tmp_patch = tempfile.mkstemp(prefix=".wip.patch.", suffix=".tmp", dir=patch_tmp_dir)
        os.close(fd)
        with open(tmp_patch, "wb") as patch_fp:
            proc = subprocess.run(
                _git_cmd(abs_workdir, "diff", "--cached", "--binary", "--no-ext-diff", "--no-textconv", base_ref),
                cwd=abs_workdir,
                stdout=patch_fp,
                stderr=subprocess.PIPE,
                env=env_idx,
            )
        patch_bytes = os.path.getsize(tmp_patch)
        if proc.returncode != 0 and patch_bytes == 0:
            detail = (proc.stderr or b"").decode("utf-8", "replace").strip().splitlines()
            raise SnapshotError(
                detail[0] if detail else f"git diff --cached failed (exit {proc.returncode})"
            )

        porcelain_proc = subprocess.run(
            _git_cmd(abs_workdir, "-c", "core.quotePath=false", "status", "--porcelain", "--", ".", *(
                f":(exclude){artifact}" for artifact in COLLECTOR_ARTIFACTS
            )),
            cwd=abs_workdir,
            capture_output=True,
            text=False,
            env=env_idx,
        )
        if porcelain_proc.returncode == 0:
            status_text = porcelain_proc.stdout.decode("utf-8", "replace")
            result["porcelain"] = [ln for ln in status_text.splitlines() if ln.strip()]
            result["files"] = _porcelain_paths(result["porcelain"])

        stat_proc = _git(abs_workdir, ["diff", "--cached", "--stat", "--no-ext-diff", "--no-textconv", base_ref], env=env_idx, text=True)
        if stat_proc.returncode == 0:
            result["diff_stat"] = stat_proc.stdout.strip()

        result["patch_bytes"] = patch_bytes
        if patch_bytes == 0:
            result["status"] = "clean"
            result["warning"] = ""
            result["files"] = []
            result["porcelain"] = []
        elif patch_bytes > max_patch_bytes:
            result["status"] = "cap_exceeded"
            result["cap_exceeded"] = True
            result["error"] = (
                f"patch ({patch_bytes} bytes) exceeds max-patch-bytes cap "
                f"({max_patch_bytes} bytes)"
            )
            result["warning"] = (
                f"snapshot skipped: wip.patch would exceed the {max_patch_bytes}-byte cap "
                f"({patch_bytes} bytes); see manifest.json for details"
            )
        else:
            # Redact known credential patterns before the patch is written; a
            # redaction failure discards the snapshot (fail-open: warn + no
            # patch) so credentials are never uploaded to artifact storage.
            try:
                with open(tmp_patch, "rb") as fh:
                    patch_data = fh.read()
                redacted, kinds = redact_patch_bytes(patch_data)
                if kinds:
                    with open(tmp_patch, "wb") as fh:
                        fh.write(redacted)
                    result["redacted_kinds"] = kinds
                    # Manifest/notice sizes must match the on-disk artifact:
                    # redaction can shrink it below the pre-redaction size.
                    result["patch_bytes"] = len(redacted)
                    result["redacted_non_addition_lines"] = (
                        _redaction_touched_non_addition(patch_data, _configured_tokens())
                    )
            except Exception as exc:  # noqa: BLE001 - fail-open, never block on redaction
                raise SnapshotError(f"credential redaction failed; snapshot discarded: {exc}")
            result["status"] = "ok"
            result["has_changes"] = True
            patch_path = os.path.join(out_dir_abs, WIP_PATCH_NAME)
            os.replace(tmp_patch, patch_path)
            try:
                os.chmod(patch_path, 0o644)
            except OSError:
                pass
            tmp_patch = None  # moved
            result["patch_path"] = patch_path
    except (SnapshotError, OSError, subprocess.SubprocessError, UnicodeDecodeError) as exc:
        result["status"] = "error"
        result["error"] = str(exc).strip() or exc.__class__.__name__
        result["warning"] = f"dirty-workdir snapshot failed: {result['error']}"
    finally:
        for tmp_path in (tmp_index, tmp_patch):
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
        if objdir and os.path.isdir(objdir):
            try:
                shutil.rmtree(objdir)
            except OSError:
                pass

    if not result["patch_path"]:
        # The run did not write a patch; drop a stale wip.patch left by an
        # earlier run so consumers never apply outdated content.
        _remove_stale_patch(out_dir_abs)

    try:
        _write_manifest(result, out_dir_abs)
    except OSError as exc:
        result["error"] = f"could not write manifest: {exc}"
        result["warning"] = result["warning"] or result["error"]
        result["manifest_path"] = ""
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Snapshot the dirty workdir as a git apply patch + sibling manifest (fail-open)."
    )
    parser.add_argument(
        "--workdir",
        default=None,
        help="Workdir to snapshot (default: $WORKDIR, then $GITHUB_WORKSPACE).",
    )
    parser.add_argument(
        "--out-dir",
        default=None,
        help="Directory to write wip.patch + manifest.json into "
        "(default: $OUT_DIR, then $RUNNER_TEMP/agent-dirty-workdir).",
    )
    parser.add_argument(
        "--max-patch-bytes",
        type=int,
        default=None,
        help=f"Maximum wip.patch size in bytes (default: {DEFAULT_MAX_PATCH_BYTES}, 5 MiB).",
    )
    args = parser.parse_args(argv)

    workdir = args.workdir or os.environ.get("WORKDIR") or os.environ.get("GITHUB_WORKSPACE") or ""
    out_dir = args.out_dir or os.environ.get("OUT_DIR") or _default_out_dir()

    max_bytes = args.max_patch_bytes
    env_max = (os.environ.get("MAX_PATCH_BYTES") or "").strip()
    if max_bytes is None:
        if env_max:
            try:
                max_bytes = int(env_max)
            except ValueError:
                max_bytes = DEFAULT_MAX_PATCH_BYTES
                print(
                    f"::warning::could not parse MAX_PATCH_BYTES={env_max!r}; "
                    f"using default {DEFAULT_MAX_PATCH_BYTES}"
                )
        else:
            max_bytes = DEFAULT_MAX_PATCH_BYTES

    result = snapshot(workdir, out_dir, max_bytes)

    used_output = {
        "patch_path": result["patch_path"],
        "manifest_path": result["manifest_path"],
        "has_changes": "true" if result["has_changes"] else "false",
    }
    try:
        write_github_output(used_output)
    except OSError as exc:
        print(f"::warning::could not write outputs to GITHUB_OUTPUT: {exc}")

    try:
        _append_summary(result)
    except OSError as exc:
        print(f"::warning::could not append step summary: {exc}")

    if result["status"] == "ok":
        print(
            f"::notice::captured dirty workdir "
            f"({result['patch_bytes']} bytes, {len(result['files'])} file(s)) -> {result['patch_path']}"
        )
        if result.get("redacted_kinds"):
            print(
                "::warning::wip.patch contained credential pattern(s) that were redacted "
                f"before upload: {', '.join(result['redacted_kinds'])} (values withheld)"
            )
            if result.get("redacted_non_addition_lines"):
                print(
                    "::warning::redaction also rewrote context/removed lines of wip.patch; "
                    "a clean `git apply` may fail — recover with `git apply --reject` or by hand"
                )
    elif result["status"] == "clean":
        print("::notice::no changes detected in the workdir; no patch written")
    elif result["status"] == "cap_exceeded":
        print(f"::warning::{result['warning']}")
    else:
        print(f"::warning::{result['warning']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
