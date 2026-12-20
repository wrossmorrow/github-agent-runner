#!/usr/bin/env python3
"""Parse ``testproof --json`` output for the actions/testproof composite action.

Reads the JSON document from stdin and prints one tab-separated summary line:

- ``verify`` mode: ``result<TAB>reason<TAB>run_url<TAB>issuer`` from the
  ``VerifyResult`` object emitted by ``testproof verify --json`` (present on
  both hit and miss; the reason on a miss distinguishes a clean miss from
  "verification in progress").
- ``pending`` mode: ``<lease count><TAB>run_url of the first lease`` from the
  ``{"pending": [...]}`` document emitted by ``testproof pending --json``.

Unparseable or empty input degrades to empty fields (the shell action then
falls back to its miss/error paths); this script never echoes tokens.
"""

from __future__ import annotations

import json
import sys


def _load() -> dict:
    try:
        data = json.load(sys.stdin)
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def _str(value: object) -> str:
    return value if isinstance(value, str) else ""


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "verify"
    data = _load()
    if mode == "pending":
        leases = data.get("pending")
        if not isinstance(leases, list):
            leases = []
        run_url = ""
        if leases and isinstance(leases[0], dict):
            run_url = _str(leases[0].get("run_url"))
        print("%d\t%s" % (len(leases), run_url))
    else:
        vals = [_str(data.get(key)) for key in ("result", "reason", "run_url", "issuer")]
        print("\t".join(vals))
    return 0


if __name__ == "__main__":
    sys.exit(main())