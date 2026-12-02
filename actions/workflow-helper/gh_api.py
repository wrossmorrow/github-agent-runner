#!/usr/bin/env python3
"""Shared GitHub REST/GraphQL helpers for workflow-helper modules.

Stdlib-only (urllib/json/os). No external dependencies.
"""

from __future__ import annotations

import json
import os
import urllib.request
from typing import Any

DEFAULT_TIMEOUT = 20


def gh_request(url: str, token: str, data: dict | None = None, method: str | None = None) -> Any:
    """Make a GitHub REST/GraphQL JSON request.

    Sets ``X-GitHub-Api-Version: 2022-11-28``, an ``Accept: application/vnd.github+json``
    header, and a 20 second timeout. When ``data`` is provided it is JSON-encoded and
    POSTed with ``Content-Type: application/json`` (used for GraphQL queries);
    otherwise the request is a GET.

    ``method`` overrides the verb (e.g. ``PATCH``/``DELETE``); when ``None`` the
    existing GET/POST default is preserved. An empty response body (e.g. a
    ``204 No Content``) yields ``{}``.
    """
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    body = None
    if data is not None:
        body = json.dumps(data).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if method is None:
        method = "POST" if body is not None else "GET"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=DEFAULT_TIMEOUT) as resp:
        raw = resp.read().decode("utf-8")
        if not raw.strip():
            return {}
        return json.loads(raw)


def gh_paginate(url: str, token: str, page_size: int = 100, max_pages: int | None = None) -> list[Any]:
    """Paginate a REST list endpoint and return the combined items.

    Fetches pages of ``page_size`` (default 100) until a page returns fewer than
    ``page_size`` items or ``max_pages`` pages have been fetched (when provided).
    ``url`` must not already carry ``page``/``per_page`` query parameters; an
    existing query string is preserved as a prefix.
    """
    results = []
    page = 1
    while max_pages is None or page <= max_pages:
        sep = "&" if "?" in url else "?"
        chunk = gh_request(f"{url}{sep}per_page={page_size}&page={page}", token)
        if not isinstance(chunk, list):
            raise TypeError(f"expected a JSON list from {url}, got {type(chunk).__name__}")
        results.extend(chunk)
        if len(chunk) < page_size:
            break
        page += 1
    return results


def write_github_output(values: dict[str, Any], output_path: str | None = None) -> None:
    """Write key/value pairs to $GITHUB_OUTPUT (heredoc-safe).

    ``output_path`` defaults to the ``GITHUB_OUTPUT`` environment variable. If no
    path is available, the call is a no-op. Values containing newlines are written
    as heredoc blocks so multi-line output does not corrupt subsequent assignments.
    """
    path = output_path or os.environ.get("GITHUB_OUTPUT")
    if not path:
        return
    delim = f"AUTOMERGE_EOF_{os.getpid()}"
    with open(path, "a", encoding="utf-8") as fh:
        for key, value in values.items():
            s = str(value)
            if "\n" in s:
                fh.write(f"{key}<<{delim}\n{s}\n{delim}\n")
            else:
                fh.write(f"{key}={s}\n")


def append_step_summary(markdown: str, summary_path: str | None = None) -> None:
    """Append markdown to the GitHub step summary.

    ``summary_path`` defaults to the ``GITHUB_STEP_SUMMARY`` environment variable.
    If no path is available, the call is a no-op.
    """
    path = summary_path or os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(markdown)


class GhClient:
    """Default client: real GitHub REST/GraphQL access via gh_request/gh_paginate.

    Tests may inject a test double exposing the same ``request``/``paginate``
    interface instead of a token.
    """

    def __init__(self, token: str) -> None:
        self.token = token

    def request(self, url: str, data: dict | None = None, method: str | None = None) -> Any:
        return gh_request(url, self.token, data=data, method=method)

    def paginate(self, url: str, page_size: int = 100, max_pages: int | None = None) -> list[Any]:
        return gh_paginate(url, self.token, page_size=page_size, max_pages=max_pages)
