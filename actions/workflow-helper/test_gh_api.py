#!/usr/bin/env python3
"""Unit tests for the workflow-helper gh_api helpers."""

from __future__ import annotations

import io
import json
import os
import sys
import unittest
import urllib.request
from typing import Any, Callable
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import gh_api


class FakeResponse:
    def __init__(self, raw: bytes = b"") -> None:
        self.raw = raw

    def read(self) -> bytes:
        return self.raw

    def __enter__(self) -> "FakeResponse":
        return self

    def __exit__(self, *args: Any) -> bool:
        return False


def capture(recorded: list[dict[str, Any]], response_raw: bytes = b"{}") -> Callable[..., FakeResponse]:
    def fake_urlopen(req: urllib.request.Request, timeout: float | None = None) -> FakeResponse:
        recorded.append({
            "method": req.get_method(),
            "url": req.full_url,
            "body": req.data,
            "headers": dict(req.header_items()),
        })
        return FakeResponse(response_raw)
    return fake_urlopen


class TestGhRequestMethod(unittest.TestCase):
    def test_default_get_when_no_data(self) -> None:
        recorded = []
        with patch.object(urllib.request, "urlopen", side_effect=capture(recorded, b"{}")):
            result = gh_api.gh_request("https://api.github.com/x", "tok")
        self.assertEqual(recorded[0]["method"], "GET")
        self.assertIsNone(recorded[0]["body"])
        self.assertEqual(result, {})

    def test_post_when_data_provided(self) -> None:
        recorded = []
        with patch.object(urllib.request, "urlopen", side_effect=capture(recorded, b'{"ok": true}')):
            result = gh_api.gh_request("https://api.github.com/x", "tok", data={"a": 1})
        self.assertEqual(recorded[0]["method"], "POST")
        self.assertEqual(json.loads(recorded[0]["body"]), {"a": 1})
        self.assertEqual(result, {"ok": True})

    def test_method_override_is_used(self) -> None:
        recorded = []
        with patch.object(urllib.request, "urlopen", side_effect=capture(recorded, b"")):
            gh_api.gh_request("https://api.github.com/x", "tok", data={"body": "hi"}, method="PATCH")
        self.assertEqual(recorded[0]["method"], "PATCH")
        self.assertEqual(json.loads(recorded[0]["body"]), {"body": "hi"})

    def test_delete_without_body(self) -> None:
        recorded = []
        with patch.object(urllib.request, "urlopen", side_effect=capture(recorded, b"")):
            result = gh_api.gh_request("https://api.github.com/x/labels/needs%20review", "tok", method="DELETE")
        self.assertEqual(recorded[0]["method"], "DELETE")
        self.assertIsNone(recorded[0]["body"])
        self.assertEqual(result, {})

    def test_empty_body_returns_empty_dict(self) -> None:
        recorded = []
        with patch.object(urllib.request, "urlopen", side_effect=capture(recorded, b"  \n  ")):
            result = gh_api.gh_request("https://api.github.com/x", "tok", method="DELETE")
        self.assertEqual(result, {})

    def test_client_request_supports_method(self) -> None:
        recorded = []
        with patch.object(urllib.request, "urlopen", side_effect=capture(recorded, b"{}")):
            client = gh_api.GhClient("tok")
            client.request("https://api.github.com/x", data={"body": "hi"}, method="PATCH")
        self.assertEqual(recorded[0]["method"], "PATCH")


if __name__ == "__main__":
    unittest.main()
