#!/usr/bin/env python3
"""Unit tests for the workflow-helper gh_api helpers."""

import io
import json
import os
import sys
import unittest
import urllib.request
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import gh_api


class FakeResponse:
    def __init__(self, raw=b""):
        self.raw = raw

    def read(self):
        return self.raw

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def capture(recorded, response_raw=b"{}"):
    def fake_urlopen(req, timeout=None):
        recorded.append({
            "method": req.get_method(),
            "url": req.full_url,
            "body": req.data,
            "headers": dict(req.header_items()),
        })
        return FakeResponse(response_raw)
    return fake_urlopen


class TestGhRequestMethod(unittest.TestCase):
    def test_default_get_when_no_data(self):
        recorded = []
        with patch.object(urllib.request, "urlopen", side_effect=capture(recorded, b"{}")):
            result = gh_api.gh_request("https://api.github.com/x", "tok")
        self.assertEqual(recorded[0]["method"], "GET")
        self.assertIsNone(recorded[0]["body"])
        self.assertEqual(result, {})

    def test_post_when_data_provided(self):
        recorded = []
        with patch.object(urllib.request, "urlopen", side_effect=capture(recorded, b'{"ok": true}')):
            result = gh_api.gh_request("https://api.github.com/x", "tok", data={"a": 1})
        self.assertEqual(recorded[0]["method"], "POST")
        self.assertEqual(json.loads(recorded[0]["body"]), {"a": 1})
        self.assertEqual(result, {"ok": True})

    def test_method_override_is_used(self):
        recorded = []
        with patch.object(urllib.request, "urlopen", side_effect=capture(recorded, b"")):
            gh_api.gh_request("https://api.github.com/x", "tok", data={"body": "hi"}, method="PATCH")
        self.assertEqual(recorded[0]["method"], "PATCH")
        self.assertEqual(json.loads(recorded[0]["body"]), {"body": "hi"})

    def test_delete_without_body(self):
        recorded = []
        with patch.object(urllib.request, "urlopen", side_effect=capture(recorded, b"")):
            result = gh_api.gh_request("https://api.github.com/x/labels/needs%20review", "tok", method="DELETE")
        self.assertEqual(recorded[0]["method"], "DELETE")
        self.assertIsNone(recorded[0]["body"])
        self.assertEqual(result, {})

    def test_empty_body_returns_empty_dict(self):
        recorded = []
        with patch.object(urllib.request, "urlopen", side_effect=capture(recorded, b"  \n  ")):
            result = gh_api.gh_request("https://api.github.com/x", "tok", method="DELETE")
        self.assertEqual(result, {})

    def test_client_request_supports_method(self):
        recorded = []
        with patch.object(urllib.request, "urlopen", side_effect=capture(recorded, b"{}")):
            client = gh_api.GhClient("tok")
            client.request("https://api.github.com/x", data={"body": "hi"}, method="PATCH")
        self.assertEqual(recorded[0]["method"], "PATCH")


if __name__ == "__main__":
    unittest.main()
