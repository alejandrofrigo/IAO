from __future__ import annotations

import json
import os
import unittest
from unittest.mock import patch

from scripts.iaogpt_api_review import request_review


class ApiReviewTests(unittest.TestCase):
    def test_missing_credentials_are_blocked(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "BLOCKED_API_CONFIGURATION_MISSING"):
                request_review("diff", "")

    def test_review_requires_valid_json_schema(self) -> None:
        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self):
                return json.dumps({"choices": [{"message": {"content": json.dumps({
                    "verdict": "APPROVE", "summary": "Looks good", "findings": []
                })}}]}).encode()
        with patch.dict(os.environ, {
            "IAOGPT_REVIEW_API_URL": "https://example.invalid/v1/chat/completions",
            "IAOGPT_REVIEW_API_KEY": "test-key",
            "IAOGPT_REVIEW_MODEL": "review-model",
        }), patch("urllib.request.urlopen", return_value=Response()):
            result = request_review("diff", "")
        self.assertEqual(result["verdict"], "APPROVE")

    def test_approval_with_findings_is_rejected(self) -> None:
        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self):
                return json.dumps({"choices": [{"message": {"content": json.dumps({
                    "verdict": "APPROVE", "summary": "Issue", "findings": [{
                        "severity": "high", "file": "x.py", "issue": "Unsafe"
                    }]
                })}}]}).encode()
        with patch.dict(os.environ, {
            "IAOGPT_REVIEW_API_URL": "https://example.invalid/v1/chat/completions",
            "IAOGPT_REVIEW_API_KEY": "test-key",
            "IAOGPT_REVIEW_MODEL": "review-model",
        }), patch("urllib.request.urlopen", return_value=Response()):
            with self.assertRaisesRegex(RuntimeError, "INCONSISTENT_VERDICT"):
                request_review("diff", "")


if __name__ == "__main__":
    unittest.main()
