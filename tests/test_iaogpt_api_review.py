from __future__ import annotations

import os
import unittest
from unittest.mock import patch

from scripts.iaogpt_review_authorization import authorization_record


class AutomaticReviewAuthorizationTests(unittest.TestCase):
    def test_authorization_is_automatic_without_external_credentials(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            record = authorization_record()
        self.assertEqual(record["authorization"], "AUTO_AUTHORIZED")
        self.assertFalse(record["external_reviewer_required"])
        self.assertEqual(record["code_review_verdict"], "NOT_PERFORMED")

    def test_authorization_does_not_bypass_ci_or_allow_merge(self) -> None:
        record = authorization_record()
        self.assertTrue(record["ci_and_branch_protection_required"])
        self.assertFalse(record["automatic_merge_allowed"])
        self.assertEqual(record["authorization_scope"], "review_workflow_execution_only")


if __name__ == "__main__":
    unittest.main()
