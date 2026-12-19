from __future__ import annotations

import os
import unittest
from unittest.mock import patch

from scripts.iaogpt_review_authorization import authorization_record


class AutomaticTechnicalReviewTests(unittest.TestCase):
    def test_review_is_approved_only_when_all_gates_are_passed(self) -> None:
        with patch.dict(
            os.environ,
            {
                "IAOGPT_TECHNICAL_CHECKS_PASSED": "true",
                "GITHUB_EVENT_NAME": "pull_request",
            },
            clear=True,
        ):
            record = authorization_record()
        self.assertEqual(record["authorization"], "AUTO_AUTHORIZED")
        self.assertFalse(record["external_reviewer_required"])
        self.assertEqual(
            record["technical_review_verdict"],
            "AUTO_APPROVED_BY_REQUIRED_GATES",
        )
        self.assertEqual(record["github_auto_merge"], "REQUESTED_AFTER_GATES")

    def test_failed_or_missing_gates_never_approve(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            record = authorization_record()
        self.assertEqual(
            record["technical_review_verdict"],
            "BLOCKED_CHECKS_NOT_PASSED",
        )
        self.assertEqual(record["github_auto_merge"], "NOT_REQUESTED")

    def test_github_review_is_not_fabricated_or_protection_bypassed(self) -> None:
        record = authorization_record()
        self.assertEqual(
            record["github_review_approval"],
            "NOT_SUBMITTED_GITHUB_APP_REVIEWER_REQUIRED",
        )
        self.assertTrue(record["branch_protection_and_required_reviews_remain_enforced"])
        self.assertFalse(record["automatic_merge_bypasses_protection"])


if __name__ == "__main__":
    unittest.main()
