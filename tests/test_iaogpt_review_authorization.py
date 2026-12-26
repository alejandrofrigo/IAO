from __future__ import annotations

import os
import unittest
from unittest.mock import patch

from scripts.iaogpt_review_authorization import authorization_record


class AutomaticTechnicalReviewTests(unittest.TestCase):
    def test_review_passes_only_when_all_automated_gates_pass(self) -> None:
        with patch.dict(
            os.environ,
            {
                "IAOGPT_TECHNICAL_CHECKS_PASSED": "true",
                "GITHUB_EVENT_NAME": "pull_request",
            },
            clear=True,
        ):
            record = authorization_record()
        self.assertEqual(record["execution_stage"], "GITHUB_ACTIONS_TRANSITIONAL")
        self.assertEqual(record["authorization"], "AUTOMATIC_CI_EVALUATION_AUTHORIZED")
        self.assertFalse(record["external_technical_reviewer_required_by_this_workflow"])
        self.assertEqual(record["technical_review_verdict"], "AUTOMATED_GATES_PASSED")
        self.assertEqual(record["github_merge_action"], "NOT_REQUESTED_BY_WORKFLOW")
        self.assertFalse(record["decentralized_peer_review_claimed"])
        self.assertIsNone(record["required_external_api_provider"])

    def test_failed_or_missing_gates_never_pass(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            record = authorization_record()
        self.assertEqual(record["technical_review_verdict"], "BLOCKED_CHECKS_NOT_PASSED")
        self.assertEqual(record["github_merge_action"], "NOT_REQUESTED_BY_WORKFLOW")

    def test_read_only_review_never_claims_branch_protection_status(self) -> None:
        record = authorization_record()
        self.assertEqual(
            record["github_review_approval"],
            "NOT_SUBMITTED_AUTOMATED_CI_POLICY_ONLY",
        )
        self.assertEqual(
            record["repository_branch_protection_status"],
            "NOT_VERIFIED_BY_READ_ONLY_WORKFLOW",
        )
        self.assertNotIn("repository_branch_protection_remains_enforced", record)


if __name__ == "__main__":
    unittest.main()
