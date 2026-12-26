from __future__ import annotations

import unittest

from omega.autonomous_change_decision import evaluate


def fixtures(path="docs/guide.md", status="modified"):
    event = {
        "repository": {"full_name": "alejandrofrigo/IAO"},
        "pull_request": {
            "number": 400,
            "head": {"sha": "a" * 40},
            "base": {"ref": "main"},
        },
    }
    comparison = {
        "status": "ahead",
        "commits": [{"sha": "a" * 40}],
        "files": [{"filename": path, "status": status}],
    }
    return event, comparison


class AutonomousChangeDecisionTests(unittest.TestCase):
    def decide(self, path="docs/guide.md", status="modified"):
        event, comparison = fixtures(path, status)
        return evaluate(
            event, comparison, repository="alejandrofrigo/IAO",
            pr_number="400", expected_sha="a" * 40, base_ref="main",
        )

    def test_bounded_change_is_decided_without_human_review(self):
        result = self.decide()
        self.assertEqual(result["decision"], "IAOGPT_AUTONOMOUS_APPROVED_FOR_TECHNICAL_GATES")
        self.assertFalse(result["human_review_required_for_routine_bounded_changes"])
        self.assertTrue(result["technical_ci_required"])
        self.assertFalse(result["github_merge_authorized"])

    def test_workflow_and_security_changes_require_federated_quorum(self):
        for path in (".github/workflows/ci.yml", "omega/security/policy.py", "deploy/node.yml"):
            with self.subTest(path=path):
                self.assertEqual(
                    self.decide(path)["decision"],
                    "IAOGPT_REQUIRE_FEDERATED_AUTHORIZATION",
                )

    def test_removal_requires_expanded_authorization(self):
        result = self.decide("docs/old.md", "removed")
        self.assertEqual(result["decision"], "IAOGPT_REQUIRE_FEDERATED_AUTHORIZATION")
        self.assertEqual(result["evaluation"], "BLOCKED")

    def test_event_or_comparison_mismatch_blocks(self):
        event, comparison = fixtures()
        comparison["commits"][-1]["sha"] = "b" * 40
        result = evaluate(
            event, comparison, repository="alejandrofrigo/IAO",
            pr_number="400", expected_sha="a" * 40, base_ref="main",
        )
        self.assertEqual(result["decision"], "IAOGPT_DECISION_BLOCKED")
        self.assertIn("COMPARISON_HEAD_SHA_MISMATCH", result["reasons"])

    def test_path_traversal_blocks(self):
        result = self.decide("../.github/workflows/evil.yml")
        self.assertEqual(result["decision"], "IAOGPT_DECISION_BLOCKED")
        self.assertIn("UNSAFE_OR_INVALID_CHANGED_PATH", result["reasons"])

    def test_no_fabricated_github_or_production_authority(self):
        result = self.decide()
        self.assertEqual(result["github_review_approval"], "NOT_SUBMITTED")
        self.assertFalse(result["production_activation_authorized"])


if __name__ == "__main__":
    unittest.main()
