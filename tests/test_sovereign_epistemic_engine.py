"""Tests for the sovereign epistemic engine."""
import tempfile
import unittest
from pathlib import Path

from omega.sovereign_epistemic_engine import (
    EpistemicInputRejected, SovereignEpistemicEngine,
)


class SovereignEpistemicEngineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.engine = SovereignEpistemicEngine(Path(self.temp.name) / "epistemic.sqlite3")

    def tearDown(self):
        self.temp.cleanup()

    def add(self, statement, source, group, relation="supports", signed=True):
        return self.engine.observe(statement, {
            "source_id": source, "independence_group": group,
            "relation": relation, "kind": "document",
            "signature_valid": signed, "payload": {"source": source},
        }, now=1000.0)

    def test_discovery_without_signature_is_not_corroboration(self):
        result = self.add("The claim", "url:1", "origin:1", signed=False)
        self.assertEqual(result["assessment"]["status"], "UNVERIFIED_OBSERVATIONS")
        self.assertEqual(result["assessment"]["signed_support_groups"], 0)

    def test_one_source_is_not_truth(self):
        result = self.add("The claim", "source:1", "origin:1")
        self.assertEqual(result["assessment"]["status"], "SINGLE_SIGNED_SOURCE")
        self.assertEqual(result["assessment"]["truth_claim"],
                         "NOT_ESTABLISHED_BY_CORROBORATION_ALONE")

    def test_independent_signed_groups_corroborate(self):
        self.add("The claim", "source:1", "origin:1")
        result = self.add("The claim", "source:2", "origin:2")
        self.assertEqual(result["assessment"]["status"], "CORROBORATED")
        self.assertEqual(result["assessment"]["signed_support_groups"], 2)

    def test_same_origin_does_not_inflate_independence(self):
        self.add("The claim", "mirror:1", "origin:1")
        result = self.add("The claim", "mirror:2", "origin:1")
        self.assertEqual(result["assessment"]["status"], "SINGLE_SIGNED_SOURCE")

    def test_contradictory_independent_evidence_is_contested(self):
        self.add("The claim", "source:1", "origin:1")
        result = self.add("The claim", "source:2", "origin:2", relation="refutes")
        self.assertEqual(result["assessment"]["status"], "CONTESTED")

    def test_duplicate_evidence_is_idempotent(self):
        evidence = {"source_id": "source:1", "independence_group": "origin:1",
                    "signature_valid": True, "payload": {"x": 1}}
        first = self.engine.observe("Claim", evidence, now=1000.0)
        second = self.engine.observe("Claim", evidence, now=1000.0)
        self.assertTrue(first["inserted"])
        self.assertFalse(second["inserted"])
        self.assertEqual(self.engine.status()["evidence"], 1)

    def test_correction_preserves_history(self):
        claim = self.add("Original claim", "source:1", "origin:1")
        event = self.engine.record_correction(
            claim["claim_id"], reason="New evidence contradicts prior wording",
            replacement_statement="Corrected claim", now=1001.0)
        self.assertEqual(event["status"], "CORRECTION_APPENDED_NOT_ERASED")
        self.assertEqual(self.engine.status()["corrections"], 1)
        self.assertEqual(self.engine.assess(claim["claim_id"])["statement"],
                         "Original claim")

    def test_unknown_gap_detection(self):
        gaps = self.engine.identify_unknowns(["A missing claim"])
        self.assertEqual(gaps[0]["status"], "UNKNOWN")

    def test_rejects_invalid_relation_and_unbounded_payload(self):
        with self.assertRaises(EpistemicInputRejected):
            self.engine.observe("Claim", {"source_id": "s", "independence_group": "g",
                                          "relation": "trusted"})
        with self.assertRaises(EpistemicInputRejected):
            self.engine.observe("Claim", {"source_id": "s", "independence_group": "g",
                                          "payload": "x" * 70000})


if __name__ == "__main__":
    unittest.main()
