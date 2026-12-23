"""Tests for the sovereign digital brain kernel."""
import tempfile
import unittest
from pathlib import Path

from omega.sovereign_epistemic_engine import SovereignEpistemicEngine
from omega.sovereign_digital_brain import (
    BrainInputRejected, SovereignDigitalBrain,
)


class SovereignDigitalBrainTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.epistemic = SovereignEpistemicEngine(root / "evidence.sqlite3")
        self.brain = SovereignDigitalBrain(root / "brain.sqlite3", self.epistemic)

    def tearDown(self):
        self.temp.cleanup()

    def claim(self):
        return self.brain.perceive("A testable claim", {
            "source_id": "peer-a", "independence_group": "node-a",
            "kind": "observation", "signature_valid": True,
            "payload": {"observation": "signed test evidence"},
        })["claim_id"]

    def test_perception_uses_node_local_epistemic_ledger(self):
        result = self.brain.perceive("A testable claim", {
            "source_id": "peer-a", "independence_group": "node-a",
            "signature_valid": False, "payload": {"x": 1},
        })
        self.assertEqual(result["assessment"]["status"], "UNVERIFIED_OBSERVATIONS")
        self.assertEqual(self.brain.status()["events"], 1)

    def test_plan_is_quarantined_and_never_executed(self):
        proposal = self.brain.propose(
            self.claim(), "Verify a replica", action="Compare replica digests",
            required_capabilities=["replica.audit"], now=1000.0,
        )
        self.assertEqual(proposal["status"], "QUARANTINED_AWAITING_FEDERATED_QUORUM")
        self.assertEqual(proposal["execution"], "DENIED")
        self.assertEqual(self.brain.status()["execution"], "DISABLED")

    def test_mutating_capabilities_are_rejected(self):
        with self.assertRaises(BrainInputRejected):
            self.brain.propose(
                self.claim(), "Change runtime", action="Deploy code",
                required_capabilities=["remote.execute"],
            )

    def test_unknown_claim_cannot_create_plan(self):
        with self.assertRaises(KeyError):
            self.brain.propose("0" * 64, "Unknown", action="Act")

    def test_brain_state_is_local_and_has_no_network_authority(self):
        status = self.brain.status()
        self.assertEqual(status["network_authority"], "NONE")
        self.assertFalse(status["central_coordinator_required"])
        self.assertEqual(status["memory"], "NODE_LOCAL_APPEND_ONLY_EVENTS")


if __name__ == "__main__":
    unittest.main()
