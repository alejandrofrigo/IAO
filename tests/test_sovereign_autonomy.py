"""Tests for signed replication, distributed memory, improvement and expansion gates."""
import json
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.sovereign_autonomy import SovereignAutonomy, SovereignAutonomyError
from omega.sovereign_digital_brain import SovereignDigitalBrain
from omega.sovereign_epistemic_engine import SovereignEpistemicEngine


class SovereignAutonomyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.key_a = Ed25519PrivateKey.generate()
        self.key_b = Ed25519PrivateKey.generate()
        self.public_a = self.key_a.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        self.public_b = self.key_b.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        self.epistemic_a = SovereignEpistemicEngine(self.root / "a-evidence.sqlite3")
        self.epistemic_b = SovereignEpistemicEngine(self.root / "b-evidence.sqlite3")
        self.brain_a = SovereignDigitalBrain(self.root / "a-brain.sqlite3", self.epistemic_a)
        self.brain_b = SovereignDigitalBrain(self.root / "b-brain.sqlite3", self.epistemic_b)
        self.auto_a = SovereignAutonomy(
            self.brain_a, self.root / "a-state", node_id="node-a-0001",
            private_key=self.key_a, trusted_peer_keys={"node-b-0002": self.public_b},
        )
        self.auto_b = SovereignAutonomy(
            self.brain_b, self.root / "b-state", node_id="node-b-0002",
            private_key=self.key_b, trusted_peer_keys={"node-a-0001": self.public_a},
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_signed_replica_bundle_only_stages_to_quarantine(self):
        source = self.root / "source"
        (source / "omega").mkdir(parents=True)
        (source / "omega" / "replica.py").write_text("VALUE = 7\n", encoding="utf-8")
        bundle = self.auto_a.build_replica_bundle(source, ["omega/replica.py"])
        result = self.auto_b.stage_replica_bundle(bundle, self.root / "quarantine")
        self.assertEqual(result["status"], "STAGED_NOT_INSTALLED")
        self.assertEqual(result["execution"], "DENIED")
        staged = self.root / "quarantine" / "node-a-0001" / bundle["manifest_digest"] / "omega" / "replica.py"
        self.assertEqual(staged.read_text(encoding="utf-8"), "VALUE = 7\n")

    def test_replica_bundle_rejects_untrusted_or_tampered_content(self):
        source = self.root / "source"
        (source / "omega").mkdir(parents=True)
        (source / "omega" / "replica.py").write_text("VALUE = 7\n", encoding="utf-8")
        bundle = self.auto_a.build_replica_bundle(source, ["omega/replica.py"])
        bundle["files"]["omega/replica.py"]["content_b64"] = "VkFMVUUgPSA4Cg=="
        with self.assertRaises(SovereignAutonomyError):
            self.auto_b.stage_replica_bundle(bundle, self.root / "quarantine")

    def test_signed_memory_snapshot_merges_append_only_and_deduplicates(self):
        self.brain_a.perceive("Node A observation", {
            "source_id": "source-a", "independence_group": "node-a",
            "kind": "observation", "payload": {"fact": "alpha"},
        })
        snapshot = self.auto_a.export_memory_snapshot()
        first = self.auto_b.import_memory_snapshot(snapshot)
        second = self.auto_b.import_memory_snapshot(snapshot)
        self.assertEqual(first["inserted"], 1)
        self.assertEqual(second["duplicates"], 1)
        self.assertEqual(self.auto_b.status()["replicated_memory_events"], 1)

    def test_memory_snapshot_rejects_signature_tampering(self):
        snapshot = self.auto_a.export_memory_snapshot()
        snapshot["body"]["events"].append({
            "event_id": "tampered", "event_type": "OBSERVATION_RECORDED",
            "subject_id": "fake", "payload_json": "{}", "created_at": 1.0,
        })
        with self.assertRaises(SovereignAutonomyError):
            self.auto_b.import_memory_snapshot(snapshot)

    def test_self_improvement_stays_evidence_linked_and_quarantined(self):
        claim = self.brain_a.perceive("A verifiable improvement gap", {
            "source_id": "source-a", "independence_group": "node-a",
            "kind": "observation", "payload": {"gap": "missing test"},
        })["claim_id"]
        proposal = self.auto_a.propose_self_improvement(
            claim, "Improve replication validation", "Add stricter bundle checks",
            ["tests/test_sovereign_autonomy.py"],
        )
        self.assertEqual(proposal["status"], "QUARANTINED_AWAITING_FEDERATED_QUORUM")
        self.assertEqual(proposal["source_changes"], "NOT_APPLIED")
        self.assertEqual(proposal["execution"], "DENIED")

    def test_expansion_is_explicit_and_does_not_start_background_worker(self):
        class FakeNetwork:
            def __init__(inner, root):
                inner.state_dir = root
                inner.registry_path = root / "registry.json"
            def run_cycle(inner):
                return {"status": "COMPLETED", "discovered": 2}
        import omega.external_network
        original = omega.external_network.build_network
        try:
            omega.external_network.build_network = lambda state_dir: FakeNetwork(self.root / "network")
            result = self.auto_a.discover_and_expand(state_dir=self.root / "network")
        finally:
            omega.external_network.build_network = original
        self.assertFalse(result["background_worker_started"])
        self.assertEqual(result["discovery"]["discovered"], 2)
        self.assertEqual(result["admission"]["status"], "DISCOVERY_ONLY")


if __name__ == "__main__":
    unittest.main()
