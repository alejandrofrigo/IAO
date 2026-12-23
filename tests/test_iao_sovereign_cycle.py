"""Tests for the evidence-bounded sovereign continuous-cycle bridge."""
import json
import tempfile
import unittest
from pathlib import Path

from tools.iao_sovereign_cycle import SCHEMA, run_cycle


class SovereignContinuousCycleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.discovery = self.root / "discovery.json"
        self.output = self.root / "out"

    def tearDown(self):
        self.temp.cleanup()

    def _write_discovery(self):
        self.discovery.write_text(json.dumps({
            "schema": "IAOGPT_PUBLIC_P2P_DISCOVERY_SMOKE_V1",
            "status": "COMPLETED",
            "discovery_only": True,
            "enrollment_performed": False,
            "application_messages_exchanged": False,
            "connected_bootstrappers": 2,
            "routing_peers_discovered": 4,
            "persisted_new_peers": 0,
            "connection_probe_attempted": 3,
            "authenticated_connections": 1,
            "connection_probe_failures": 2,
            "verified_connections": [],
        }), encoding="utf-8")

    def test_cycle_records_observation_and_quarantines_improvement(self):
        self._write_discovery()
        report = run_cycle(self.discovery, self.output, run_id="123", commit_sha="abc")
        self.assertEqual(report["schema"], SCHEMA)
        self.assertEqual(report["source_evidence"]["status"], "OBSERVED_NOT_ATTESTED")
        self.assertEqual(report["nuclei"]["discovery"]["status"], "OBSERVED_NOT_ADMITTED")
        self.assertEqual(
            report["nuclei"]["self_improvement"]["status"],
            "QUARANTINED_AWAITING_FEDERATED_QUORUM",
        )
        self.assertFalse(report["sovereignty"]["global_mesh_claim"])
        self.assertFalse(report["sovereignty"]["remote_code_executed"])
        self.assertTrue((self.output / "sovereign-cycle-report.json").is_file())

    def test_missing_discovery_is_reported_as_blocked_not_success(self):
        report = run_cycle(self.discovery, self.output)
        self.assertEqual(report["source_evidence"]["status"], "BLOCKED")
        self.assertEqual(report["nuclei"]["discovery"]["status"],
                         "DISCOVERY_EVIDENCE_UNAVAILABLE")
        self.assertFalse(report["sovereignty"]["global_mesh_claim"])

    def test_optional_network_stage_failure_does_not_interrupt_cycle(self):
        from unittest.mock import patch

        self._write_discovery()
        with patch(
            "tools.iao_sovereign_cycle.execute_network_stage",
            side_effect=OSError("temporary peer runtime failure"),
        ):
            report = run_cycle(self.discovery, self.output, run_id="123", commit_sha="abc")
        self.assertEqual(
            report["network_execution"]["status"],
            "BLOCKED_OPTIONAL_STAGE_ERROR",
        )
        self.assertEqual(report["source_evidence"]["status"], "OBSERVED_NOT_ATTESTED")
        self.assertTrue((self.output / "sovereign-cycle-report.json").is_file())

    def test_invalid_discovery_schema_is_rejected(self):
        self.discovery.write_text('{"schema":"wrong"}', encoding="utf-8")
        report = run_cycle(self.discovery, self.output)
        self.assertEqual(report["source_evidence"]["status"], "BLOCKED")
        self.assertEqual(report["source_evidence"]["reason"],
                         "DISCOVERY_REPORT_SCHEMA_INVALID")

    def test_receipt_digest_is_present_and_stable_for_report_content(self):
        self._write_discovery()
        report = run_cycle(self.discovery, self.output, run_id="123", commit_sha="abc")
        self.assertEqual(len(report["receipt_sha256"]), 64)
        saved = json.loads((self.output / "sovereign-cycle-report.json").read_text())
        self.assertEqual(saved["receipt_sha256"], report["receipt_sha256"])


if __name__ == "__main__":
    unittest.main()
