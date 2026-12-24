import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from omega.federated_memory_sync import (
    MEMORY_CAPABILITY, MEMORY_EVENT_KIND, build_federation_mesh_cycle,
    consume_memory_events, queue_memory_events,
)
from omega.federation_replication import ReplicationJournal
from omega.sovereign_peer_cycle import identity


class _Ledger:
    def __init__(self, node_id="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"):
        self.node_id = node_id

    def require_admitted(self, peer_id, capability):
        assert capability == MEMORY_CAPABILITY
        return {"peer_id": peer_id, "node_id": self.node_id, "public_key": "pinned"}


class FederatedMemorySyncTests(unittest.IsolatedAsyncioTestCase):
    async def test_queue_requires_both_local_opt_ins(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            result = await queue_memory_events(
                root / "brain.sqlite", host=None, local_peer_id="local-peer",
                local_node_id="local-node", signing_key=Ed25519PrivateKey.generate(),
                journal=None, peer_ledger=_Ledger(), peers={}, consent=True, enabled=False,
            )
            self.assertEqual(result["status"], "DISABLED")
            self.assertEqual(result["events_queued"], 0)

    async def test_memory_event_is_encrypted_queued_and_consumed_only_from_admitted_origin(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            brain_path = root / "brain.sqlite"
            journal = ReplicationJournal(root / "replication.sqlite")
            key = Ed25519PrivateKey.generate()
            with sqlite3.connect(brain_path) as db:
                db.execute("""CREATE TABLE brain_events (
                    event_id TEXT PRIMARY KEY, event_type TEXT NOT NULL,
                    subject_id TEXT NOT NULL, payload_json TEXT NOT NULL,
                    created_at REAL NOT NULL)""")
                db.execute("INSERT INTO brain_events VALUES(?,?,?,?,?)",
                           ("source-event-1", "OBSERVATION_RECORDED", "claim-1",
                            json.dumps({"evidence_id": "e1"}), 100.0))
            recipient_encryption_key = X25519PrivateKey.generate()
            fetch_key = AsyncMock(return_value=recipient_encryption_key.public_key().public_bytes_raw().hex())
            result = await queue_memory_events(
                brain_path, host=object(), local_peer_id="local-peer",
                local_node_id=identity(key)[0], signing_key=key, journal=journal,
                peer_ledger=_Ledger(), peers={"remote-peer": object()},
                consent=True, enabled=True, fetch_key=fetch_key,
            )
            self.assertEqual(result["events_queued"], 1)
            self.assertEqual(journal.pending_count("remote-peer"), 1)
            second = await queue_memory_events(
                brain_path, host=object(), local_peer_id="local-peer",
                local_node_id=identity(key)[0], signing_key=key, journal=journal,
                peer_ledger=_Ledger(), peers={"remote-peer": object()},
                consent=True, enabled=True, fetch_key=fetch_key,
            )
            self.assertEqual(second["events_queued"], 0)
            event_payload = {
                "schema": "IAOGPT_FEDERATED_MEMORY_EVENT_V1",
                "kind": MEMORY_EVENT_KIND, "origin_node_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "origin_peer_id": "remote-peer",
                "event": {"event_id": "source-event-remote",
                          "event_type": "OBSERVATION_RECORDED",
                          "subject_id": "claim-remote",
                          "payload": {"evidence_id": "remote-evidence"},
                          "created_at": 101.0},
            }
            import hashlib
            from omega.federated_memory_sync import _canonical
            event_payload["event_digest"] = hashlib.sha256(_canonical(event_payload)).hexdigest()
            plaintext = json.dumps({"event_id": "remote-envelope-event",
                                    "payload": event_payload},
                                   sort_keys=True, separators=(",", ":")).encode()
            journal.record_inbound("remote-peer", "remote-envelope-event",
                                   b'{"protocol":"iao-federation-e2e"}',
                                   plaintext_payload=plaintext)
            consumed = consume_memory_events(
                journal.path, brain_path, peer_ledger=_Ledger("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
                local_peer_id="local-peer", now=200.0,
            )
            self.assertEqual(consumed["received"], 1)
            with sqlite3.connect(brain_path) as db:
                count = db.execute("SELECT COUNT(*) FROM federated_memory_events").fetchone()[0]
            self.assertEqual(count, 1)

    def test_memory_sync_requires_same_peer_in_both_directions(self):
        from omega.federated_memory_sync import _ensure_memory_tables, memory_sync_status
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            brain_path = root / "brain.sqlite"
            _ensure_memory_tables(brain_path)
            with sqlite3.connect(brain_path) as db:
                db.execute(
                    "INSERT INTO federated_memory_exports VALUES(?,?,?,?)",
                    ("peer-a", "local-event", "envelope-a", 1.0),
                )
                db.execute(
                    """INSERT INTO federated_memory_events
                       VALUES(?,?,?,?,?,?,?,?,?)""",
                    ("remote-node", "peer-a", "remote-event", "OBSERVATION_RECORDED",
                     "claim", "{}", 1.0, 2.0, "a" * 64),
                )
            status = memory_sync_status(brain_path)
            self.assertEqual(status["bidirectional_peers"], 1)

    def test_all_six_stages_can_pass_without_false_worldwide_claim(self):
        names = (
            "persistent_connections", "signed_bilateral_consent",
            "signed_inbound_application_messages", "remote_replication",
            "reciprocal_signed_replication", "independent_recovery",
        )
        report = {
            "cycle_evidence_gate": {
                "gates": {name: {"status": "PASS", "verified_peers": 2} for name in names}
            },
            "federated_memory_sync": {"enabled": True, "totals": {"bidirectional_peers": 1}},
        }
        result = build_federation_mesh_cycle(report)
        self.assertTrue(result["production_gate"])
        self.assertEqual(result["status"], "VERIFIED_LOCAL_MESH")
        self.assertFalse(result["worldwide_permanent_federation_verified"])

    def test_memory_sync_gate_stays_blocked_when_local_opt_in_is_off(self):
        names = (
            "persistent_connections", "signed_bilateral_consent",
            "signed_inbound_application_messages", "remote_replication",
            "reciprocal_signed_replication", "independent_recovery",
        )
        report = {
            "cycle_evidence_gate": {
                "gates": {name: {"status": "PASS", "verified_peers": 2} for name in names}
            },
            "federated_memory_sync": {"enabled": False, "totals": {"bidirectional_peers": 1}},
        }
        result = build_federation_mesh_cycle(report)
        self.assertFalse(result["production_gate"])
        self.assertEqual(
            result["stages"]["federated_memory_sync"]["status"],
            "WAITING_FOR_BIDIRECTIONAL_MEMORY_EVENTS",
        )

    def test_mesh_gate_never_claims_worldwide_permanence(self):
        result = build_federation_mesh_cycle({})
        self.assertFalse(result["production_gate"])
        self.assertFalse(result["worldwide_permanent_federation_verified"])
        self.assertEqual(result["status"], "INCOMPLETE_EVIDENCE")


if __name__ == "__main__":
    unittest.main()
