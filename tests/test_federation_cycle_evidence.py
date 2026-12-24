from __future__ import annotations

import sqlite3

from omega.federation_cycle_evidence import evaluate_federation_cycle_evidence


def _ledger(path):
    with sqlite3.connect(path) as db:
        db.executescript("""
            CREATE TABLE admissions (
                peer_id TEXT PRIMARY KEY, expires_at INTEGER NOT NULL, status TEXT NOT NULL
            );
            CREATE TABLE admission_receipts (
                peer_id TEXT NOT NULL, nonce TEXT NOT NULL, receipt_json TEXT NOT NULL,
                PRIMARY KEY(peer_id, nonce)
            );
            CREATE TABLE received_messages (
                sender_peer_id TEXT NOT NULL, message_id TEXT NOT NULL,
                sequence INTEGER NOT NULL, nonce TEXT NOT NULL, received_at INTEGER NOT NULL,
                PRIMARY KEY(sender_peer_id, message_id)
            );
        """)
        db.execute("INSERT INTO admissions VALUES ('peer-independent-000000000000', 5000, 'ADMITTED_SCOPED')")
        db.execute("INSERT INTO admission_receipts VALUES ('peer-independent-000000000000', 'n1', '{}')")
        db.execute(
            "INSERT INTO received_messages VALUES (?, ?, ?, ?, ?)",
            ("peer-independent-000000000000", "message-1", 1, "nonce-1", 1000),
        )


def test_cycle_gate_requires_repeat_connection_consent_replica_and_recovery(tmp_path):
    ledger, replicas = tmp_path / "ledger.sqlite3", tmp_path / "replicas.sqlite3"
    _ledger(ledger)
    journal = tmp_path / "journal.sqlite3"
    with sqlite3.connect(replicas) as db:
        db.execute("CREATE TABLE replica_receipts (peer_id TEXT NOT NULL)")
        db.execute("INSERT INTO replica_receipts VALUES ('replica-independent-000000000000')")
    with sqlite3.connect(journal) as db:
        db.execute("""CREATE TABLE replication_signed_receipts (
            event_id TEXT PRIMARY KEY, peer_id TEXT NOT NULL, receipt_json TEXT NOT NULL,
            receipt_sha256 TEXT NOT NULL, received_at REAL NOT NULL
        )""")
        db.execute(
            "INSERT INTO replication_signed_receipts VALUES (?, ?, ?, ?, ?)",
            ("event-1", "peer-independent-000000000000", '{"signature":"verified"}', "a" * 64, 1000),
        )
    first = evaluate_federation_cycle_evidence(
        ledger_path=ledger, replication_db_path=replicas,
        replication_journal_db_path=journal,
        connected_peer_ids=["peer-independent-000000000000"], cycle_timestamp=1000,
    )
    second = evaluate_federation_cycle_evidence(
        ledger_path=ledger, replication_db_path=replicas,
        replication_journal_db_path=journal,
        connected_peer_ids=["peer-independent-000000000000"], cycle_timestamp=1100,
    )
    assert first["gates"]["persistent_connections"]["status"] == "BLOCKED"
    assert second["gates"]["persistent_connections"]["status"] == "PASS"
    assert second["gates"]["signed_bilateral_consent"]["status"] == "PASS"
    assert second["gates"]["signed_inbound_application_messages"]["status"] == "PASS"
    assert second["gates"]["signed_inbound_application_messages"]["verified_messages_in_window"] == 1
    assert second["gates"]["reciprocal_signed_replication"]["status"] == "PASS"
    assert second["gates"]["reciprocal_signed_replication"]["peers_with_remote_signed_receipt_and_inbound_message"] == 1
    assert second["gates"]["remote_replication"]["status"] == "PASS"
    assert second["gates"]["independent_recovery"]["status"] == "BLOCKED"
    assert second["status"] == "BLOCKED"
    assert second["production_gate"] is False


def test_discovery_or_empty_ledgers_never_pass_any_sovereign_gate(tmp_path):
    result = evaluate_federation_cycle_evidence(
        ledger_path=tmp_path / "missing.sqlite3", replication_db_path=None,
        connected_peer_ids=["discovered-only-peer"], cycle_timestamp=1000,
    )
    assert result["status"] == "BLOCKED"
    assert result["bilaterally_admitted_peers"] == 0
    assert result["active_transport_connections"] == 1
    assert result["production_gate"] is False



def test_active_admitted_peer_without_signed_message_does_not_pass_message_gate(tmp_path):
    ledger = tmp_path / "ledger.sqlite3"
    _ledger(ledger)
    with sqlite3.connect(ledger) as db:
        db.execute("DELETE FROM received_messages")
    result = evaluate_federation_cycle_evidence(
        ledger_path=ledger, replication_db_path=None,
        connected_peer_ids=["peer-independent-000000000000"], cycle_timestamp=1000,
    )
    assert result["gates"]["signed_inbound_application_messages"]["status"] == "BLOCKED"
    assert result["gates"]["signed_inbound_application_messages"]["verified_messages_in_window"] == 0
    assert result["gates"]["reciprocal_signed_replication"]["status"] == "BLOCKED"
    assert result["production_gate"] is False



def test_inbound_message_without_persisted_remote_signed_ack_is_not_reciprocal(tmp_path):
    ledger, replication = tmp_path / "ledger.sqlite3", tmp_path / "replication.sqlite3"
    _ledger(ledger)
    with sqlite3.connect(replication) as db:
        db.execute("""CREATE TABLE replication_signed_receipts (
            event_id TEXT PRIMARY KEY, peer_id TEXT NOT NULL, receipt_json TEXT NOT NULL,
            receipt_sha256 TEXT NOT NULL, received_at REAL NOT NULL
        )""")
    result = evaluate_federation_cycle_evidence(
        ledger_path=ledger, replication_db_path=None,
        replication_journal_db_path=replication,
        connected_peer_ids=["peer-independent-000000000000"], cycle_timestamp=1100,
    )
    assert result["gates"]["signed_inbound_application_messages"]["status"] == "PASS"
    assert result["gates"]["reciprocal_signed_replication"]["status"] == "BLOCKED"
    assert result["production_gate"] is False
