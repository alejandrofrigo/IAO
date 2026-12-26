from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.federation_cycle_evidence import (
    ACK_DOMAIN, ADMISSION_RECEIPT_DOMAIN,
    evaluate_federation_cycle_evidence as _evaluate_federation_cycle_evidence,
)
from omega.edge_replication import create_replica_receipt
from omega.sovereign_peer_cycle import canonical
from omega.independent_source_loss_proof import (
    _libp2p_peer_id_from_ed25519_public_key, create_operator_attestation,
)


def _key(seed):
    return Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)


_FIRST_PEER_KEY = _key(65)
_SECOND_PEER_KEY = _key(66)
_THIRD_PEER_KEY = _key(67)
PEER_ID = _libp2p_peer_id_from_ed25519_public_key(
    _FIRST_PEER_KEY.public_key().public_bytes_raw()
)


def _registry_path(ledger_path):
    return Path(ledger_path).with_name("independent-peers.json")


def _write_registry_record(ledger_path, *, peer_id, node_id, public_key, port):
    path = _registry_path(ledger_path)
    document = {"schema": 1, "peers": {}}
    if path.exists():
        document = json.loads(path.read_text(encoding="utf-8"))
    document["peers"][peer_id] = {
        "peer_id": peer_id,
        "multiaddrs": [f"/ip4/127.0.0.1/tcp/{port}/p2p/{peer_id}"],
        "application_node_id": node_id,
        "application_public_key": public_key,
        "capabilities": ["federation.replication"],
        "consent": True,
        "status": "PROTOCOL_VERIFIED",
        "last_verified_at": 1000,
        "lease_expires_at": 5000,
    }
    path.write_text(json.dumps(document, sort_keys=True), encoding="utf-8")


def evaluate_federation_cycle_evidence(**kwargs):
    kwargs.setdefault(
        "persistent_peer_registry_path",
        _registry_path(kwargs["ledger_path"]),
    )
    return _evaluate_federation_cycle_evidence(**kwargs)


def _signed_admission_receipt(key, *, peer_id, local_peer_id, timestamp, nonce):
    body = {
        "type": "sovereign.admission.receipt",
        "local_peer_id": peer_id,
        "remote_peer_id": local_peer_id,
        "status": "ADMITTED_SCOPED",
        "timestamp": timestamp,
        "nonce": nonce,
    }
    return {
        **body,
        "signature": key.sign(ADMISSION_RECEIPT_DOMAIN + canonical(body)).hex(),
    }


def _ledger(path):
    key = _FIRST_PEER_KEY
    public_key = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    ).hex()
    with sqlite3.connect(path) as db:
        db.executescript("""
            CREATE TABLE admissions (
                peer_id TEXT PRIMARY KEY, node_id TEXT NOT NULL, public_key TEXT NOT NULL,
                offer_digest TEXT NOT NULL, capabilities_json TEXT NOT NULL,
                storage_bytes INTEGER NOT NULL, expires_at INTEGER NOT NULL, status TEXT NOT NULL
            );
            CREATE TABLE admission_receipts (
                peer_id TEXT NOT NULL, local_peer_id TEXT NOT NULL, nonce TEXT NOT NULL,
                receipt_json TEXT NOT NULL, recorded_at INTEGER NOT NULL,
                PRIMARY KEY(peer_id, nonce)
            );
            CREATE TABLE received_messages (
                sender_peer_id TEXT NOT NULL, message_id TEXT NOT NULL,
                sequence INTEGER NOT NULL, nonce TEXT NOT NULL, received_at INTEGER NOT NULL,
                PRIMARY KEY(sender_peer_id, message_id)
            );
        """)
        db.execute(
            "INSERT INTO admissions VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (PEER_ID, hashlib.sha256(bytes.fromhex(public_key)).hexdigest(), public_key, "offer",
             '["federation.replication"]', 0, 5000, "ADMITTED_SCOPED"),
        )
        receipt = _signed_admission_receipt(
            key, peer_id=PEER_ID, local_peer_id="local-node",
            timestamp=1000, nonce="1" * 64,
        )
        db.execute(
            "INSERT INTO admission_receipts VALUES (?, ?, ?, ?, ?)",
            (PEER_ID, "local-node", "1" * 64,
             json.dumps(receipt, sort_keys=True, separators=(",", ":")), 1000),
        )
        db.execute(
            "INSERT INTO received_messages VALUES (?, ?, ?, ?, ?)",
            (PEER_ID, "message-1", 1, "nonce-1", 1000),
        )
    _write_registry_record(
        path, peer_id=PEER_ID,
        node_id=hashlib.sha256(bytes.fromhex(public_key)).hexdigest(),
        public_key=public_key, port=4001,
    )
    return key


def _add_second_peer(path):
    key = _SECOND_PEER_KEY
    peer_id = _libp2p_peer_id_from_ed25519_public_key(key.public_key().public_bytes_raw())
    public_key = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    ).hex()
    node_id = hashlib.sha256(bytes.fromhex(public_key)).hexdigest()
    with sqlite3.connect(path) as db:
        db.execute(
            "INSERT INTO admissions VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (peer_id, node_id, public_key, "offer-2",
             '["federation.replication"]', 0, 5000, "ADMITTED_SCOPED"),
        )
        receipt = _signed_admission_receipt(
            key, peer_id=peer_id, local_peer_id="local-node",
            timestamp=1000, nonce="2" * 64,
        )
        db.execute(
            "INSERT INTO admission_receipts VALUES (?, ?, ?, ?, ?)",
            (peer_id, "local-node", "2" * 64,
             json.dumps(receipt, sort_keys=True, separators=(",", ":")), 1000),
        )
        db.execute(
            "INSERT INTO received_messages VALUES (?, ?, ?, ?, ?)",
            (peer_id, "message-2", 1, "nonce-2", 1000),
        )
    _write_registry_record(
        path, peer_id=peer_id, node_id=node_id,
        public_key=public_key, port=4002,
    )
    return peer_id



def _add_third_peer(path):
    key = _THIRD_PEER_KEY
    peer_id = _libp2p_peer_id_from_ed25519_public_key(key.public_key().public_bytes_raw())
    public_key = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    ).hex()
    node_id = hashlib.sha256(bytes.fromhex(public_key)).hexdigest()
    with sqlite3.connect(path) as db:
        db.execute(
            "INSERT INTO admissions VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (peer_id, node_id, public_key, "offer-3",
             '["federation.replication"]', 0, 5000, "ADMITTED_SCOPED"),
        )
        receipt = _signed_admission_receipt(
            key, peer_id=peer_id, local_peer_id="local-node",
            timestamp=1000, nonce="3" * 64,
        )
        db.execute(
            "INSERT INTO admission_receipts VALUES (?, ?, ?, ?, ?)",
            (peer_id, "local-node", "3" * 64,
             json.dumps(receipt, sort_keys=True, separators=(",", ":")), 1000),
        )
        db.execute(
            "INSERT INTO received_messages VALUES (?, ?, ?, ?, ?)",
            (peer_id, "message-3", 1, "nonce-3", 1000),
        )
    _write_registry_record(
        path, peer_id=peer_id, node_id=node_id,
        public_key=public_key, port=4003,
    )
    return peer_id


def _write_operator_source_loss_proof_inbox(path, second_peer_id):
    binding = {
        "challenge_id": "federation-cycle-test",
        "challenge_nonce": "a" * 64,
        "manifest_id": "b" * 64,
        "shard_sha256": "c" * 64,
        "expected_plaintext_sha256": "d" * 64,
    }
    source = create_operator_attestation(
        "source", peer_key=_FIRST_PEER_KEY, operator_key=_key(71),
        peer_id=PEER_ID, binding=binding, observed_at=1090,
        recovered_plaintext_sha256="d" * 64,
    )
    replica = create_operator_attestation(
        "replica", peer_key=_SECOND_PEER_KEY, operator_key=_key(72),
        peer_id=second_peer_id, binding=binding, observed_at=1080,
    )
    document = {
        "schema": "iaogpt-independent-source-loss-proof",
        "version": 3,
        **binding,
        "source_peer_id": PEER_ID,
        "replica_peer_id": second_peer_id,
        "source_attestation": source,
        "replica_attestation": replica,
        "source_loss_recovery": {
            "source_was_unavailable": True,
            "replica_restarted": True,
            "manifest_and_ciphertext_fetched_from_replica": True,
            "recovered_plaintext_sha256": "d" * 64,
        },
    }
    path.mkdir(parents=True, exist_ok=True)
    (path / "proof.json").write_text(json.dumps(document), encoding="utf-8")
    return path


def _insert_signed_ack(path, key, *, signature_override=None):
    body = {
        "type": "replication.ack",
        "event_id": "event-1",
        "sender_peer_id": PEER_ID,
        "recipient_peer_id": "local-node",
        "envelope_sha256": "b" * 64,
        "received_at": 1000,
        "nonce": "c" * 64,
    }
    receipt = {
        **body,
        "signature": signature_override or key.sign(ACK_DOMAIN + canonical(body)).hex(),
    }
    encoded = json.dumps(receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
    with sqlite3.connect(path) as db:
        db.execute("""CREATE TABLE replication_signed_receipts (
            event_id TEXT PRIMARY KEY, peer_id TEXT NOT NULL, receipt_json TEXT NOT NULL,
            receipt_sha256 TEXT NOT NULL, received_at REAL NOT NULL
        )""")
        db.execute(
            "INSERT INTO replication_signed_receipts VALUES (?, ?, ?, ?, ?)",
            ("event-1", PEER_ID, encoded, digest, 1000),
        )


def _insert_replica_receipt(path, key, *, signature_override=None):
    receipt = create_replica_receipt(
        key, manifest_id="a" * 64, shard_index=0, shard_sha256="b" * 64,
        peer_id=PEER_ID, stored_at=1000,
    )
    if signature_override is not None:
        receipt["signature"] = signature_override
    with sqlite3.connect(path) as db:
        db.execute(
            "CREATE TABLE replica_receipts (peer_id TEXT NOT NULL, receipt_json TEXT NOT NULL)"
        )
        db.execute(
            "INSERT INTO replica_receipts VALUES (?, ?)",
            (PEER_ID, json.dumps(receipt, sort_keys=True, separators=(",", ":"))),
        )


def test_cycle_gate_requires_repeat_connection_consent_replica_and_recovery(tmp_path):
    ledger, replicas = tmp_path / "ledger.sqlite3", tmp_path / "replicas.sqlite3"
    key = _ledger(ledger)
    journal = tmp_path / "journal.sqlite3"
    _insert_replica_receipt(replicas, key)
    _insert_signed_ack(journal, key)
    first = evaluate_federation_cycle_evidence(
        ledger_path=ledger, replication_db_path=replicas,
        replication_journal_db_path=journal,
        connected_peer_ids=[PEER_ID], cycle_timestamp=1000,
    )
    second = evaluate_federation_cycle_evidence(
        ledger_path=ledger, replication_db_path=replicas,
        replication_journal_db_path=journal,
        connected_peer_ids=[PEER_ID], cycle_timestamp=1100,
    )
    assert first["gates"]["persistent_connections"]["status"] == "BLOCKED"
    assert second["gates"]["persistent_connections"]["status"] == "PASS"
    assert second["gates"]["signed_bilateral_consent"]["status"] == "PASS"
    assert second["gates"]["signed_inbound_application_messages"]["status"] == "PASS"
    assert second["gates"]["signed_inbound_application_messages"]["verified_messages_in_window"] == 1
    assert second["gates"]["reciprocal_signed_replication"]["status"] == "PASS"
    assert second["gates"]["reciprocal_signed_replication"]["peers_with_remote_signed_receipt_and_inbound_message"] == 1
    assert second["gates"]["reciprocal_signed_replication"]["verified_remote_signed_receipts_in_window"] == 1
    assert second["gates"]["remote_replication"]["status"] == "PASS"
    assert second["gates"]["independent_recovery"]["status"] == "BLOCKED"
    assert second["status"] == "BLOCKED"
    assert second["production_gate"] is False


def test_cycle_requires_two_distinct_persistent_admitted_peer_identities(tmp_path):
    ledger = tmp_path / "ledger.sqlite3"
    _ledger(ledger)
    second_peer = _add_second_peer(ledger)
    first = evaluate_federation_cycle_evidence(
        ledger_path=ledger, replication_db_path=None,
        connected_peer_ids=[PEER_ID, second_peer], cycle_timestamp=1000,
    )
    second = evaluate_federation_cycle_evidence(
        ledger_path=ledger, replication_db_path=None,
        connected_peer_ids=[PEER_ID, second_peer], cycle_timestamp=1100,
    )
    gate = second["gates"]["distinct_peer_quorum"]
    assert first["gates"]["distinct_peer_quorum"]["status"] == "BLOCKED"
    assert gate["status"] == "PASS"
    assert gate["observed_peers"] == 2
    assert gate["distinct_admitted_node_identities"] == 2
    assert gate["required_minimum"] == 2
    assert set(gate["peer_ids"]) == {PEER_ID, second_peer}
    assert second["distinct_persistent_peer_count"] == 2
    assert second["accredited_independent_peer_count"] == 0
    assert second["accredited_independent_peer_ids"] == []
    assert second["gates"]["independent_operator_control"]["status"] == "NOT_ATTESTED"
    assert second["gates"]["independent_peer_quorum"]["status"] == "BLOCKED"
    assert second["production_gate"] is False


def test_operator_control_gate_requires_dual_signed_keys_bound_to_admitted_peers(tmp_path):
    ledger = tmp_path / "ledger.sqlite3"
    _ledger(ledger)
    second_peer = _add_second_peer(ledger)
    inbox = _write_operator_source_loss_proof_inbox(
        tmp_path / "source-loss-proof-inbox", second_peer,
    )
    first = evaluate_federation_cycle_evidence(
        ledger_path=ledger, replication_db_path=None,
        connected_peer_ids=[PEER_ID, second_peer], cycle_timestamp=1000,
        source_loss_proof_inbox_path=inbox,
    )
    second = evaluate_federation_cycle_evidence(
        ledger_path=ledger, replication_db_path=None,
        connected_peer_ids=[PEER_ID, second_peer], cycle_timestamp=1100,
        source_loss_proof_inbox_path=inbox,
    )
    assert first["gates"]["independent_operator_control"]["status"] == "PASS"
    assert second["gates"]["independent_operator_control"]["status"] == "PASS"
    assert second["gates"]["independent_operator_control"]["verified_operator_control_keys"] == 2
    assert second["gates"]["independent_peer_quorum"]["status"] == "PASS"
    assert second["accredited_independent_peer_count"] == 2
    assert set(second["accredited_independent_peer_ids"]) == {PEER_ID, second_peer}
    assert second["gates"]["independent_recovery"]["status"] == "PASS"
    assert second["production_gate"] is False


def test_operator_control_proof_for_different_peer_key_does_not_accredit(tmp_path):
    ledger = tmp_path / "ledger.sqlite3"
    _ledger(ledger)
    second_peer = _add_second_peer(ledger)
    inbox = _write_operator_source_loss_proof_inbox(
        tmp_path / "source-loss-proof-inbox", second_peer,
    )
    document_path = inbox / "proof.json"
    document = json.loads(document_path.read_text(encoding="utf-8"))
    document["replica_attestation"]["public_key"] = _key(99).public_key().public_bytes_raw().hex()
    document_path.write_text(json.dumps(document), encoding="utf-8")
    result = evaluate_federation_cycle_evidence(
        ledger_path=ledger, replication_db_path=None,
        connected_peer_ids=[PEER_ID, second_peer], cycle_timestamp=1100,
        source_loss_proof_inbox_path=inbox,
    )
    assert result["gates"]["independent_operator_control"]["status"] == "BLOCKED"
    assert result["gates"]["independent_peer_quorum"]["status"] == "BLOCKED"
    assert result["accredited_independent_peer_count"] == 0


def test_operator_control_proof_does_not_accredit_a_different_active_peer_pair(tmp_path):
    ledger = tmp_path / "ledger.sqlite3"
    _ledger(ledger)
    second_peer = _add_second_peer(ledger)
    third_peer = _add_third_peer(ledger)
    inbox = _write_operator_source_loss_proof_inbox(
        tmp_path / "source-loss-proof-inbox", second_peer,
    )
    evaluate_federation_cycle_evidence(
        ledger_path=ledger, replication_db_path=None,
        connected_peer_ids=[second_peer, third_peer], cycle_timestamp=1000,
        source_loss_proof_inbox_path=inbox,
    )
    result = evaluate_federation_cycle_evidence(
        ledger_path=ledger, replication_db_path=None,
        connected_peer_ids=[second_peer, third_peer], cycle_timestamp=1100,
        source_loss_proof_inbox_path=inbox,
    )
    assert result["gates"]["independent_operator_control"]["status"] == "PASS"
    assert result["gates"]["distinct_peer_quorum"]["status"] == "PASS"
    assert result["gates"]["independent_peer_quorum"]["status"] == "BLOCKED"
    assert result["accredited_independent_peer_count"] == 0



def test_one_persistent_peer_is_not_a_federation_quorum(tmp_path):
    ledger = tmp_path / "ledger.sqlite3"
    _ledger(ledger)
    evaluate_federation_cycle_evidence(
        ledger_path=ledger, replication_db_path=None,
        connected_peer_ids=[PEER_ID], cycle_timestamp=1000,
    )
    result = evaluate_federation_cycle_evidence(
        ledger_path=ledger, replication_db_path=None,
        connected_peer_ids=[PEER_ID], cycle_timestamp=1100,
    )
    gate = result["gates"]["independent_peer_quorum"]
    assert gate["status"] == "BLOCKED"
    assert gate["accredited_peers"] == 0
    assert gate["candidate_peers_with_distinct_node_identities"] == 1
    assert result["accredited_independent_peer_count"] == 0
    assert result["gates"]["independent_operator_control"]["status"] == "NOT_ATTESTED"
    assert result["production_gate"] is False


def test_tampered_bilateral_consent_receipt_does_not_accredit_peer(tmp_path):
    ledger = tmp_path / "ledger.sqlite3"
    _ledger(ledger)
    with sqlite3.connect(ledger) as db:
        row = db.execute(
            "SELECT receipt_json FROM admission_receipts WHERE peer_id=?", (PEER_ID,)
        ).fetchone()
        receipt = json.loads(row[0])
        receipt["signature"] = "00" * 64
        db.execute(
            "UPDATE admission_receipts SET receipt_json=? WHERE peer_id=?",
            (json.dumps(receipt, sort_keys=True, separators=(",", ":")), PEER_ID),
        )
    evaluate_federation_cycle_evidence(
        ledger_path=ledger, replication_db_path=None,
        connected_peer_ids=[PEER_ID], cycle_timestamp=1000,
    )
    result = evaluate_federation_cycle_evidence(
        ledger_path=ledger, replication_db_path=None,
        connected_peer_ids=[PEER_ID], cycle_timestamp=1100,
    )
    assert result["bilaterally_admitted_peers"] == 1
    assert result["accredited_independent_peer_count"] == 0
    assert result["gates"]["signed_bilateral_consent"]["status"] == "BLOCKED"
    assert result["gates"]["independent_peer_quorum"]["status"] == "BLOCKED"
    assert result["production_gate"] is False


def test_peer_without_atomic_persistent_registry_record_is_not_accredited(tmp_path):
    ledger = tmp_path / "ledger.sqlite3"
    _ledger(ledger)
    registry = _registry_path(ledger)
    document = json.loads(registry.read_text(encoding="utf-8"))
    document["peers"].pop(PEER_ID)
    registry.write_text(json.dumps(document, sort_keys=True), encoding="utf-8")
    evaluate_federation_cycle_evidence(
        ledger_path=ledger, replication_db_path=None,
        connected_peer_ids=[PEER_ID], cycle_timestamp=1000,
    )
    result = evaluate_federation_cycle_evidence(
        ledger_path=ledger, replication_db_path=None,
        connected_peer_ids=[PEER_ID], cycle_timestamp=1100,
    )
    assert result["persistent_registry_peers"] == 0
    assert result["accredited_independent_peer_count"] == 0
    assert result["gates"]["independent_peer_quorum"]["status"] == "BLOCKED"
    assert result["production_gate"] is False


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
        connected_peer_ids=[PEER_ID], cycle_timestamp=1000,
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
        connected_peer_ids=[PEER_ID], cycle_timestamp=1100,
    )
    assert result["gates"]["signed_inbound_application_messages"]["status"] == "PASS"
    assert result["gates"]["reciprocal_signed_replication"]["status"] == "BLOCKED"
    assert result["production_gate"] is False



def test_tampered_persisted_ack_does_not_pass_reciprocal_gate(tmp_path):
    ledger, journal = tmp_path / "ledger.sqlite3", tmp_path / "journal.sqlite3"
    key = _ledger(ledger)
    _insert_signed_ack(journal, key, signature_override="00" * 64)
    result = evaluate_federation_cycle_evidence(
        ledger_path=ledger, replication_db_path=None,
        replication_journal_db_path=journal,
        connected_peer_ids=[PEER_ID], cycle_timestamp=1100,
    )
    assert result["gates"]["reciprocal_signed_replication"]["status"] == "BLOCKED"
    assert result["gates"]["reciprocal_signed_replication"]["verified_remote_signed_receipts_in_window"] == 0



def test_tampered_or_inactive_replica_receipt_does_not_pass_replication_gate(tmp_path):
    ledger, replicas = tmp_path / "ledger.sqlite3", tmp_path / "replicas.sqlite3"
    key = _ledger(ledger)
    _insert_replica_receipt(replicas, key, signature_override="00" * 64)
    result = evaluate_federation_cycle_evidence(
        ledger_path=ledger, replication_db_path=replicas,
        connected_peer_ids=[PEER_ID], cycle_timestamp=1100,
    )
    assert result["gates"]["remote_replication"]["status"] == "BLOCKED"
    assert result["gates"]["remote_replication"]["verified_signed_replica_receipts"] == 0


def test_replica_receipt_from_non_active_peer_does_not_pass_gate(tmp_path):
    ledger, replicas = tmp_path / "ledger.sqlite3", tmp_path / "replicas.sqlite3"
    key = _ledger(ledger)
    _insert_replica_receipt(replicas, key)
    result = evaluate_federation_cycle_evidence(
        ledger_path=ledger, replication_db_path=replicas,
        connected_peer_ids=[], cycle_timestamp=1100,
    )
    assert result["gates"]["remote_replication"]["status"] == "BLOCKED"
    assert result["gates"]["remote_replication"]["independent_replica_peers"] == 0
