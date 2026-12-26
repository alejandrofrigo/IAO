"""Strict per-cycle evidence gates for sovereign federation claims."""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ACK_DOMAIN = b"IAOGPT_REPLICATION_E2E_ACK_V1\x00"
ADMISSION_RECEIPT_DOMAIN = bytes.fromhex(
    "49414f4750545f534f5645524549474e5f41444d495353494f4e5f524543454950545f56315c783030"
)
MIN_INDEPENDENT_PEERS_PER_CYCLE = 2


def _verify_persisted_ack(
    row: sqlite3.Row,
    *,
    peer_id: str,
    public_key_hex: str,
    local_peer_ids: set[str],
) -> bool:
    """Re-verify persisted ACK bytes against the currently admitted peer key."""
    try:
        receipt = json.loads(row["receipt_json"])
        if not isinstance(receipt, dict):
            return False
        encoded = json.dumps(
            receipt, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        )
        if hashlib.sha256(encoded.encode("utf-8")).hexdigest() != row["receipt_sha256"]:
            return False
        signature = receipt.get("signature")
        body = {key: value for key, value in receipt.items() if key != "signature"}
        received_at = float(row["received_at"])
        timestamp = body.get("received_at")
        if (
            not isinstance(signature, str)
            or body.get("type") != "replication.ack"
            or body.get("event_id") != row["event_id"]
            or body.get("sender_peer_id") != peer_id
            or body.get("recipient_peer_id") not in local_peer_ids
            or not isinstance(body.get("envelope_sha256"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", body["envelope_sha256"])
            or not isinstance(timestamp, int)
            or abs(timestamp - received_at) > 180
            or not isinstance(body.get("nonce"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", body["nonce"])
        ):
            return False
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex)).verify(
            bytes.fromhex(signature), ACK_DOMAIN + json.dumps(
                body, sort_keys=True, separators=(",", ":"),
                ensure_ascii=False, allow_nan=False,
            ).encode("utf-8"),
        )
        return True
    except (KeyError, TypeError, ValueError, InvalidSignature, json.JSONDecodeError):
        return False


def _verify_admission_receipt(
    row: sqlite3.Row,
    *,
    peer_id: str,
    public_key_hex: str,
    local_peer_id: str,
    cycle_timestamp: int,
) -> bool:
    """Re-verify the remote Ed25519 consent receipt instead of trusting its DB row."""
    try:
        receipt = json.loads(row["receipt_json"])
        if not isinstance(receipt, dict):
            return False
        signature = receipt.get("signature")
        body = {key: value for key, value in receipt.items() if key != "signature"}
        timestamp = body.get("timestamp")
        recorded_at = int(row["recorded_at"])
        if (
            not isinstance(signature, str)
            or body.get("type") != "sovereign.admission.receipt"
            or body.get("local_peer_id") != peer_id
            or body.get("remote_peer_id") != local_peer_id
            or body.get("status") != "ADMITTED_SCOPED"
            or not isinstance(timestamp, int)
            or isinstance(timestamp, bool)
            or abs(timestamp - recorded_at) > 180
            or timestamp > cycle_timestamp + 180
            or timestamp < cycle_timestamp - 7 * 24 * 60 * 60
            or not isinstance(body.get("nonce"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", body["nonce"])
            or body.get("nonce") != row["nonce"]
        ):
            return False
        encoded = json.dumps(
            body, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex)).verify(
            bytes.fromhex(signature), ADMISSION_RECEIPT_DOMAIN + encoded,
        )
        return True
    except (KeyError, TypeError, ValueError, InvalidSignature, json.JSONDecodeError):
        return False


def evaluate_federation_cycle_evidence(
    *,
    ledger_path: str | Path,
    replication_db_path: str | Path | None,
    connected_peer_ids: list[str],
    cycle_timestamp: int,
    replication_journal_db_path: str | Path | None = None,
    persistent_peer_registry_path: str | Path | None = None,
    source_loss_proof_inbox_path: str | Path | None = None,
) -> dict[str, Any]:
    """Persist live-connection observations and return fail-closed gate states."""
    ledger = Path(ledger_path)
    active = sorted({item for item in connected_peer_ids if isinstance(item, str) and item})
    admitted: set[str] = set()
    admitted_public_keys: dict[str, str] = {}
    admission_local_peer_ids: dict[str, set[str]] = {}
    receipt_peers: set[str] = set()
    persistent: set[str] = set()
    observed_repeatedly: set[str] = set()
    admitted_node_ids: dict[str, str] = {}
    recovery_proofs = 0
    signed_message_peers: set[str] = set()
    signed_message_count = 0
    signed_receipt_peers: set[str] = set()
    signed_receipt_count = 0
    if ledger.is_file():
        with sqlite3.connect(ledger) as db:
            db.row_factory = sqlite3.Row
            db.execute(
                """CREATE TABLE IF NOT EXISTS connection_observations (
                    peer_id TEXT NOT NULL, observed_at INTEGER NOT NULL,
                    PRIMARY KEY(peer_id, observed_at)
                )"""
            )
            db.executemany(
                "INSERT OR IGNORE INTO connection_observations(peer_id, observed_at) VALUES (?, ?)",
                [(peer, cycle_timestamp) for peer in active],
            )
            admission_rows = db.execute(
                "SELECT peer_id,node_id,public_key FROM admissions "
                "WHERE status='ADMITTED_SCOPED' AND expires_at>?",
                (cycle_timestamp,),
            ).fetchall()
            admitted = {str(row[0]) for row in admission_rows}
            admitted_node_ids = {
                str(row[0]): str(row[1]) for row in admission_rows if row[0] and row[1]
            }
            admitted_public_keys = {
                str(row[0]): str(row[2]) for row in admission_rows if row[0] and row[2]
            }
            admission_receipt_rows = db.execute(
                "SELECT peer_id,local_peer_id,nonce,receipt_json,recorded_at "
                "FROM admission_receipts"
            ).fetchall()
            for row in admission_receipt_rows:
                peer_id = str(row["peer_id"])
                local_peer_id = str(row["local_peer_id"])
                public_hex = admitted_public_keys.get(peer_id)
                if (
                    not public_hex
                    or peer_id not in admitted
                    or not _verify_admission_receipt(
                        row, peer_id=peer_id, public_key_hex=public_hex,
                        local_peer_id=local_peer_id, cycle_timestamp=cycle_timestamp,
                    )
                ):
                    continue
                receipt_peers.add(peer_id)
                admission_local_peer_ids.setdefault(peer_id, set()).add(local_peer_id)
            observed_repeatedly = {
                str(row[0]) for row in db.execute(
                    """SELECT peer_id FROM connection_observations
                       WHERE observed_at<=? GROUP BY peer_id
                       HAVING COUNT(*)>=2 AND MAX(observed_at)-MIN(observed_at)>=60""",
                    (cycle_timestamp,),
                ).fetchall()
            }
            message_table = db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='received_messages'"
            ).fetchone()
            if message_table:
                message_rows = db.execute(
                    """SELECT sender_peer_id, COUNT(*) FROM received_messages
                       WHERE received_at<=? AND received_at>=?
                       GROUP BY sender_peer_id""",
                    (cycle_timestamp, cycle_timestamp - 24 * 60 * 60),
                ).fetchall()
                signed_message_peers = {str(row[0]) for row in message_rows if row[0]}
                signed_message_count = sum(
                    int(row[1]) for row in message_rows
                    if row[0] in active and row[0] in admitted
                )
            from omega.independent_peer_recovery import count_verified_recovery_proofs
            recovery_proofs = count_verified_recovery_proofs(ledger, now=cycle_timestamp)

    persistent_registry_peers: set[str] = set()
    if persistent_peer_registry_path is not None:
        try:
            from omega.persistent_independent_peers import PersistentIndependentPeerRegistry

            registry_records = PersistentIndependentPeerRegistry(
                persistent_peer_registry_path,
            ).load_verified(now=cycle_timestamp)
            for record in registry_records:
                peer_id = record.get("peer_id")
                node_id = record.get("application_node_id")
                public_hex = record.get("application_public_key")
                if (
                    isinstance(peer_id, str)
                    and peer_id in admitted
                    and isinstance(node_id, str)
                    and node_id == admitted_node_ids.get(peer_id)
                    and isinstance(public_hex, str)
                    and public_hex == admitted_public_keys.get(peer_id)
                    and hashlib.sha256(bytes.fromhex(public_hex)).hexdigest() == node_id
                ):
                    persistent_registry_peers.add(peer_id)
        except (OSError, RuntimeError, ValueError, TypeError):
            persistent_registry_peers = set()

    persistent = (
        set(active) & admitted & receipt_peers & observed_repeatedly
        & persistent_registry_peers
    )

    source_loss_proof_scan: dict[str, Any] = {
        "status": "NO_OPERATOR_PROOFS_SUBMITTED",
        "discovered": 0, "verified": 0, "rejected": 0, "proofs": [],
    }
    verified_source_loss_proofs: list[dict[str, Any]] = []
    if source_loss_proof_inbox_path is not None:
        try:
            from omega.independent_source_loss_cycle import verify_source_loss_proof_inbox

            source_loss_proof_scan = verify_source_loss_proof_inbox(
                source_loss_proof_inbox_path, max_documents=16, now=cycle_timestamp,
            )
            for proof in source_loss_proof_scan.get("proofs", []):
                if not isinstance(proof, dict) or proof.get("status") != "VERIFIED":
                    continue
                source_peer = proof.get("source_peer_id")
                replica_peer = proof.get("replica_peer_id")
                source_operator = proof.get("source_operator_control_key_id")
                replica_operator = proof.get("replica_operator_control_key_id")
                if (
                    not isinstance(source_peer, str)
                    or not isinstance(replica_peer, str)
                    or source_peer == replica_peer
                    or source_peer not in admitted
                    or replica_peer not in admitted
                    or source_peer not in persistent_registry_peers
                    or replica_peer not in persistent_registry_peers
                    or proof.get("source_peer_public_key") != admitted_public_keys.get(source_peer)
                    or proof.get("replica_peer_public_key") != admitted_public_keys.get(replica_peer)
                    or not isinstance(source_operator, str)
                    or not isinstance(replica_operator, str)
                    or source_operator == replica_operator
                ):
                    continue
                verified_source_loss_proofs.append(proof)
        except (OSError, RuntimeError, TypeError, ValueError):
            source_loss_proof_scan = {
                "status": "PROOF_INBOX_VERIFICATION_FAILED",
                "discovered": 0, "verified": 0, "rejected": 0, "proofs": [],
            }

    verified_operator_control_keys = {
        key_id
        for proof in verified_source_loss_proofs
        for key_id in (
            proof["source_operator_control_key_id"],
            proof["replica_operator_control_key_id"],
        )
    }
    operator_control_pass = bool(verified_source_loss_proofs) and (
        len(verified_operator_control_keys) >= MIN_INDEPENDENT_PEERS_PER_CYCLE
    )

    remote_replicas: set[str] = set()
    verified_replica_receipt_count = 0
    if replication_db_path is not None and Path(replication_db_path).is_file():
        with sqlite3.connect(replication_db_path) as db:
            db.row_factory = sqlite3.Row
            tables = {
                str(row[0]) for row in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            if "replica_receipts" in tables:
                from omega.edge_replication import verify_replica_receipt

                replica_rows = db.execute(
                    "SELECT peer_id,receipt_json FROM replica_receipts"
                ).fetchall()
                for row in replica_rows:
                    peer = str(row["peer_id"])
                    public_hex = admitted_public_keys.get(peer)
                    if peer not in active or peer not in admitted or not public_hex:
                        continue
                    try:
                        receipt = json.loads(row["receipt_json"])
                        stored_at = receipt.get("stored_at") if isinstance(receipt, dict) else None
                        if (
                            not isinstance(stored_at, int)
                            or isinstance(stored_at, bool)
                            or stored_at > cycle_timestamp + 180
                            or cycle_timestamp - stored_at > 7 * 24 * 60 * 60
                            or receipt.get("peer_id") != peer
                            or receipt.get("node_id") != admitted_node_ids.get(peer)
                            or not verify_replica_receipt(
                                receipt, expected_public_key=bytes.fromhex(public_hex),
                            )
                        ):
                            continue
                        remote_replicas.add(peer)
                        verified_replica_receipt_count += 1
                    except (TypeError, ValueError, KeyError, json.JSONDecodeError):
                        continue
    if replication_journal_db_path is not None and Path(replication_journal_db_path).is_file():
        with sqlite3.connect(replication_journal_db_path) as db:
            db.row_factory = sqlite3.Row
            journal_tables = {
                str(row[0]) for row in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            if "replication_signed_receipts" in journal_tables:
                receipt_rows = db.execute(
                    """SELECT event_id,peer_id,receipt_json,receipt_sha256,received_at
                       FROM replication_signed_receipts
                       WHERE received_at<=? AND received_at>=?""",
                    (cycle_timestamp, cycle_timestamp - 24 * 60 * 60),
                ).fetchall()
                # Re-verify each persisted signature; a database row alone is not proof.
                for row in receipt_rows:
                    peer = str(row["peer_id"])
                    if (
                        peer not in active or peer not in admitted
                        or peer not in admitted_public_keys
                    ):
                        continue
                    if _verify_persisted_ack(
                        row,
                        peer_id=peer,
                        public_key_hex=admitted_public_keys[peer],
                        local_peer_ids=admission_local_peer_ids.get(peer, set()),
                    ):
                        signed_receipt_peers.add(peer)
                        signed_receipt_count += 1

    reciprocal_peers = signed_receipt_peers & signed_message_peers & set(active) & admitted

    distinct_persistent_peer_ids = sorted(persistent)
    distinct_admitted_node_ids = {
        admitted_node_ids[peer_id]
        for peer_id in persistent
        if admitted_node_ids.get(peer_id)
    }
    distinct_peer_quorum = (
        len(distinct_persistent_peer_ids) >= MIN_INDEPENDENT_PEERS_PER_CYCLE
        and len(distinct_admitted_node_ids) >= MIN_INDEPENDENT_PEERS_PER_CYCLE
    )
    # The operator-control proof must bind the exact two peers being accredited,
    # not merely any two other peers present in the registry.
    active_operator_control_pairs = []
    for proof in verified_source_loss_proofs:
        pair = sorted([proof["source_peer_id"], proof["replica_peer_id"]])
        if set(pair).issubset(persistent):
            active_operator_control_pairs.append(pair)
    operator_control_pair_active = bool(active_operator_control_pairs)
    accredited_peer_ids = (
        active_operator_control_pairs[0]
        if distinct_peer_quorum and operator_control_pair_active else []
    )
    gates = {
        "distinct_peer_quorum": {
            "status": "PASS" if distinct_peer_quorum else "BLOCKED",
            "observed_peers": len(distinct_persistent_peer_ids),
            "distinct_admitted_node_identities": len(distinct_admitted_node_ids),
            "required_minimum": MIN_INDEPENDENT_PEERS_PER_CYCLE,
            "peer_ids": distinct_persistent_peer_ids,
            "reason": (
                "TWO_OR_MORE_DISTINCT_ACTIVE_BILATERALLY_ADMITTED_PERSISTENT_NODE_IDENTITIES"
                if distinct_peer_quorum
                else "INSUFFICIENT_DISTINCT_ACTIVE_BILATERALLY_ADMITTED_PERSISTENT_NODE_IDENTITIES"
            ),
        },
        "independent_operator_control": {
            "status": "PASS" if operator_control_pass else (
                "BLOCKED" if source_loss_proof_scan.get("discovered", 0) else "NOT_ATTESTED"
            ),
            "verified_operator_control_keys": len(verified_operator_control_keys),
            "verified_two_operator_source_loss_proofs": len(verified_source_loss_proofs),
            "required_minimum": MIN_INDEPENDENT_PEERS_PER_CYCLE,
            "identity_scope": "DISTINCT_CRYPTOGRAPHIC_CONTROL_KEYS_NOT_HUMAN_IDENTITY_UNIQUENESS",
            "reason": (
                "TWO_DISTINCT_OPERATOR_CONTROL_KEYS_BOUND_TO_TWO_ADMITTED_PEERS"
                if operator_control_pass
                else "NO_VALID_TWO_OPERATOR_CONTROL_KEY_PROOF_BOUND_TO_CURRENT_ADMISSIONS"
            ),
        },
        "independent_peer_quorum": {
            "status": "PASS" if distinct_peer_quorum and operator_control_pair_active else "BLOCKED",
            "accredited_peers": len(accredited_peer_ids),
            "candidate_peers_with_distinct_node_identities": len(distinct_persistent_peer_ids),
            "distinct_admitted_node_identities": len(distinct_admitted_node_ids),
            "required_minimum": MIN_INDEPENDENT_PEERS_PER_CYCLE,
            "reason": (
                "TWO_ACTIVE_PERSISTENT_PEERS_BOUND_TO_DISTINCT_VERIFIED_OPERATOR_CONTROL_KEYS"
                if distinct_peer_quorum and operator_control_pair_active
                else "DISTINCT_NODE_QUORUM_OR_MATCHING_ACTIVE_OPERATOR_CONTROL_PAIR_MISSING"
            ),
        },
        "persistent_connections": {
            "status": "PASS" if persistent else "BLOCKED",
            "verified_peers": len(persistent),
            "required_observation": "same admitted peer active in two cycles at least 60 seconds apart and present in the atomic local independent-peer registry",
        },
        "signed_bilateral_consent": {
            "status": "PASS" if admitted & receipt_peers else "BLOCKED",
            "admitted_peers": len(admitted),
            "peers_with_verified_remote_receipts": len(admitted & receipt_peers),
        },
        "signed_inbound_application_messages": {
            "status": "PASS" if signed_message_peers & set(active) & admitted else "BLOCKED",
            "verified_messages_in_window": signed_message_count,
            "active_admitted_senders": len(signed_message_peers & set(active) & admitted),
            "window_seconds": 24 * 60 * 60,
            "evidence": "messages accepted by SovereignPeerLedger.verify_message and persisted after signature, admission, capability, expiry, and replay checks",
            "direction": "inbound_to_this_peer; reciprocal evidence is required to claim bidirectional exchange",
        },
        "remote_replication": {
            "status": "PASS" if remote_replicas else "BLOCKED",
            "independent_replica_peers": len(remote_replicas),
            "verified_signed_replica_receipts": verified_replica_receipt_count,
            "freshness_window_seconds": 7 * 24 * 60 * 60,
            "evidence": (
                "durable remote Ed25519 replica receipts re-verified against the "
                "currently admitted peer key and PeerID; stale, inactive, expired, "
                "or mismatched receipts are excluded"
            ),
        },
        "reciprocal_signed_replication": {
            "status": "PASS" if reciprocal_peers else "BLOCKED",
            "peers_with_remote_signed_receipt_and_inbound_message": len(reciprocal_peers),
            "verified_remote_signed_receipts_in_window": signed_receipt_count,
            "window_seconds": 24 * 60 * 60,
            "evidence": (
                "exact remote Ed25519-signed replication ACK persisted after signature, "
                "peer, event, recipient, digest, timestamp and nonce binding checks, "
                "paired with an independently accepted inbound signed application message"
            ),
        },
        "independent_recovery": {
            "status": "PASS" if recovery_proofs or verified_source_loss_proofs else "BLOCKED",
            "verified_source_loss_recoveries": recovery_proofs,
            "verified_dual_operator_source_loss_proofs": len(verified_source_loss_proofs),
            "reason": (
                "SIGNED_INDEPENDENT_RECOVERY_OR_DUAL_OPERATOR_SOURCE_LOSS_PROOF_RECORDED"
                if recovery_proofs or verified_source_loss_proofs
                else "SIGNED_INDEPENDENT_SOURCE_LOSS_PROOF_NOT_OBSERVED"
            ),
        },
    }
    passed = all(item["status"] == "PASS" for item in gates.values())
    return {
        "schema": "IAOGPT_FEDERATION_CYCLE_EVIDENCE_V2",
        "cycle_timestamp": cycle_timestamp,
        "status": "PASS" if passed else "BLOCKED",
        "production_gate": passed,
        "discovery_is_membership": False,
        "active_transport_connections": len(active),
        "bilaterally_admitted_peers": len(admitted),
        "persistent_registry_peers": len(persistent_registry_peers),
        "accredited_independent_peer_count": len(accredited_peer_ids),
        "accredited_independent_peer_ids": accredited_peer_ids,
        "distinct_persistent_peer_count": len(distinct_persistent_peer_ids),
        "distinct_persistent_peer_ids": distinct_persistent_peer_ids,
        "verified_source_loss_proof_count": len(verified_source_loss_proofs),
        "active_operator_control_peer_pairs": active_operator_control_pairs,
        "operator_control_identity_scope": "DISTINCT_CRYPTOGRAPHIC_CONTROL_KEYS_NOT_HUMAN_IDENTITY_UNIQUENESS",
        "source_loss_proof_scan": source_loss_proof_scan,
        "minimum_independent_peers_per_cycle": MIN_INDEPENDENT_PEERS_PER_CYCLE,
        "gates": gates,
        "missing_evidence": [name for name, item in gates.items() if item["status"] != "PASS"],
        "evidence_boundary": (
            "Only live connections, unexpired local admissions, cryptographically re-verified bilateral consent receipts, "
            "atomic local peer registry records matching the admitted PeerID/node identity/public key; separate operator-control keys are independently signed and bound to the same admitted peer keys, but do not prove unique human identities, "
            "receipts, persisted signed inbound application messages, remote replica receipts, and requester-verified signed recovery proofs "
            "count. A recovery proof binds an independently admitted responder, source peer, "
            "manifest, shard digest, nonce, signature, and returned bytes. An inbound message "
            "alone is not a bidirectional exchange; the remote peer must independently attest "
            "to the reciprocal direction."
        ),
    }
