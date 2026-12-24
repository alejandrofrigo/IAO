"""Consent-gated exchange of bounded sovereign-brain event metadata.

Memory events travel only over the existing authenticated, encrypted
libp2p replication stream. They are stored in a separate federated inbox and
never merged into local claims or executed automatically.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any, Callable

MEMORY_CAPABILITY = "federation.memory.sync"
MEMORY_EVENT_KIND = "iaogpt.federated-memory.event.v1"
MEMORY_SCHEMA = "IAOGPT_FEDERATED_MEMORY_EVENT_V1"
ALLOWED_EVENT_TYPES = frozenset({"OBSERVATION_RECORDED", "PROPOSAL_QUARANTINED"})
MAX_EVENT_BYTES = 12_000


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def _db(path: str | Path):
    db = sqlite3.connect(path, timeout=20, isolation_level="IMMEDIATE")
    db.row_factory = sqlite3.Row
    return db


def _ensure_memory_tables(brain_path: str | Path) -> None:
    with closing(_db(brain_path)) as db, db:
        db.execute("""CREATE TABLE IF NOT EXISTS federated_memory_exports (
            peer_id TEXT NOT NULL, source_event_id TEXT NOT NULL,
            envelope_event_id TEXT NOT NULL, queued_at REAL NOT NULL,
            PRIMARY KEY(peer_id, source_event_id)
        )""")
        db.execute("""CREATE TABLE IF NOT EXISTS federated_memory_events (
            origin_node_id TEXT NOT NULL, origin_peer_id TEXT NOT NULL,
            source_event_id TEXT NOT NULL, event_type TEXT NOT NULL,
            subject_id TEXT NOT NULL, payload_json TEXT NOT NULL,
            created_at REAL NOT NULL, received_at REAL NOT NULL,
            event_digest TEXT NOT NULL,
            PRIMARY KEY(origin_node_id, source_event_id)
        )""")
        db.execute("""CREATE TABLE IF NOT EXISTS federated_memory_rejections (
            peer_id TEXT NOT NULL, event_id TEXT NOT NULL, reason TEXT NOT NULL,
            rejected_at REAL NOT NULL, PRIMARY KEY(peer_id, event_id)
        )""")


async def queue_memory_events(
    brain_path: str | Path,
    *,
    host: Any,
    local_peer_id: str,
    local_node_id: str,
    signing_key: Any,
    journal: Any,
    peer_ledger: Any,
    peers: dict[str, Any],
    consent: bool,
    enabled: bool,
    max_peers: int = 2,
    max_events_per_peer: int = 4,
    fetch_key: Callable[..., Any] | None = None,
    enqueue_event: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Queue allowlisted brain events for explicitly admitted memory-sync peers."""
    result = {"enabled": bool(consent and enabled), "peers_attempted": 0,
              "events_queued": 0, "peers_blocked": 0, "status": "DISABLED"}
    if consent is not True or enabled is not True:
        result["reason"] = "LOCAL_MEMORY_SYNC_OPT_IN_REQUIRED"
        return result
    if not 1 <= max_peers <= 8 or not 1 <= max_events_per_peer <= 16:
        raise ValueError("FEDERATED_MEMORY_BATCH_LIMIT_INVALID")
    _ensure_memory_tables(brain_path)
    if fetch_key is None:
        from omega.federation_replication_transport import fetch_peer_encryption_key
        fetch_key = fetch_peer_encryption_key
    if enqueue_event is None:
        from omega.federation_replication_transport import enqueue_encrypted_event
        enqueue_event = enqueue_encrypted_event

    for peer_text, peer_id in list(peers.items())[:max_peers]:
        try:
            admission = peer_ledger.require_admitted(peer_text, MEMORY_CAPABILITY)
            recipient_key = await fetch_key(host, peer_id, peer_ledger, consent=True)
        except Exception:
            result["peers_blocked"] += 1
            continue
        result["peers_attempted"] += 1
        with closing(_db(brain_path)) as db:
            rows = db.execute(
                """SELECT event_id,event_type,subject_id,payload_json,created_at
                   FROM brain_events
                   WHERE event_type IN (?,?)
                     AND NOT EXISTS (
                       SELECT 1 FROM federated_memory_exports e
                       WHERE e.peer_id=? AND e.source_event_id=brain_events.event_id
                     )
                   ORDER BY created_at,event_id LIMIT ?""",
                (*sorted(ALLOWED_EVENT_TYPES), peer_text, max_events_per_peer),
            ).fetchall()
        for row in rows:
            try:
                payload = json.loads(row["payload_json"])
                if not isinstance(payload, dict):
                    raise ValueError("MEMORY_EVENT_PAYLOAD_INVALID")
                event = {
                    "event_id": str(row["event_id"]),
                    "event_type": str(row["event_type"]),
                    "subject_id": str(row["subject_id"]),
                    "payload": payload,
                    "created_at": float(row["created_at"]),
                }
                body = {
                    "schema": MEMORY_SCHEMA, "kind": MEMORY_EVENT_KIND,
                    "origin_node_id": local_node_id, "origin_peer_id": local_peer_id,
                    "event": event,
                }
                body["event_digest"] = hashlib.sha256(_canonical(body)).hexdigest()
                if len(_canonical(body)) > MAX_EVENT_BYTES:
                    result["peers_blocked"] += 1
                    continue
                envelope_event_id = hashlib.sha256(
                    f"{local_node_id}:{peer_text}:{event['event_id']}".encode()
                ).hexdigest()[:32]
                queued = enqueue_event(
                    journal, transport_peer_id=peer_text,
                    sender_node_id=local_node_id,
                    recipient_node_id=admission["node_id"],
                    recipient_encryption_public_key=recipient_key,
                    sender_signing_key=signing_key,
                    payload=body, event_id=envelope_event_id,
                )
                with closing(_db(brain_path)) as db, db:
                    db.execute(
                        """INSERT OR IGNORE INTO federated_memory_exports
                           (peer_id,source_event_id,envelope_event_id,queued_at)
                           VALUES(?,?,?,?)""",
                        (peer_text, event["event_id"], envelope_event_id, time.time()),
                    )
                result["events_queued"] += int(bool(queued.get("inserted", False)))
            except Exception:
                result["peers_blocked"] += 1
    result["status"] = "QUEUED" if result["events_queued"] else "NO_NEW_EVENTS"
    return result


def consume_memory_events(
    journal_path: str | Path,
    brain_path: str | Path,
    *,
    peer_ledger: Any,
    local_peer_id: str,
    limit: int = 32,
    now: float | None = None,
) -> dict[str, int]:
    """Verify admitted sender binding and persist remote events as quarantined metadata."""
    if not 1 <= limit <= 128:
        raise ValueError("FEDERATED_MEMORY_CONSUME_LIMIT_INVALID")
    current = time.time() if now is None else float(now)
    _ensure_memory_tables(brain_path)
    with closing(_db(journal_path)) as db:
        columns = {row["name"] for row in db.execute("PRAGMA table_info(replication_inbox)")}
        if "consumed_at" not in columns:
            db.execute("ALTER TABLE replication_inbox ADD COLUMN consumed_at REAL")
        rows = db.execute(
            """SELECT event_id,peer_id,payload FROM replication_inbox
               WHERE consumed_at IS NULL AND payload IS NOT NULL
               ORDER BY received_at,event_id LIMIT ?""", (limit,)
        ).fetchall()

    result = {"received": 0, "rejected": 0, "ignored": 0}
    for row in rows:
        try:
            decoded = json.loads(bytes(row["payload"]).decode("utf-8"))
            payload = decoded.get("payload") if isinstance(decoded, dict) else None
            if not isinstance(payload, dict) or payload.get("kind") != MEMORY_EVENT_KIND:
                result["ignored"] += 1
                with closing(_db(journal_path)) as db, db:
                    db.execute("UPDATE replication_inbox SET consumed_at=? WHERE event_id=?",
                               (current, row["event_id"]))
                continue
            required = {"schema", "kind", "origin_node_id", "origin_peer_id",
                        "event", "event_digest"}
            if set(payload) != required or payload.get("schema") != MEMORY_SCHEMA:
                raise ValueError("FEDERATED_MEMORY_SCHEMA_INVALID")
            peer_id = str(row["peer_id"])
            admission = peer_ledger.require_admitted(peer_id, MEMORY_CAPABILITY)
            if (payload["origin_peer_id"] != peer_id
                    or payload["origin_node_id"] != admission["node_id"]):
                raise ValueError("FEDERATED_MEMORY_ORIGIN_BINDING_INVALID")
            body = {key: value for key, value in payload.items() if key != "event_digest"}
            if hashlib.sha256(_canonical(body)).hexdigest() != payload["event_digest"]:
                raise ValueError("FEDERATED_MEMORY_DIGEST_INVALID")
            event = payload["event"]
            if (not isinstance(event, dict)
                    or set(event) != {"event_id", "event_type", "subject_id", "payload", "created_at"}
                    or not isinstance(event["event_id"], str) or not 1 <= len(event["event_id"]) <= 128
                    or event["event_type"] not in ALLOWED_EVENT_TYPES
                    or not isinstance(event["subject_id"], str) or not 1 <= len(event["subject_id"]) <= 256
                    or not isinstance(event["payload"], dict)
                    or not isinstance(event["created_at"], (int, float))
                    or isinstance(event["created_at"], bool)):
                raise ValueError("FEDERATED_MEMORY_EVENT_INVALID")
            encoded_payload = _canonical(event["payload"]).decode("utf-8")
            if len(encoded_payload.encode("utf-8")) > MAX_EVENT_BYTES:
                raise ValueError("FEDERATED_MEMORY_EVENT_TOO_LARGE")
            with closing(_db(brain_path)) as db, db:
                db.execute(
                    """INSERT OR IGNORE INTO federated_memory_events
                       (origin_node_id,origin_peer_id,source_event_id,event_type,
                        subject_id,payload_json,created_at,received_at,event_digest)
                       VALUES(?,?,?,?,?,?,?,?,?)""",
                    (payload["origin_node_id"], peer_id, event["event_id"],
                     event["event_type"], event["subject_id"], encoded_payload,
                     float(event["created_at"]), current, payload["event_digest"]),
                )
            result["received"] += 1
        except Exception as exc:
            with closing(_db(brain_path)) as db, db:
                db.execute(
                    """INSERT OR IGNORE INTO federated_memory_rejections
                       (peer_id,event_id,reason,rejected_at) VALUES(?,?,?,?)""",
                    (str(row["peer_id"]), str(row["event_id"]),
                     str(exc)[:120] if isinstance(exc, ValueError) else type(exc).__name__,
                     current),
                )
            result["rejected"] += 1
        with closing(_db(journal_path)) as db, db:
            db.execute("UPDATE replication_inbox SET consumed_at=? WHERE event_id=?",
                       (current, row["event_id"]))
    return result


def memory_sync_status(brain_path: str | Path) -> dict[str, int]:
    _ensure_memory_tables(brain_path)
    with closing(_db(brain_path)) as db:
        return {
            "events_exported": int(db.execute(
                "SELECT COUNT(*) FROM federated_memory_exports").fetchone()[0]),
            "events_received": int(db.execute(
                "SELECT COUNT(*) FROM federated_memory_events").fetchone()[0]),
            "events_rejected": int(db.execute(
                "SELECT COUNT(*) FROM federated_memory_rejections").fetchone()[0]),
            "bidirectional_peers": int(db.execute(
                """SELECT COUNT(DISTINCT e.peer_id)
                   FROM federated_memory_exports e
                   JOIN federated_memory_events r ON r.origin_peer_id=e.peer_id"""
            ).fetchone()[0]),
        }


def build_federation_mesh_cycle(report: dict[str, Any]) -> dict[str, Any]:
    """Summarize six live stages; never infer a worldwide mesh from CI."""
    evidence = report.get("cycle_evidence_gate", report.get("cycle_evidence", {}))
    gates = evidence.get("gates", {}) if isinstance(evidence, dict) else {}
    memory = report.get("federated_memory_sync", {})
    admission = report.get("automatic_bilateral_admission", {})
    transport = report.get("open_p2p_capability_contract", report.get("sovereign_transport", {}))
    replication = report.get("edge_replication", {})
    recovery = report.get("independent_recovery", {})
    def gate(name: str) -> str:
        value = gates.get(name, {})
        return "PASS" if isinstance(value, dict) and value.get("status") == "PASS" else "BLOCKED"
    stages = {
        "discovery_and_bilateral_admission": {
            "status": "PASS" if gate("signed_bilateral_consent") == "PASS" else "WAITING_FOR_CONSENTED_PEERS",
            "admissions_this_cycle": int(admission.get("admissions_completed_this_cycle", 0)),
            "discovery_is_membership": False,
        },
        "signed_bidirectional_exchange": {
            "status": "PASS" if gate("reciprocal_signed_replication") == "PASS" else "BLOCKED",
            "evidence_gate": gate("reciprocal_signed_replication"),
            "signed_messages_this_cycle": int(transport.get("signed_application_receipts_verified_this_cycle", 0)),
        },
        "federated_memory_sync": {
            "status": "PASS" if memory.get("enabled") is True
                and int(memory.get("totals", {}).get("bidirectional_peers", 0)) > 0
                else "WAITING_FOR_BIDIRECTIONAL_MEMORY_EVENTS",
            "queued_this_cycle": int(memory.get("queued_this_cycle", 0)),
            "received_this_cycle": int(memory.get("received_this_cycle", 0)),
        },
        "durable_remote_replication": {
            "status": "PASS" if gate("remote_replication") == "PASS" else "BLOCKED",
            "evidence_gate": gate("remote_replication"),
            "jobs_completed_this_cycle": int(report.get("replication_jobs_completed_this_cycle", 0)),
        },
        "independent_source_loss_recovery": {
            "status": "PASS" if gate("independent_recovery") == "PASS" else "BLOCKED",
            "evidence_gate": gate("independent_recovery"),
            "recovered_shards_this_cycle": int(recovery.get("recovered_shards_persisted_this_cycle", 0)),
        },
        "persistent_independent_mesh": {
            "status": "PASS" if gate("persistent_connections") == "PASS" else "BLOCKED",
            "evidence_gate": gate("persistent_connections"),
            "active_independent_peers": int(gates.get("persistent_connections", {}).get("verified_peers", 0)),
        },
    }
    complete = all(item["status"] == "PASS" for item in stages.values())
    return {
        "schema": "IAOGPT_FEDERATION_MESH_CYCLE_V1",
        "status": "VERIFIED_LOCAL_MESH" if complete else "INCOMPLETE_EVIDENCE",
        "stages": stages,
        "production_gate": complete,
        "worldwide_permanent_federation_verified": False,
        "global_claim_reason": "WORLDWIDE_SCOPE_REQUIRES_INDEPENDENT_MULTI_OPERATOR_EVIDENCE_OVER_TIME",
    }
