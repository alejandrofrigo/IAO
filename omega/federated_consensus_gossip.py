"""Peer-to-peer transport envelope and durable inbox for BFT consensus messages.

GossipSub authenticates the transport publisher; each inner Ed25519 envelope
authenticates its validator. This module only transports and stores messages.
It never creates validator membership or treats protocol identities as
independent failure domains.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

TOPIC = "/iaogpt/federation/consensus/1.0.0"
SCHEMA = "IAOGPT_FEDERATED_CONSENSUS_GOSSIP_V1"
MAX_MESSAGE_BYTES = 64 * 1024
MAX_TTL_SECONDS = 180
MAX_CLOCK_SKEW_SECONDS = 60
MESSAGE_KINDS = {
    "proposal": "proposal",
    "vote": "consensus-vote",
    "view_change": "view-change",
}
REQUIRED_BODY_FIELDS = {
    "proposal": {"kind", "epoch", "peerId", "height", "view", "proposalDigest"},
    "vote": {"kind", "epoch", "peerId", "height", "view", "phase", "proposalDigest"},
    "view_change": {"kind", "epoch", "peerId", "height", "targetView", "highestLock"},
}


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _valid_envelope(message_type: str, envelope: Any) -> bool:
    if message_type not in MESSAGE_KINDS or not isinstance(envelope, dict):
        return False
    if set(envelope) != {"body", "publicKey", "signature"}:
        return False
    body = envelope.get("body")
    if not isinstance(body, dict) or set(body) != REQUIRED_BODY_FIELDS[message_type]:
        return False
    if body.get("kind") != MESSAGE_KINDS[message_type]:
        return False
    if not isinstance(body.get("peerId"), str) or not body["peerId"]:
        return False
    if isinstance(body.get("epoch"), bool) or not isinstance(body.get("epoch"), int) or body["epoch"] < 1:
        return False
    if isinstance(body.get("height"), bool) or not isinstance(body.get("height"), int) or body["height"] < 1:
        return False
    if message_type == "proposal" or message_type == "vote":
        if isinstance(body.get("view"), bool) or not isinstance(body.get("view"), int) or body["view"] < 0:
            return False
        digest = body.get("proposalDigest")
        if not isinstance(digest, str) or len(digest) != 64:
            return False
        try:
            int(digest, 16)
        except ValueError:
            return False
    if message_type == "vote" and body.get("phase") not in {"PREVOTE", "PRECOMMIT"}:
        return False
    if message_type == "view_change":
        target = body.get("targetView")
        if isinstance(target, bool) or not isinstance(target, int) or target < 1:
            return False
        lock = body.get("highestLock")
        if lock is not None and not isinstance(lock, dict):
            return False
    try:
        public = base64.b64decode(envelope["publicKey"], validate=True)
        signature = base64.b64decode(envelope["signature"], validate=True)
        if len(public) != 32 or len(signature) != 64:
            return False
        Ed25519PublicKey.from_public_bytes(public).verify(signature, _canonical(body))
    except (ValueError, TypeError, KeyError, InvalidSignature):
        return False
    return True


def build_consensus_message(
    message_type: str,
    envelope: dict[str, Any],
    *,
    now: int | None = None,
) -> bytes | None:
    """Build a bounded TTL envelope; Pubsub applies its own signed transport envelope."""
    if not _valid_envelope(message_type, envelope):
        return None
    issued = int(time.time()) if now is None else int(now)
    unsigned = {
        "schema": SCHEMA,
        "message_type": message_type,
        "issued_at": issued,
        "expires_at": issued + MAX_TTL_SECONDS,
        "envelope": envelope,
    }
    event = {**unsigned, "event_id": hashlib.sha256(_canonical(unsigned)).hexdigest()}
    payload = _canonical(event)
    return payload if len(payload) <= MAX_MESSAGE_BYTES else None


def decode_consensus_message(
    payload: bytes,
    *,
    now: int | None = None,
) -> dict[str, Any] | None:
    if not isinstance(payload, bytes) or not 1 <= len(payload) <= MAX_MESSAGE_BYTES:
        return None
    try:
        event = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(event, dict) or set(event) != {
        "schema", "message_type", "issued_at", "expires_at", "envelope", "event_id",
    }:
        return None
    if event.get("schema") != SCHEMA:
        return None
    message_type = event.get("message_type")
    if not _valid_envelope(message_type, event.get("envelope")):
        return None
    issued, expires = event.get("issued_at"), event.get("expires_at")
    current = int(time.time()) if now is None else int(now)
    if (
        isinstance(issued, bool) or not isinstance(issued, int)
        or isinstance(expires, bool) or not isinstance(expires, int)
        or issued <= 0 or issued > current + MAX_CLOCK_SKEW_SECONDS
        or expires < current or expires <= issued
        or expires - issued > MAX_TTL_SECONDS
    ):
        return None
    unsigned = {key: value for key, value in event.items() if key != "event_id"}
    expected = hashlib.sha256(_canonical(unsigned)).hexdigest()
    if event.get("event_id") != expected:
        return None
    return event


def validate_consensus_gossip_message(message: Any) -> bool:
    """Pubsub validator; strict outer signing plus bounded inner envelope schema."""
    return bool(
        getattr(message, "from_id", b"")
        and getattr(message, "signature", b"")
        and decode_consensus_message(getattr(message, "data", b"")) is not None
    )


class SQLiteConsensusGossipInbox:
    """Crash-durable, replay-safe inbox; it does not itself certify a quorum."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.path.is_symlink():
            raise RuntimeError("CONSENSUS_GOSSIP_INBOX_SYMLINK_REFUSED")
        with closing(self._connect()) as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS consensus_gossip_inbox (
                    event_id TEXT PRIMARY KEY,
                    message_type TEXT NOT NULL,
                    origin_peer_id TEXT NOT NULL,
                    transport_peer_id TEXT NOT NULL,
                    event_json TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    received_at INTEGER NOT NULL,
                    processed_at INTEGER
                )
            """)
            db.execute("CREATE INDEX IF NOT EXISTS consensus_gossip_pending ON consensus_gossip_inbox(processed_at, expires_at)")

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA busy_timeout=30000")
        return db

    def accept(
        self,
        event: dict[str, Any],
        *,
        transport_peer_id: str,
        now: int | None = None,
    ) -> bool:
        current = int(time.time()) if now is None else int(now)
        if (
            not isinstance(event, dict)
            or decode_consensus_message(_canonical(event), now=current) is None
            or not isinstance(transport_peer_id, str)
            or not transport_peer_id
            or len(transport_peer_id) > 160
        ):
            return False
        body = event["envelope"]["body"]
        with closing(self._connect()) as db:
            result = db.execute(
                """INSERT OR IGNORE INTO consensus_gossip_inbox
                   (event_id,message_type,origin_peer_id,transport_peer_id,event_json,
                    expires_at,received_at,processed_at)
                   VALUES(?,?,?,?,?,?,?,NULL)""",
                (
                    event["event_id"], event["message_type"], body["peerId"],
                    transport_peer_id, _canonical(event).decode("utf-8"),
                    event["expires_at"], current,
                ),
            )
        return result.rowcount == 1

    def pending(self, *, limit: int = 128, now: int | None = None) -> list[dict[str, Any]]:
        current = int(time.time()) if now is None else int(now)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1024:
            raise ValueError("CONSENSUS_GOSSIP_INBOX_LIMIT_INVALID")
        with closing(self._connect()) as db:
            rows = db.execute(
                """SELECT event_id,event_json,transport_peer_id FROM consensus_gossip_inbox
                   WHERE processed_at IS NULL AND expires_at>=?
                   ORDER BY received_at,event_id LIMIT ?""",
                (current, limit),
            ).fetchall()
        return [
            {
                "event_id": row["event_id"],
                "event": json.loads(row["event_json"]),
                "transport_peer_id": row["transport_peer_id"],
            }
            for row in rows
        ]

    def mark_processed(self, event_id: str, *, now: int | None = None) -> bool:
        current = int(time.time()) if now is None else int(now)
        with closing(self._connect()) as db:
            result = db.execute(
                "UPDATE consensus_gossip_inbox SET processed_at=? WHERE event_id=? AND processed_at IS NULL",
                (current, event_id),
            )
        return result.rowcount == 1

    def prune(self, *, now: int | None = None) -> int:
        current = int(time.time()) if now is None else int(now)
        with closing(self._connect()) as db:
            result = db.execute(
                "DELETE FROM consensus_gossip_inbox WHERE expires_at<? OR (processed_at IS NOT NULL AND processed_at<?)",
                (current, current - 7 * 24 * 60 * 60),
            )
        return result.rowcount

    def status(self) -> dict[str, int]:
        with closing(self._connect()) as db:
            row = db.execute(
                """SELECT COUNT(*) AS total,
                          SUM(CASE WHEN processed_at IS NULL AND expires_at>=unixepoch() THEN 1 ELSE 0 END) AS pending,
                          SUM(CASE WHEN processed_at IS NOT NULL THEN 1 ELSE 0 END) AS processed
                   FROM consensus_gossip_inbox"""
            ).fetchone()
        return {
            "total": int(row["total"] or 0),
            "pending": int(row["pending"] or 0),
            "processed": int(row["processed"] or 0),
        }
