"""Durable, bounded replication journal for explicitly enrolled federation peers.

The journal stores opaque E2E envelopes in the outbox and authenticated
plaintext payloads in the inbound store. It never discovers peers or grants
trust; a transport worker may lease envelopes only for peers with a live,
locally approved replication grant.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
import uuid
from contextlib import closing
from pathlib import Path
from typing import Any

MAX_ENVELOPE_BYTES = 48 * 1024
MAX_BATCH = 100
MAX_ATTEMPTS = 12


class ReplicationError(ValueError):
    pass


class ReplicationJournal:
    def __init__(self, path: str | Path, *, clock=time.time,
                 max_pending_per_peer: int = 10_000) -> None:
        self.path = Path(path)
        self.clock = clock
        if not 1 <= max_pending_per_peer <= 1_000_000:
            raise ValueError("INVALID_PENDING_LIMIT")
        self.max_pending_per_peer = max_pending_per_peer
        self._reject_symlink_ancestors(self.path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.path.is_symlink():
            raise RuntimeError("REPLICATION_DB_SYMLINK_REFUSED")
        if self.path.exists() and not self.path.is_file():
            raise RuntimeError("REPLICATION_DB_NOT_REGULAR_FILE")
        self._init()
        self._secure_database_files()

    @staticmethod
    def _reject_symlink_ancestors(path: Path) -> None:
        absolute = path.absolute()
        for component in (absolute, *absolute.parents):
            if component.is_symlink():
                raise RuntimeError("REPLICATION_PATH_ANCESTOR_MUST_NOT_BE_SYMLINK")

    def _secure_database_files(self) -> None:
        # The inbox may contain decrypted application payloads. Keep the
        # database and any live SQLite sidecars private to this local node.
        for candidate in (
            self.path,
            Path(str(self.path) + "-wal"),
            Path(str(self.path) + "-shm"),
        ):
            if candidate.exists() and not candidate.is_symlink():
                os.chmod(candidate, 0o600)

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        try:
            os.chmod(self.path, 0o600)
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA foreign_keys=ON")
            self._secure_database_files()
            return db
        except Exception:
            db.close()
            raise

    def _init(self):
        with closing(self._connect()) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS replication_outbox (
                    event_id TEXT PRIMARY KEY,
                    peer_id TEXT NOT NULL,
                    envelope BLOB NOT NULL,
                    digest TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    next_attempt_at REAL NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    lease_token TEXT,
                    lease_until REAL,
                    state TEXT NOT NULL CHECK(state IN ('PENDING','ACKED','DEAD'))
                );
                CREATE INDEX IF NOT EXISTS replication_due
                    ON replication_outbox(peer_id,state,next_attempt_at,created_at);
                CREATE TABLE IF NOT EXISTS replication_inbox (
                    event_id TEXT PRIMARY KEY,
                    peer_id TEXT NOT NULL,
                    digest TEXT NOT NULL,
                    received_at REAL NOT NULL,
                    payload BLOB,
                    consumed_at REAL
                );
                CREATE TABLE IF NOT EXISTS replication_cursor (
                    peer_id TEXT PRIMARY KEY,
                    cursor TEXT NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS replication_signed_receipts (
                    event_id TEXT PRIMARY KEY,
                    peer_id TEXT NOT NULL,
                    receipt_json TEXT NOT NULL,
                    receipt_sha256 TEXT NOT NULL,
                    received_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS replication_receipts_peer_time
                    ON replication_signed_receipts(peer_id,received_at);
            """)
            columns = {row["name"] for row in db.execute(
                "PRAGMA table_info(replication_inbox)"
            )}
            if "payload" not in columns:
                db.execute("ALTER TABLE replication_inbox ADD COLUMN payload BLOB")
            if "consumed_at" not in columns:
                db.execute("ALTER TABLE replication_inbox ADD COLUMN consumed_at REAL")

    @staticmethod
    def _validate_peer(peer_id: str):
        if not isinstance(peer_id, str) or not 8 <= len(peer_id) <= 128:
            raise ReplicationError("INVALID_PEER_ID")

    def enqueue(self, peer_id: str, envelope: bytes, *, event_id: str | None = None) -> dict[str, Any]:
        self._validate_peer(peer_id)
        if not isinstance(envelope, bytes) or not 1 <= len(envelope) <= MAX_ENVELOPE_BYTES:
            raise ReplicationError("ENVELOPE_SIZE_INVALID")
        try:
            decoded = json.loads(envelope.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ReplicationError("ENVELOPE_MUST_BE_JSON") from exc
        if not isinstance(decoded, dict) or decoded.get("protocol") != "iao-federation-e2e":
            raise ReplicationError("E2E_ENVELOPE_REQUIRED")
        event_id = event_id or decoded.get("message_id") or uuid.uuid4().hex
        if not isinstance(event_id, str) or not 1 <= len(event_id) <= 128:
            raise ReplicationError("INVALID_EVENT_ID")
        digest = hashlib.sha256(envelope).hexdigest()
        now = float(self.clock())
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute(
                "SELECT digest,state FROM replication_outbox WHERE event_id=?", (event_id,)
            ).fetchone()
            if existing:
                if existing["digest"] != digest:
                    db.rollback()
                    raise ReplicationError("EVENT_ID_CONTENT_CONFLICT")
                db.commit()
                return {"event_id": event_id, "state": existing["state"], "inserted": False}
            count = db.execute(
                "SELECT count(*) FROM replication_outbox WHERE peer_id=? AND state='PENDING'",
                (peer_id,),
            ).fetchone()[0]
            if count >= self.max_pending_per_peer:
                db.rollback()
                raise ReplicationError("PEER_BACKPRESSURE_LIMIT")
            db.execute(
                """INSERT INTO replication_outbox
                   (event_id,peer_id,envelope,digest,created_at,next_attempt_at,state)
                   VALUES(?,?,?,?,?,?,'PENDING')""",
                (event_id, peer_id, envelope, digest, now, now),
            )
            db.commit()
        return {"event_id": event_id, "state": "PENDING", "inserted": True}

    def lease_batch(self, peer_id: str, *, limit: int = 25, lease_seconds: int = 60):
        self._validate_peer(peer_id)
        if not 1 <= limit <= MAX_BATCH or not 5 <= lease_seconds <= 600:
            raise ReplicationError("INVALID_LEASE_LIMIT")
        now = float(self.clock())
        token = uuid.uuid4().hex
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            # Expired leases are reclaimable after a crash or lost connection.
            rows = db.execute(
                """SELECT event_id,envelope,digest,attempts FROM replication_outbox
                   WHERE peer_id=? AND state='PENDING' AND next_attempt_at<=?
                     AND (lease_until IS NULL OR lease_until<=?)
                   ORDER BY created_at,event_id LIMIT ?""",
                (peer_id, now, now, limit),
            ).fetchall()
            for row in rows:
                db.execute(
                    """UPDATE replication_outbox SET lease_token=?,lease_until=?,attempts=attempts+1
                       WHERE event_id=?""",
                    (token, now + lease_seconds, row["event_id"]),
                )
            db.commit()
        return [{"event_id": r["event_id"], "envelope": bytes(r["envelope"]),
                 "digest": r["digest"], "attempt": r["attempts"] + 1,
                 "lease_token": token} for r in rows]

    def acknowledge(self, peer_id: str, event_id: str, lease_token: str, digest: str):
        self._validate_peer(peer_id)
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                """SELECT digest FROM replication_outbox WHERE event_id=? AND peer_id=?
                   AND state='PENDING' AND lease_token=?""",
                (event_id, peer_id, lease_token),
            ).fetchone()
            if row is None or row["digest"] != digest:
                db.rollback()
                raise ReplicationError("ACK_LEASE_OR_DIGEST_INVALID")
            db.execute(
                """UPDATE replication_outbox SET state='ACKED',lease_token=NULL,lease_until=NULL
                   WHERE event_id=?""", (event_id,)
            )
            db.commit()
        return {"event_id": event_id, "state": "ACKED"}

    def record_signed_receipt(self, peer_id: str, event_id: str,
                              receipt_document: dict[str, Any]) -> dict[str, Any]:
        """Persist the exact remote-signed ACK after transport signature and binding checks."""
        self._validate_peer(peer_id)
        if not isinstance(event_id, str) or not 1 <= len(event_id) <= 128:
            raise ReplicationError("INVALID_EVENT_ID")
        if (not isinstance(receipt_document, dict)
                or not isinstance(receipt_document.get("signature"), str)):
            raise ReplicationError("SIGNED_REMOTE_RECEIPT_REQUIRED")
        encoded = json.dumps(
            receipt_document, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        )
        digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
        now = float(self.clock())
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute(
                "SELECT peer_id,receipt_sha256 FROM replication_signed_receipts WHERE event_id=?",
                (event_id,),
            ).fetchone()
            if existing:
                if existing["peer_id"] != peer_id or existing["receipt_sha256"] != digest:
                    db.rollback()
                    raise ReplicationError("SIGNED_RECEIPT_EVENT_CONFLICT")
                db.commit()
                return {"event_id": event_id, "peer_id": peer_id, "inserted": False}
            db.execute(
                """INSERT INTO replication_signed_receipts
                   (event_id,peer_id,receipt_json,receipt_sha256,received_at)
                   VALUES(?,?,?,?,?)""",
                (event_id, peer_id, encoded, digest, now),
            )
            db.commit()
        return {"event_id": event_id, "peer_id": peer_id, "inserted": True}

    def defer(self, peer_id: str, event_id: str, lease_token: str, *,
              retryable: bool = False):
        self._validate_peer(peer_id)
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                """SELECT attempts FROM replication_outbox WHERE event_id=? AND peer_id=?
                   AND state='PENDING' AND lease_token=?""",
                (event_id, peer_id, lease_token),
            ).fetchone()
            if row is None:
                db.rollback()
                raise ReplicationError("LEASE_NOT_OWNED")
            attempts = int(row["attempts"])
            state = "PENDING" if retryable or attempts < MAX_ATTEMPTS else "DEAD"
            delay = min(3600, 2 ** min(attempts, 10))
            db.execute(
                """UPDATE replication_outbox SET state=?,next_attempt_at=?,
                   lease_token=NULL,lease_until=NULL WHERE event_id=?""",
                (state, float(self.clock()) + delay, event_id),
            )
            db.commit()
        return {"event_id": event_id, "state": state, "retry_after": delay}

    def record_inbound(self, peer_id: str, event_id: str, envelope: bytes, *,
                       plaintext_payload: bytes | None = None):
        """Persist only after the caller authenticated and decrypted the E2E envelope."""
        self._validate_peer(peer_id)
        if not isinstance(event_id, str) or not 1 <= len(event_id) <= 128:
            raise ReplicationError("INVALID_EVENT_ID")
        if not isinstance(envelope, bytes) or not 1 <= len(envelope) <= MAX_ENVELOPE_BYTES:
            raise ReplicationError("ENVELOPE_SIZE_INVALID")
        if plaintext_payload is not None and (
            not isinstance(plaintext_payload, bytes) or len(plaintext_payload) > MAX_ENVELOPE_BYTES
        ):
            raise ReplicationError("INBOUND_PAYLOAD_SIZE_INVALID")
        digest = hashlib.sha256(envelope).hexdigest()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT digest FROM replication_inbox WHERE event_id=?", (event_id,)
            ).fetchone()
            if row:
                if row["digest"] != digest:
                    db.rollback()
                    raise ReplicationError("INBOUND_EVENT_CONFLICT")
                db.commit()
                return {"event_id": event_id, "duplicate": True, "digest": digest}
            db.execute(
                """INSERT INTO replication_inbox
                   (event_id,peer_id,digest,received_at,payload) VALUES(?,?,?,?,?)""",
                (event_id, peer_id, digest, float(self.clock()), plaintext_payload),
            )
            db.commit()
        return {"event_id": event_id, "duplicate": False, "digest": digest}

    def advance_cursor(self, peer_id: str, cursor: str):
        self._validate_peer(peer_id)
        if not isinstance(cursor, str) or not 1 <= len(cursor) <= 256:
            raise ReplicationError("INVALID_REPLICATION_CURSOR")
        now = float(self.clock())
        with closing(self._connect()) as db:
            db.execute(
                """INSERT INTO replication_cursor(peer_id,cursor,updated_at) VALUES(?,?,?)
                   ON CONFLICT(peer_id) DO UPDATE SET cursor=excluded.cursor,
                   updated_at=excluded.updated_at""", (peer_id, cursor, now)
            )
        return {"peer_id": peer_id, "cursor": cursor}

    def pending_count(self, peer_id: str) -> int:
        self._validate_peer(peer_id)
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT count(*) FROM replication_outbox WHERE peer_id=? AND state='PENDING'",
                (peer_id,),
            ).fetchone()
        return int(row[0])

    def status(self):
        with closing(self._connect()) as db:
            out = {row["state"]: row["n"] for row in db.execute(
                "SELECT state,count(*) AS n FROM replication_outbox GROUP BY state"
            )}
            inbox = db.execute("SELECT count(*) FROM replication_inbox").fetchone()[0]
            peers = db.execute("SELECT count(DISTINCT peer_id) FROM replication_outbox").fetchone()[0]
            payload_bytes = db.execute(
                "SELECT coalesce(sum(length(payload)),0) FROM replication_inbox"
            ).fetchone()[0]
            signed_receipts = db.execute(
                "SELECT count(*) FROM replication_signed_receipts"
            ).fetchone()[0]
        return {"outbox": out, "inbox_events": inbox, "inbox_payload_bytes": payload_bytes,
                "verified_remote_signed_receipts": signed_receipts,
                "outbound_peers": peers, "transport_active": False,
                "peer_enrollment_required": True}
