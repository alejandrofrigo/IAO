"""Durable, consent-gated inbox joining discovery evidence to federation attempts.

Discovery is an observation only. A peer becomes verified only after the
existing signed IAOGPT stream handshake succeeds in both directions.
"""
from __future__ import annotations

import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any

MAX_PEERS_PER_BATCH = 32
MAX_ADDRESSES = 16
MAX_SOURCES = 8
RETRY_BASE_SECONDS = 20
RETRY_MAX_SECONDS = 15 * 60
REMOTE_DECLINE_BACKOFF_SECONDS = 6 * 60 * 60


class FederationEvidenceInbox:
    """A bounded, idempotent local queue owned by each participating peer."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with closing(self._connect()) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("""CREATE TABLE IF NOT EXISTS peer_evidence (
                peer_id TEXT PRIMARY KEY,
                addresses_json TEXT NOT NULL,
                source TEXT NOT NULL,
                first_seen REAL NOT NULL,
                last_seen REAL NOT NULL,
                status TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                next_attempt_at REAL NOT NULL DEFAULT 0,
                claimed_at REAL,
                last_attempt_at REAL,
                last_error TEXT,
                verified_at REAL,
                attestation_json TEXT
            )""")
            columns = {
                row["name"] for row in db.execute("PRAGMA table_info(peer_evidence)")
            }
            if "sources_json" not in columns:
                db.execute(
                    "ALTER TABLE peer_evidence ADD COLUMN sources_json TEXT NOT NULL DEFAULT '[]'"
                )
            db.execute("CREATE INDEX IF NOT EXISTS peer_evidence_queue "
                       "ON peer_evidence(status, next_attempt_at, last_seen)")

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=20, isolation_level="IMMEDIATE")
        db.row_factory = sqlite3.Row
        return db

    @staticmethod
    def _validate_record(record: Any) -> tuple[str, list[str], str]:
        if not isinstance(record, dict):
            raise ValueError("FEDERATION_EVIDENCE_RECORD_INVALID")
        peer_id = record.get("peer_id")
        addresses = record.get("multiaddrs", [])
        source = record.get("source", "unknown")
        if (not isinstance(peer_id, str) or not 20 <= len(peer_id) <= 120
                or not isinstance(addresses, list) or len(addresses) > MAX_ADDRESSES
                or not isinstance(source, str) or not 1 <= len(source) <= 80):
            raise ValueError("FEDERATION_EVIDENCE_RECORD_INVALID")
        clean = sorted({item for item in addresses
                        if isinstance(item, str) and item.startswith("/")
                        and len(item) <= 512 and all(32 < ord(c) < 127 for c in item)})
        if not clean:
            raise ValueError("FEDERATION_EVIDENCE_ADDRESSES_MISSING")
        return peer_id, clean, source

    def observe(self, records: list[dict[str, Any]], *, now: float | None = None) -> int:
        """Merge bounded address and source evidence without downgrading peers.

        Independent discovery paths may observe the same PeerID. Preserve their
        distinct addresses and provenance instead of letting the newest source
        erase earlier routes. This remains candidate evidence, never admission.
        """
        if not isinstance(records, list):
            raise ValueError("FEDERATION_EVIDENCE_BATCH_INVALID")
        current = time.time() if now is None else float(now)
        observed = 0
        with closing(self._connect()) as db, db:
            for record in records[:MAX_PEERS_PER_BATCH * 8]:
                try:
                    peer_id, addresses, source = self._validate_record(record)
                except ValueError:
                    continue
                existing = db.execute(
                    "SELECT addresses_json, source, sources_json FROM peer_evidence WHERE peer_id=?",
                    (peer_id,),
                ).fetchone()
                merged_addresses = set(addresses)
                merged_sources = {source}
                if existing is not None:
                    try:
                        previous_addresses = json.loads(existing["addresses_json"])
                        if isinstance(previous_addresses, list):
                            merged_addresses.update(
                                item for item in previous_addresses
                                if isinstance(item, str) and item.startswith("/")
                                and len(item) <= 512
                            )
                    except (TypeError, ValueError):
                        pass
                    try:
                        previous_sources = json.loads(existing["sources_json"] or "[]")
                        if isinstance(previous_sources, list):
                            merged_sources.update(
                                item for item in previous_sources
                                if isinstance(item, str) and 1 <= len(item) <= 80
                            )
                    except (TypeError, ValueError):
                        pass
                    legacy_source = existing["source"]
                    if isinstance(legacy_source, str) and 1 <= len(legacy_source) <= 80:
                        merged_sources.add(legacy_source)
                bounded_addresses = sorted(merged_addresses)[:MAX_ADDRESSES]
                bounded_sources = sorted(merged_sources)[:MAX_SOURCES]
                db.execute("""INSERT INTO peer_evidence
                    (peer_id, addresses_json, source, sources_json, first_seen, last_seen, status)
                    VALUES (?, ?, ?, ?, ?, ?, 'DISCOVERED_UNVERIFIED')
                    ON CONFLICT(peer_id) DO UPDATE SET
                    addresses_json=excluded.addresses_json,
                    source=excluded.source,
                    sources_json=excluded.sources_json,
                    last_seen=excluded.last_seen""",
                    (peer_id, json.dumps(bounded_addresses),
                     source, json.dumps(bounded_sources), current, current))
                observed += 1
        return observed

    def claim(self, *, limit: int = 12, now: float | None = None,
              lease_seconds: int = 120) -> list[dict[str, Any]]:
        """Claim due peers once; stale claims become eligible after their lease."""
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= MAX_PEERS_PER_BATCH:
            raise ValueError("FEDERATION_EVIDENCE_BATCH_LIMIT_INVALID")
        current = time.time() if now is None else float(now)
        with closing(self._connect()) as db, db:
            db.execute("""UPDATE peer_evidence SET status='RETRYABLE_FAILURE',
                next_attempt_at=?, claimed_at=NULL, last_error='ATTEMPT_LEASE_EXPIRED'
                WHERE status='ATTEMPTING' AND claimed_at < ?""",
                (current, current - max(30, min(int(lease_seconds), 900))))
            rows = db.execute("""SELECT peer_id, addresses_json, source, sources_json, attempts
                FROM peer_evidence
                WHERE status IN ('DISCOVERED_UNVERIFIED', 'RETRYABLE_FAILURE', 'PROTOCOL_VERIFIED')
                  AND next_attempt_at <= ?
                ORDER BY attempts ASC, first_seen ASC, peer_id ASC LIMIT ?""",
                (current, limit)).fetchall()
            claimed = []
            for row in rows:
                changed = db.execute("""UPDATE peer_evidence SET status='ATTEMPTING',
                    attempts=attempts+1, claimed_at=?, last_attempt_at=?
                    WHERE peer_id=? AND status IN ('DISCOVERED_UNVERIFIED', 'RETRYABLE_FAILURE', 'PROTOCOL_VERIFIED')""",
                    (current, current, row["peer_id"])).rowcount
                if changed:
                    try:
                        sources = json.loads(row["sources_json"] or "[]")
                    except (TypeError, ValueError):
                        sources = []
                    if not isinstance(sources, list):
                        sources = []
                    if row["source"] not in sources:
                        sources.append(row["source"])
                    claimed.append({
                        "peer_id": row["peer_id"],
                        "multiaddrs": json.loads(row["addresses_json"]),
                        "source": row["source"],
                        "sources": sorted({
                            item for item in sources
                            if isinstance(item, str) and 1 <= len(item) <= 80
                        })[:MAX_SOURCES],
                        "attempts": row["attempts"] + 1,
                    })
            return claimed

    def complete(self, peer_id: str, *, verified: bool, reason: str | None = None,
                 attestation: dict[str, Any] | None = None,
                 now: float | None = None) -> None:
        current = time.time() if now is None else float(now)
        with closing(self._connect()) as db, db:
            row = db.execute("SELECT attempts FROM peer_evidence WHERE peer_id=?",
                             (peer_id,)).fetchone()
            if row is None:
                raise KeyError("FEDERATION_EVIDENCE_PEER_UNKNOWN")
            attempts = max(1, int(row["attempts"]))
            error_code = str(reason or "").upper()
            if any(token in error_code for token in ("CONSENT", "DECLINED", "REJECTED_BY_REMOTE")):
                # Respect an explicit remote refusal; do not hammer that peer.
                delay = REMOTE_DECLINE_BACKOFF_SECONDS
            elif any(token in error_code for token in ("SIGNATURE", "IDENTITY", "PEER_ID", "PUBLIC_KEY")):
                delay = RETRY_MAX_SECONDS
            else:
                # Transient reachability/protocol failures are retried quickly,
                # allowing newly available independent peers into later cycles.
                delay = min(RETRY_MAX_SECONDS, RETRY_BASE_SECONDS * (2 ** min(attempts - 1, 9)))
            db.execute("""UPDATE peer_evidence SET status=?, next_attempt_at=?,
                claimed_at=NULL, last_error=?, verified_at=?, attestation_json=?
                WHERE peer_id=?""",
                ("PROTOCOL_VERIFIED" if verified else "RETRYABLE_FAILURE",
                 current if verified else current + delay,
                 None if verified else (str(reason or "HANDSHAKE_FAILED")[:160]),
                 current if verified else None,
                 json.dumps(attestation, sort_keys=True) if verified and attestation else None,
                 peer_id))

    def status(self) -> dict[str, int]:
        """Return queue pressure and bounded failure-class telemetry for planning."""
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT status, COUNT(*) AS count FROM peer_evidence GROUP BY status"
            ).fetchall()
            errors = db.execute(
                "SELECT last_error FROM peer_evidence WHERE status='RETRYABLE_FAILURE' "
                "AND last_error IS NOT NULL"
            ).fetchall()
        result = {row["status"]: int(row["count"]) for row in rows}
        result["total"] = sum(result.values())
        classes = {"TRANSPORT": 0, "PROTOCOL": 0, "IDENTITY": 0, "CONSENT": 0, "OTHER": 0}
        for row in errors:
            error = str(row["last_error"] or "").upper()
            if any(token in error for token in ("CONSENT", "DECLINED", "REJECTED_BY_REMOTE")):
                category = "CONSENT"
            elif any(token in error for token in ("SIGNATURE", "IDENTITY", "PUBLIC_KEY", "PEER_ID")):
                category = "IDENTITY"
            elif any(token in error for token in ("PROTOCOL", "CAPABILITY", "VERSION", "HANDSHAKE")):
                category = "PROTOCOL"
            elif any(token in error for token in ("TIMEOUT", "CONNECTION", "UNREACHABLE",
                                                   "NO_VALID_DIALABLE", "MULTIADDR")):
                category = "TRANSPORT"
            else:
                category = "OTHER"
            classes[category] += 1
        # Keep the legacy queue-status shape when a class has no failures.
        # The planner treats omitted classes as zero via dict.get(..., 0).
        for category, count in classes.items():
            if count:
                result[f"FAILURE_{category}"] = count
        return result
