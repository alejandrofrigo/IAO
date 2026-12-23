"""Persistent, coordinator-free peer gossip and audit worker.

The worker is opt-in and runs beside the API in the same durable runtime.
It persists verified peer records, EWMA scores, source health, audit history
and its last report in SQLite. Public reachability is never inferred from CI.
"""
from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
import time
from pathlib import Path
from typing import Any, Callable

from omega.peer_rotation import PeerRotation
from omega.replica_discovery import verify_peer_record
from omega.replica_discovery_http import (
    audit_discovered_peers,
    discover_over_https_with_diagnostics,
    fetch_json_https,
)

DEFAULT_INTERVAL_SECONDS = 900


class PeerGossipSupervisor:
    def __init__(
        self,
        state_dir: str | Path,
        source_urls: dict[str, str],
        *,
        audit_cid: str = "",
        minimum_sources: int = 1,
        hop_limit: int = 4,
        interval_seconds: int = DEFAULT_INTERVAL_SECONDS,
        now_ms: Callable[[], int] | None = None,
    ) -> None:
        if not isinstance(source_urls, dict) or any(
            not isinstance(k, str) or not k.strip() or not isinstance(v, str) or not v.strip()
            for k, v in source_urls.items()
        ):
            raise ValueError("INVALID_DISCOVERY_SOURCES")
        if minimum_sources < 1 or not 1 <= hop_limit <= 8 or interval_seconds < 5:
            raise ValueError("INVALID_SUPERVISOR_CONFIGURATION")
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.db_path = self.state_dir / "peer-gossip.sqlite3"
        self.report_path = self.state_dir / "peer-gossip-report.json"
        self.source_urls = source_urls
        self.audit_cid = audit_cid
        self.minimum_sources = minimum_sources
        self.hop_limit = hop_limit
        self.interval_seconds = interval_seconds
        self.rotation = PeerRotation(now_ms=now_ms)
        self._restore()

    @contextmanager
    def _db(self):
        db = sqlite3.connect(self.db_path, timeout=30)
        try:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""CREATE TABLE IF NOT EXISTS peers (
                peer_id TEXT PRIMARY KEY, record_json BLOB NOT NULL,
                score REAL NOT NULL, sources_json BLOB NOT NULL,
                successes INTEGER NOT NULL, failures INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS source_health (
                source TEXT PRIMARY KEY, score REAL NOT NULL, updated_at INTEGER NOT NULL
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS audit_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT, started_at INTEGER NOT NULL,
                peer_id TEXT NOT NULL, endpoint TEXT NOT NULL, available INTEGER NOT NULL,
                result TEXT NOT NULL, retention_until INTEGER
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS supervisor_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT, started_at INTEGER NOT NULL,
                completed_at INTEGER NOT NULL, result TEXT NOT NULL,
                discovered INTEGER NOT NULL, audited INTEGER NOT NULL,
                verified INTEGER NOT NULL, report_json BLOB NOT NULL
            )""")
            yield db
        finally:
            db.close()

    def _restore(self) -> None:
        with self._db() as db:
            for row in db.execute(
                "SELECT peer_id, record_json, score, sources_json, successes, failures FROM peers"
            ):
                try:
                    record = json.loads(bytes(row[1]).decode("utf-8"))
                    if not verify_peer_record(record):
                        continue
                    self.rotation.ingest(record, source="persistent-state")
                    state = self.rotation.peers[row[0]]
                    state.score = max(0.0, min(1.0, float(row[2])))
                    state.sources.update(json.loads(bytes(row[3]).decode("utf-8")))
                    state.successes = int(row[4])
                    state.failures = int(row[5])
                except (ValueError, TypeError, KeyError, UnicodeDecodeError):
                    continue
            for source, score in db.execute("SELECT source, score FROM source_health"):
                self.rotation.source_health[source] = max(0.0, min(1.0, float(score)))

    def _persist(self) -> None:
        now = int(time.time() * 1000)
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            for peer_id, state in self.rotation.peers.items():
                db.execute(
                    """INSERT INTO peers(peer_id, record_json, score, sources_json,
                       successes, failures, updated_at) VALUES(?,?,?,?,?,?,?)
                       ON CONFLICT(peer_id) DO UPDATE SET
                       record_json=excluded.record_json, score=excluded.score,
                       sources_json=excluded.sources_json, successes=excluded.successes,
                       failures=excluded.failures, updated_at=excluded.updated_at""",
                    (peer_id, json.dumps(state.record, separators=(",", ":")).encode(),
                     state.score, json.dumps(sorted(state.sources)).encode(),
                     state.successes, state.failures, now),
                )
            for source, score in self.rotation.source_health.items():
                db.execute(
                    """INSERT INTO source_health(source, score, updated_at) VALUES(?,?,?)
                       ON CONFLICT(source) DO UPDATE SET
                       score=excluded.score, updated_at=excluded.updated_at""",
                    (source, score, now),
                )
            db.execute("COMMIT")

    def _fetch_peer_announcements(self) -> list[tuple[str, dict[str, Any]]]:
        fetched: list[tuple[str, dict[str, Any]]] = []
        for peer in self.rotation.available_peers():
            try:
                payload = fetch_json_https(peer.endpoint + "/v1/peers/announcements")
                records = payload.get("records", []) if isinstance(payload, dict) else []
                if not isinstance(records, list):
                    raise ValueError("INVALID_PEER_ANNOUNCEMENT_LIST")
                self.rotation.observe(peer.peer_id, available=True)
                for record in records:
                    fetched.append((peer.peer_id, record))
            except Exception:
                self.rotation.observe(peer.peer_id, available=False)
        return fetched

    def run_once(self) -> dict[str, Any]:
        started = int(time.time() * 1000)
        discovered: list[dict[str, Any]] = []
        source_diagnostics: list[dict[str, Any]] = []
        if self.source_urls:
            discovered, source_diagnostics = discover_over_https_with_diagnostics(
                self.source_urls, minimum_sources=self.minimum_sources
            )
        for diagnostic in source_diagnostics:
            self.rotation.observe_source(
                diagnostic["sourceName"], available=diagnostic["status"] != "FETCH_FAILED"
            )
        for peer_id, record in self._fetch_peer_announcements():
            accepted, _reason = self.rotation.ingest(record, source="peer:" + peer_id)
            if accepted:
                self.rotation.should_propagate(record)

        for item in discovered:
            record = item["record"]
            for source in item.get("sources", []):
                self.rotation.ingest(record, source=source)

        peers = self.rotation.available_peers()
        neighbours = [p.record for p in peers]
        gossip_sent = gossip_failed = 0
        for peer in peers:
            record = peer.record
            targets = [other for other in neighbours
                       if other["body"]["peerId"] != peer.peer_id]
            if not targets:
                continue
            result = self.rotation.propagate_over_https(
                record, targets, hop_limit=self.hop_limit
            )
            gossip_sent += result["sent"]
            gossip_failed += result["failed"]

        audit_inputs = [
            {"record": peer.record, "sourceCount": len(peer.sources)}
            for peer in peers
        ]
        audits = audit_discovered_peers(audit_inputs, self.audit_cid) if self.audit_cid else []
        audit_by_id = {item["peerId"]: item for item in audits}
        for peer_id, result in audit_by_id.items():
            self.rotation.observe(peer_id, available=bool(result["available"]))

        verified = sum(bool(item["available"]) for item in audits)
        if not peers:
            legacy_outcome = "BLOCKED_HOST_REQUIRED"
        elif not self.audit_cid:
            legacy_outcome = "AUDIT_CID_REQUIRED"
        elif verified:
            legacy_outcome = "AUDIT_COMPLETED_WITH_VERIFIED_PEERS"
        else:
            legacy_outcome = "AUDIT_COMPLETED_NO_VERIFIED_PEERS"
        # This worker still uses HTTPS registries and HTTPS gossip. Preserve its
        # compatibility observations and durable history, but never count them
        # as sovereign libp2p peers, replicas, or production evidence.
        outcome = "DECENTRALIZED_PEER_EVIDENCE_PENDING"
        completed = int(time.time() * 1000)
        report = {
            "protocol": "iaogpt-peer-gossip-supervisor-v2",
            "startedAt": started,
            "completedAt": completed,
            "result": outcome,
            "transport": "LEGACY_HTTPS_COMPATIBILITY_ONLY",
            "evidenceClass": "NON_SOVEREIGN_COMPATIBILITY_OBSERVATION",
            "production_gate": False,
            "legacyHttpsResult": legacy_outcome,
            "legacyHttpsDiscoveredPeers": len(peers),
            "legacyHttpsAuditedPeers": len(audits),
            "legacyHttpsVerifiedPeers": verified,
            "legacyHttpsGossipSent": gossip_sent,
            "legacyHttpsGossipFailed": gossip_failed,
            "discoveredPeers": 0,
            "auditedPeers": 0,
            "verifiedPeers": 0,
            "gossipSent": 0,
            "gossipFailed": 0,
            "sourceDiagnostics": source_diagnostics,
            "audits": audits,
            "persistence": "sqlite-wal-synchronous-full",
            "evidenceBoundary": (
                "HTTPS registry records, HTTPS announcements, HTTPS gossip, and HTTPS "
                "audits are compatibility observations only. They are never counted as "
                "sovereign libp2p peers, durable replicas, or production evidence. "
                "In-process tests and scheduled CI do not prove external P2P."
            ),
        }
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            for item in audits:
                db.execute(
                    """INSERT INTO audit_history(started_at, peer_id, endpoint,
                       available, result, retention_until) VALUES(?,?,?,?,?,?)""",
                    (started, item["peerId"], item["endpoint"], int(item["available"]),
                     item["result"], item.get("retentionUntil")),
                )
            db.execute(
                """INSERT INTO supervisor_runs(started_at, completed_at, result,
                   discovered, audited, verified, report_json) VALUES(?,?,?,?,?,?,?)""",
                (started, completed, outcome, len(peers), len(audits), verified,
                 json.dumps(report, sort_keys=True).encode()),
            )
            db.execute("COMMIT")
        self._persist()
        temporary = self.report_path.with_suffix(".tmp")
        temporary.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.chmod(temporary, 0o600)
        os.replace(temporary, self.report_path)
        return report

    def run_forever(self) -> None:
        while True:
            try:
                report = self.run_once()
                print(json.dumps({"event": "PEER_GOSSIP_CYCLE", **report}, sort_keys=True), flush=True)
            except Exception as exc:
                print(json.dumps({
                    "event": "PEER_GOSSIP_CYCLE_FAILED",
                    "error": type(exc).__name__,
                    "reason": str(exc)[:160],
                }), flush=True)
            time.sleep(self.interval_seconds)


def main() -> int:
    raw = os.environ.get("IAO_REPLICA_DISCOVERY_SOURCES", "").strip()
    try:
        sources = json.loads(raw) if raw else {}
        if not isinstance(sources, dict):
            raise ValueError("IAO_REPLICA_DISCOVERY_SOURCES_MUST_BE_JSON_OBJECT")
        state_dir = Path(os.environ.get("IAO_REPLICA_STATE_DIR", "/var/lib/iao/replica"))
        supervisor = PeerGossipSupervisor(
            state_dir,
            sources,
            audit_cid=os.environ.get("IAO_REPLICA_AUDIT_CID", "").strip(),
            minimum_sources=int(os.environ.get("IAO_REPLICA_MINIMUM_SOURCES", "1")),
            hop_limit=int(os.environ.get("IAO_PEER_GOSSIP_HOP_LIMIT", "4")),
            interval_seconds=int(os.environ.get("IAO_PEER_GOSSIP_INTERVAL_SECONDS", "900")),
        )
    except Exception as exc:
        print(json.dumps({"event": "PEER_GOSSIP_START_BLOCKED", "reason": str(exc)[:160]}), flush=True)
        return 2
    supervisor.run_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
