"""Signed GossipSub exchange for bounded, unverified federation candidates.

GossipSub signatures authenticate the announcing libp2p peer. Candidate
announcements remain discovery evidence only: they never grant membership,
capabilities, storage, compute, or remote execution.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any

TOPIC = "/iaogpt/federation/candidates/1.0.0"
SCHEMA = "IAOGPT_FEDERATION_GOSSIP_V1"
EVENT_TYPE = "PEER_CANDIDATE_BATCH"
MAX_CANDIDATES = 16
MAX_ADDRESSES_PER_CANDIDATE = 8
MAX_MESSAGE_BYTES = 64 * 1024
MAX_EVENT_TTL_SECONDS = 600
MAX_CLOCK_SKEW_SECONDS = 60


def _canonical_json(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("utf-8")


def _normalise_candidates(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    seen: set[str] = set()
    for record in records[:MAX_CANDIDATES]:
        if not isinstance(record, dict):
            continue
        peer_id = record.get("peer_id")
        addresses = record.get("multiaddrs", [])
        if (
            not isinstance(peer_id, str)
            or not 20 <= len(peer_id) <= 120
            or peer_id in seen
            or not isinstance(addresses, list)
        ):
            continue
        clean_addresses = sorted({
            address for address in addresses[:MAX_ADDRESSES_PER_CANDIDATE]
            if isinstance(address, str)
            and address.startswith("/")
            and len(address) <= 512
            and all(32 < ord(char) < 127 for char in address)
        })
        if not clean_addresses:
            continue
        seen.add(peer_id)
        candidates.append({
            "peer_id": peer_id,
            "multiaddrs": clean_addresses,
        })
    return candidates


def build_candidate_batch(
    records: list[dict[str, Any]], *, now: int | None = None,
) -> bytes | None:
    """Build a bounded, content-addressed announcement; Pubsub signs it."""
    candidates = _normalise_candidates(records)
    if not candidates:
        return None
    issued_at = int(time.time()) if now is None else int(now)
    unsigned = {
        "schema": SCHEMA,
        "event_type": EVENT_TYPE,
        "issued_at": issued_at,
        "expires_at": issued_at + MAX_EVENT_TTL_SECONDS,
        "candidates": candidates,
    }
    event = {
        **unsigned,
        "event_id": hashlib.sha256(_canonical_json(unsigned)).hexdigest(),
    }
    payload = _canonical_json(event)
    if len(payload) > MAX_MESSAGE_BYTES:
        return None
    return payload


def decode_candidate_event(
    payload: bytes, *, now: int | None = None,
) -> dict[str, Any] | None:
    """Validate the complete signed-payload body, expiry, content hash and bounds."""
    if not isinstance(payload, bytes) or not 1 <= len(payload) <= MAX_MESSAGE_BYTES:
        return None
    try:
        event = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(event, dict):
        return None
    if event.get("schema") != SCHEMA or event.get("event_type") != EVENT_TYPE:
        return None
    issued_at = event.get("issued_at")
    expires_at = event.get("expires_at")
    current = int(time.time()) if now is None else int(now)
    if (
        not isinstance(issued_at, int)
        or isinstance(issued_at, bool)
        or not isinstance(expires_at, int)
        or isinstance(expires_at, bool)
        or issued_at > current + MAX_CLOCK_SKEW_SECONDS
        or expires_at < current
        or expires_at <= issued_at
        or expires_at - issued_at > MAX_EVENT_TTL_SECONDS
    ):
        return None
    candidates = event.get("candidates")
    if not isinstance(candidates, list) or not 1 <= len(candidates) <= MAX_CANDIDATES:
        return None
    unsigned = {key: value for key, value in event.items() if key != "event_id"}
    expected_id = hashlib.sha256(_canonical_json(unsigned)).hexdigest()
    if event.get("event_id") != expected_id:
        return None
    normalised = _normalise_candidates(candidates)
    if len(normalised) != len(candidates):
        return None
    return {**event, "candidates": normalised}


def decode_candidate_batch(
    payload: bytes, *, now: int | None = None,
) -> list[dict[str, Any]] | None:
    """Compatibility helper returning only validated candidate records."""
    event = decode_candidate_event(payload, now=now)
    return event["candidates"] if event is not None else None


class GossipReplayJournal:
    """Durable, bounded replay guard for signed candidate announcements."""

    MAX_SOURCES_PER_EVENT = 8
    MAX_TRACKED_EVENT_SOURCES = 8192

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with closing(self._connect()) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""CREATE TABLE IF NOT EXISTS gossip_seen_events (
                event_id TEXT NOT NULL,
                source_peer_id TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                received_at INTEGER NOT NULL,
                PRIMARY KEY(event_id, source_peer_id)
            )""")
            db.execute(
                "CREATE INDEX IF NOT EXISTS gossip_seen_expiry "
                "ON gossip_seen_events(expires_at)"
            )

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path, timeout=20, isolation_level="IMMEDIATE")

    def accept(
        self, event_id: str, source_peer_id: str, expires_at: int, *,
        now: int | None = None,
    ) -> bool:
        """Accept each event once per forwarding peer, with strict storage bounds."""
        current = int(time.time()) if now is None else int(now)
        if (
            not isinstance(event_id, str) or len(event_id) != 64
            or any(char not in "0123456789abcdef" for char in event_id)
            or not isinstance(source_peer_id, str)
            or not 1 <= len(source_peer_id) <= 128
            or not isinstance(expires_at, int) or isinstance(expires_at, bool)
            or expires_at < current
        ):
            return False
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "DELETE FROM gossip_seen_events WHERE expires_at < ?", (current,)
            )
            existing = db.execute(
                "SELECT 1 FROM gossip_seen_events "
                "WHERE event_id=? AND source_peer_id=?",
                (event_id, source_peer_id),
            ).fetchone()
            if existing is not None:
                return False
            source_count = db.execute(
                "SELECT count(*) FROM gossip_seen_events WHERE event_id=?",
                (event_id,),
            ).fetchone()[0]
            total_count = db.execute(
                "SELECT count(*) FROM gossip_seen_events"
            ).fetchone()[0]
            if (
                source_count >= self.MAX_SOURCES_PER_EVENT
                or total_count >= self.MAX_TRACKED_EVENT_SOURCES
            ):
                return False
            db.execute(
                "INSERT INTO gossip_seen_events "
                "(event_id, source_peer_id, expires_at, received_at) VALUES(?,?,?,?)",
                (event_id, source_peer_id, expires_at, current),
            )
            return True

    def status(self) -> dict[str, int]:
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT count(*), count(DISTINCT event_id) FROM gossip_seen_events"
            ).fetchone()
        return {"tracked_event_sources": int(row[0]), "tracked_events": int(row[1])}


def validate_candidate_message(message: Any) -> bool:
    """Pubsub topic validator; strict Pubsub signing verifies the sender key."""
    if not getattr(message, "from_id", b"") or not getattr(message, "signature", b""):
        return False
    return decode_candidate_batch(getattr(message, "data", b"")) is not None


class FederationGossipBus:
    """GossipSub v1.1 bus sharing the persistent federation host identity."""

    def __init__(self, host: Any, evidence_inbox: Any):
        from libp2p.pubsub.gossipsub import GossipSub, PROTOCOL_ID_V11
        from libp2p.pubsub.pubsub import Pubsub

        self.evidence_inbox = evidence_inbox
        inbox_path = Path(evidence_inbox.path)
        self.replay_journal = GossipReplayJournal(
            inbox_path.with_name("gossipsub-replay.sqlite3")
        )
        self.router = GossipSub(
            protocols=[PROTOCOL_ID_V11],
            degree=6,
            degree_low=4,
            degree_high=12,
            do_px=True,
            px_peers_count=16,
            heartbeat_interval=30,
            adaptive_gossip_enabled=True,
            spam_protection_enabled=True,
            max_messages_per_topic_per_second=8.0,
            eclipse_protection_enabled=True,
            min_mesh_diversity_ips=3,
        )
        self.pubsub = Pubsub(
            host,
            self.router,
            strict_signing=True,
            allowed_topics={TOPIC},
            validation_timeout=3.0,
            max_subscriptions_per_rpc=8,
            max_subscriptions_per_peer=8,
            max_inbound_rpc_size=MAX_MESSAGE_BYTES,
        )
        self.pubsub.set_topic_validator(
            TOPIC, validate_candidate_message, is_async_validator=False,
        )
        self.received_batches = 0
        self.received_candidates = 0
        self.rejected_messages = 0
        self.replayed_messages = 0
        self.published_batches = 0
        self.published_candidates = 0

    async def subscribe(self) -> Any:
        await self.pubsub.wait_until_ready()
        return await self.pubsub.subscribe(TOPIC)

    async def consume_forever(self, subscription: Any) -> None:
        """Store received announcements as unverified candidate evidence."""
        from libp2p.peer.id import ID

        while True:
            message = await subscription.get()
            event = decode_candidate_event(message.data)
            if event is None:
                self.rejected_messages += 1
                continue
            source_peer_id = ID(message.from_id).to_base58()
            records = [
                {
                    "peer_id": item["peer_id"],
                    "multiaddrs": item["multiaddrs"],
                    "source": "gossipsub:" + source_peer_id,
                }
                for item in event["candidates"]
            ]
            try:
                self.evidence_inbox.observe(records)
            except Exception:
                self.rejected_messages += 1
                continue
            if not self.replay_journal.accept(
                event["event_id"], source_peer_id, event["expires_at"],
            ):
                self.replayed_messages += 1
                continue
            self.received_batches += 1
            self.received_candidates += len(records)

    async def publish_candidates(self, records: list[dict[str, Any]]) -> int:
        """Publish up to sixteen locally observed candidates using host signing."""
        payload = build_candidate_batch(records)
        if payload is None:
            return 0
        candidates = decode_candidate_batch(payload)
        if candidates is None:
            return 0
        await self.pubsub.publish(TOPIC, payload)
        self.published_batches += 1
        self.published_candidates += len(candidates)
        return len(candidates)

    def status(self) -> dict[str, Any]:
        return {
            "enabled": True,
            "protocol": "GossipSub-v1.1",
            "topic": TOPIC,
            "strict_pubsub_signing": True,
            "peer_exchange_enabled": True,
            "received_batches": self.received_batches,
            "received_candidates": self.received_candidates,
            "rejected_messages": self.rejected_messages,
            "replayed_messages": self.replayed_messages,
            "replay_journal": self.replay_journal.status(),
            "published_batches": self.published_batches,
            "published_candidates": self.published_candidates,
            "membership_granted_by_gossip": False,
            "capabilities_granted_by_gossip": False,
            "remote_code_executed": False,
        }
