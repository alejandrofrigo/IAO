"""Signed GossipSub exchange for bounded, unverified federation candidates.

GossipSub signatures authenticate the announcing libp2p peer. Candidate
announcements remain discovery evidence only: they never grant membership,
capabilities, storage, compute, or remote execution.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any
from omega.release_distribution import TOPIC as RELEASE_DISTRIBUTION_TOPIC
from omega.mirror_receipts import TOPIC as MIRROR_RECEIPT_TOPIC
from omega.dht_record_store import validate_iao_peer_record
from omega.federated_consensus_gossip import (
    TOPIC as CONSENSUS_TOPIC, build_consensus_message,
    decode_consensus_message, validate_consensus_gossip_message,
)

TOPIC = "/iaogpt/federation/candidates/1.0.0"
SCHEMA = "IAOGPT_FEDERATION_GOSSIP_V1"
EVENT_TYPE = "PEER_CANDIDATE_BATCH"
MAX_CANDIDATES = 16
MAX_ADDRESSES_PER_CANDIDATE = 8
MAX_MESSAGE_BYTES = 64 * 1024
MAX_EVENT_TTL_SECONDS = 600
MAX_CLOCK_SKEW_SECONDS = 60
ONION_RECORD_TOPIC = "/iaogpt/federation/onion-peer-records/1.0.0"
ONION_RECORD_SCHEMA = "IAOGPT_SIGNED_ONION_RECORD_GOSSIP_V1"
MAX_ONION_RECORDS = 16
MAX_ONION_RECORD_BYTES = 16_384
SIGNED_RECORD_TOPIC = "/iaogpt/federation/signed-peer-records/1.0.0"
SIGNED_RECORD_SCHEMA = "IAOGPT_SIGNED_PEER_RECORD_GOSSIP_V1"
MAX_SIGNED_RECORDS = 16
MAX_SIGNED_RECORD_BYTES = 16_384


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


def decode_candidate_batch(
    payload: bytes, *, now: int | None = None,
) -> list[dict[str, Any]] | None:
    """Validate schema, content hash, expiry and bounds before queueing peers."""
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
    return normalised


def validate_candidate_message(message: Any) -> bool:
    """Pubsub topic validator; strict Pubsub signing verifies the sender key."""
    if not getattr(message, "from_id", b"") or not getattr(message, "signature", b""):
        return False
    return decode_candidate_batch(getattr(message, "data", b"")) is not None



def _validate_signed_onion_record(key: Any, value: Any) -> dict[str, Any] | None:
    if not isinstance(key, str) or not isinstance(value, bytes):
        return None
    try:
        record = validate_iao_peer_record(key, value)
    except Exception:
        return None
    peer_id, hostname, addresses = (
        record.get("libp2p_peer_id"), record.get("onion_hostname"),
        record.get("listen_addresses"),
    )
    if (not isinstance(peer_id, str) or not 20 <= len(peer_id) <= 120
            or not isinstance(hostname, str)
            or re.fullmatch(r"[a-z2-7]{56}\.onion", hostname, re.ASCII) is None
            or not isinstance(addresses, list)):
        return None
    expected = re.compile(
        r"^/onion3/" + re.escape(hostname[:-6]) + r":([1-9][0-9]{0,4})/p2p/"
        + re.escape(peer_id) + r"$"
    )
    if not any(
        isinstance(address, str) and len(address) <= 512
        and (match := expected.fullmatch(address)) is not None
        and 1 <= int(match.group(1)) <= 65535 for address in addresses
    ):
        return None
    return record


def build_signed_onion_record_batch(records: list[dict[str, Any]], *, now: int | None = None) -> bytes | None:
    entries, seen = [], set()
    for item in records[:MAX_ONION_RECORDS]:
        if not isinstance(item, dict):
            continue
        key, value = item.get("key"), item.get("value")
        if (not isinstance(value, bytes) or len(value) > MAX_ONION_RECORD_BYTES
                or _validate_signed_onion_record(key, value) is None or key in seen):
            continue
        seen.add(key)
        entries.append({"key": key, "value": base64.b64encode(value).decode("ascii")})
    if not entries:
        return None
    issued = int(time.time()) if now is None else int(now)
    unsigned = {"schema": ONION_RECORD_SCHEMA, "issued_at": issued,
                "expires_at": issued + MAX_EVENT_TTL_SECONDS, "records": entries}
    event = {**unsigned, "event_id": hashlib.sha256(_canonical_json(unsigned)).hexdigest()}
    payload = _canonical_json(event)
    return payload if len(payload) <= MAX_MESSAGE_BYTES else None


def decode_signed_onion_record_batch(payload: bytes, *, now: int | None = None) -> list[dict[str, Any]] | None:
    if not isinstance(payload, bytes) or not 1 <= len(payload) <= MAX_MESSAGE_BYTES:
        return None
    try:
        event = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(event, dict) or event.get("schema") != ONION_RECORD_SCHEMA:
        return None
    issued, expires = event.get("issued_at"), event.get("expires_at")
    current = int(time.time()) if now is None else int(now)
    if (not isinstance(issued, int) or isinstance(issued, bool)
            or not isinstance(expires, int) or isinstance(expires, bool)
            or issued > current + MAX_CLOCK_SKEW_SECONDS or expires < current
            or expires <= issued or expires - issued > MAX_EVENT_TTL_SECONDS):
        return None
    entries = event.get("records")
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_ONION_RECORDS:
        return None
    unsigned = {k: v for k, v in event.items() if k != "event_id"}
    if event.get("event_id") != hashlib.sha256(_canonical_json(unsigned)).hexdigest():
        return None
    result, seen = [], set()
    for item in entries:
        if not isinstance(item, dict) or set(item) != {"key", "value"}:
            return None
        key, encoded = item["key"], item["value"]
        if not isinstance(encoded, str) or len(encoded) > MAX_ONION_RECORD_BYTES * 2:
            return None
        try:
            value = base64.b64decode(encoded, validate=True)
        except (ValueError, TypeError):
            return None
        record = _validate_signed_onion_record(key, value)
        if record is None or key in seen:
            return None
        seen.add(key)
        result.append({"key": key, "value": value, "record": record})
    return result


def validate_signed_onion_record_message(message: Any) -> bool:
    return bool(getattr(message, "from_id", b"") and getattr(message, "signature", b"")
                and decode_signed_onion_record_batch(getattr(message, "data", b"")) is not None)



class GossipReplayJournal:
    """Persist GossipSub event/source replay decisions across node restarts.

    The bounded journal is an anti-replay resource, not a peer/member quota.
    Expired entries are removed before each insert.
    """

    MAX_SOURCES_PER_EVENT = 8
    MAX_TRACKED_EVENT_SOURCES = 8192

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with closing(self._connect()) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS gossip_seen_events (
                event_id TEXT NOT NULL, source_peer_id TEXT NOT NULL,
                expires_at INTEGER NOT NULL, received_at INTEGER NOT NULL,
                PRIMARY KEY(event_id, source_peer_id))""")
            db.execute("CREATE INDEX IF NOT EXISTS gossip_seen_expiry ON gossip_seen_events(expires_at)")
            db.commit()
        import os
        os.chmod(self.path, 0o600)

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=20, isolation_level="IMMEDIATE")
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def contains(self, event_id: Any, source_peer_id: Any, *, now: int | None = None) -> bool:
        current = int(time.time()) if now is None else int(now)
        if (not isinstance(event_id, str) or not re.fullmatch(r"[0-9a-f]{64}", event_id)
                or not isinstance(source_peer_id, str) or not 1 <= len(source_peer_id) <= 128):
            return False
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT 1 FROM gossip_seen_events WHERE event_id=? AND source_peer_id=? AND expires_at>?",
                (event_id, source_peer_id, current),
            ).fetchone()
        return row is not None
    def accept(self, event_id: Any, source_peer_id: Any, expires_at: Any, *, now: int | None = None) -> bool:
        current = int(time.time()) if now is None else int(now)
        if (not isinstance(event_id, str) or not re.fullmatch(r"[0-9a-f]{64}", event_id)
                or not isinstance(source_peer_id, str) or not 1 <= len(source_peer_id) <= 128
                or not isinstance(expires_at, int) or isinstance(expires_at, bool)
                or expires_at <= current):
            return False
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM gossip_seen_events WHERE expires_at<=?", (current,))
            existing = db.execute(
                "SELECT 1 FROM gossip_seen_events WHERE event_id=? AND source_peer_id=?",
                (event_id, source_peer_id),
            ).fetchone()
            if existing is not None:
                db.rollback()
                return False
            source_count = db.execute(
                "SELECT count(*) FROM gossip_seen_events WHERE event_id=?", (event_id,),
            ).fetchone()[0]
            total_count = db.execute("SELECT count(*) FROM gossip_seen_events").fetchone()[0]
            if source_count >= self.MAX_SOURCES_PER_EVENT or total_count >= self.MAX_TRACKED_EVENT_SOURCES:
                db.rollback()
                return False
            db.execute(
                "INSERT INTO gossip_seen_events(event_id,source_peer_id,expires_at,received_at) VALUES(?,?,?,?)",
                (event_id, source_peer_id, expires_at, current),
            )
            db.commit()
            return True

    def status(self) -> dict[str, int]:
        with closing(self._connect()) as db:
            row = db.execute("SELECT count(*),count(DISTINCT event_id) FROM gossip_seen_events").fetchone()
        return {"tracked_event_sources": int(row[0]), "tracked_events": int(row[1])}

def _validate_signed_peer_record(key: Any, value: Any) -> dict[str, Any] | None:
    if not isinstance(key, str) or not isinstance(value, bytes):
        return None
    if not 1 <= len(value) <= MAX_SIGNED_RECORD_BYTES:
        return None
    try:
        record = validate_iao_peer_record(key, value)
    except Exception:
        return None
    node_id = record.get("node_id")
    peer_id = record.get("libp2p_peer_id")
    endpoints = record.get("native_endpoints", [])
    if not isinstance(node_id, str) or re.fullmatch(r"[0-9a-f]{16}", node_id) is None:
        return None
    if peer_id is not None and (
        not isinstance(peer_id, str) or not 20 <= len(peer_id) <= 120
    ):
        return None
    if not isinstance(endpoints, list) or (
        peer_id is None and not endpoints and not record.get("onion_hostname")
    ):
        return None
    return record


def build_signed_peer_record_batch(
    records: list[dict[str, Any]], *, now: int | None = None,
) -> bytes | None:
    """Gossip self-signed peer records, including native endpoints, without a directory."""
    entries, seen = [], set()
    issued = int(time.time()) if now is None else int(now)
    for item in records:
        if len(entries) >= MAX_SIGNED_RECORDS:
            break
        if not isinstance(item, dict):
            continue
        key, value = item.get("key"), item.get("value")
        if not isinstance(key, str) or key in seen:
            continue
        if _validate_signed_peer_record(key, value) is None:
            continue
        candidate_entries = entries + [{
            "key": key,
            "value": base64.b64encode(value).decode("ascii"),
        }]
        unsigned = {
            "schema": SIGNED_RECORD_SCHEMA,
            "issued_at": issued,
            "expires_at": issued + MAX_EVENT_TTL_SECONDS,
            "records": candidate_entries,
        }
        event = {
            **unsigned,
            "event_id": hashlib.sha256(_canonical_json(unsigned)).hexdigest(),
        }
        candidate_payload = _canonical_json(event)
        if len(candidate_payload) > MAX_MESSAGE_BYTES:
            break
        entries = candidate_entries
        seen.add(key)
    if not entries:
        return None
    unsigned = {
        "schema": SIGNED_RECORD_SCHEMA,
        "issued_at": issued,
        "expires_at": issued + MAX_EVENT_TTL_SECONDS,
        "records": entries,
    }
    event = {
        **unsigned,
        "event_id": hashlib.sha256(_canonical_json(unsigned)).hexdigest(),
    }
    return _canonical_json(event)


def decode_signed_peer_record_batch(
    payload: bytes, *, now: int | None = None,
) -> list[dict[str, Any]] | None:
    if not isinstance(payload, bytes) or not 1 <= len(payload) <= MAX_MESSAGE_BYTES:
        return None
    try:
        event = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(event, dict) or event.get("schema") != SIGNED_RECORD_SCHEMA:
        return None
    issued, expires = event.get("issued_at"), event.get("expires_at")
    current = int(time.time()) if now is None else int(now)
    if (
        not isinstance(issued, int) or isinstance(issued, bool)
        or not isinstance(expires, int) or isinstance(expires, bool)
        or issued > current + MAX_CLOCK_SKEW_SECONDS or expires < current
        or expires <= issued or expires - issued > MAX_EVENT_TTL_SECONDS
    ):
        return None
    entries = event.get("records")
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_SIGNED_RECORDS:
        return None
    unsigned = {key: value for key, value in event.items() if key != "event_id"}
    if event.get("event_id") != hashlib.sha256(_canonical_json(unsigned)).hexdigest():
        return None
    result, seen = [], set()
    for item in entries:
        if not isinstance(item, dict) or set(item) != {"key", "value"}:
            return None
        key, encoded = item["key"], item["value"]
        if not isinstance(encoded, str) or len(encoded) > MAX_SIGNED_RECORD_BYTES * 2:
            return None
        try:
            value = base64.b64decode(encoded, validate=True)
        except (ValueError, TypeError):
            return None
        record = _validate_signed_peer_record(key, value)
        if record is None or key in seen:
            return None
        seen.add(key)
        result.append({"key": key, "value": value, "record": record})
    return result


def validate_signed_peer_record_message(message: Any) -> bool:
    return bool(
        getattr(message, "from_id", b"")
        and getattr(message, "signature", b"")
        and decode_signed_peer_record_batch(getattr(message, "data", b"")) is not None
    )


def extract_native_endpoint_candidates(
    entries: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Return unique, signed peer endpoint descriptors from verified DHT records."""
    candidates: dict[str, dict[str, Any]] = {}
    for item in entries:
        if not isinstance(item, dict):
            continue
        record = item.get("record")
        if not isinstance(record, dict):
            record = _validate_signed_peer_record(item.get("key"), item.get("value"))
        if not isinstance(record, dict):
            continue
        node_id = record.get("node_id")
        libp2p_peer_id = record.get("libp2p_peer_id")
        endpoints = record.get("native_endpoints", [])
        if (
            not isinstance(node_id, str) or re.fullmatch(r"[0-9a-f]{16}", node_id) is None
            or (
                libp2p_peer_id is not None
                and (
                    not isinstance(libp2p_peer_id, str)
                    or not 20 <= len(libp2p_peer_id) <= 120
                )
            )
            or not isinstance(endpoints, list) or not endpoints
        ):
            continue
        # The Ed25519-derived node_id is the signed identity. The advertised
        # libp2p PeerID is metadata and is not treated as proof of key binding.
        candidates[node_id] = {
            "peer_id": node_id,
            "node_id": node_id,
            "libp2p_peer_id": libp2p_peer_id,
            "endpoints": endpoints,
            "source": "ed25519-signed-dht-record-gossip",
            "signed_record_key": item.get("key"),
        }
    return [candidates[key] for key in sorted(candidates)]


class FederationGossipBus:
    """GossipSub v1.1 bus sharing the persistent federation host identity."""

    def __init__(self, host: Any, evidence_inbox: Any):
        from libp2p.pubsub.gossipsub import GossipSub, PROTOCOL_ID_V11
        from libp2p.pubsub.pubsub import Pubsub

        self.evidence_inbox = evidence_inbox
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
            allowed_topics={TOPIC, ONION_RECORD_TOPIC, SIGNED_RECORD_TOPIC, RELEASE_DISTRIBUTION_TOPIC, MIRROR_RECEIPT_TOPIC, CONSENSUS_TOPIC},
            validation_timeout=3.0,
            max_subscriptions_per_rpc=8,
            max_subscriptions_per_peer=8,
            max_inbound_rpc_size=MAX_MESSAGE_BYTES,
        )
        self.pubsub.set_topic_validator(
            TOPIC, validate_candidate_message, is_async_validator=False,
        )
        self.pubsub.set_topic_validator(
            ONION_RECORD_TOPIC, validate_signed_onion_record_message,
            is_async_validator=False,
        )
        self.pubsub.set_topic_validator(
            SIGNED_RECORD_TOPIC, validate_signed_peer_record_message,
            is_async_validator=False,
        )
        self.pubsub.set_topic_validator(
            CONSENSUS_TOPIC, validate_consensus_gossip_message,
            is_async_validator=False,
        )
        self.received_onion_records = 0
        self.published_onion_records = 0
        self.rejected_onion_records = 0
        self.received_signed_peer_records = 0
        self.published_signed_peer_records = 0
        self.rejected_signed_peer_records = 0
        self.replayed_signed_peer_records = 0
        inbox_path = Path(evidence_inbox.path)
        self.replay_journal = GossipReplayJournal(
            inbox_path.with_name("gossipsub-replay.sqlite3")
        )
        self.received_batches = 0
        self.received_candidates = 0
        self.rejected_messages = 0
        self.replayed_messages = 0
        self.published_batches = 0
        self.published_candidates = 0
        self.received_consensus_messages = 0
        self.published_consensus_messages = 0
        self.rejected_consensus_messages = 0
        self.replayed_consensus_messages = 0

    async def subscribe_consensus(self) -> Any:
        await self.pubsub.wait_until_ready()
        return await self.pubsub.subscribe(CONSENSUS_TOPIC)

    async def publish_consensus_message(self, message_type: str, envelope: dict[str, Any]) -> bool:
        payload = build_consensus_message(message_type, envelope)
        if payload is None or decode_consensus_message(payload) is None:
            return False
        await self.pubsub.publish(CONSENSUS_TOPIC, payload)
        self.published_consensus_messages += 1
        return True

    async def consume_consensus_forever(self, subscription: Any, inbox: Any) -> None:
        from libp2p.peer.id import ID
        while True:
            message = await subscription.get()
            event = decode_consensus_message(message.data)
            if event is None:
                self.rejected_consensus_messages += 1
                continue
            try:
                transport_peer_id = ID(message.from_id).to_base58()
                accepted = inbox.accept(event, transport_peer_id=transport_peer_id)
            except Exception:
                self.rejected_consensus_messages += 1
                continue
            if not accepted:
                self.replayed_consensus_messages += 1
                continue
            self.received_consensus_messages += 1


    async def subscribe(self) -> Any:
        await self.pubsub.wait_until_ready()
        return await self.pubsub.subscribe(TOPIC)

    async def subscribe_onion_records(self) -> Any:
        await self.pubsub.wait_until_ready()
        return await self.pubsub.subscribe(ONION_RECORD_TOPIC)

    async def subscribe_signed_peer_records(self) -> Any:
        await self.pubsub.wait_until_ready()
        return await self.pubsub.subscribe(SIGNED_RECORD_TOPIC)

    async def consume_signed_peer_records_forever(
        self, subscription: Any, record_store: Any,
    ) -> None:
        """Persist verified peer-signed DHT records received through GossipSub."""
        while True:
            message = await subscription.get()
            entries = decode_signed_peer_record_batch(message.data)
            if entries is None:
                self.rejected_signed_peer_records += 1
                continue
            event = json.loads(message.data.decode("utf-8"))
            try:
                source_bytes = bytes(message.from_id)
                if not source_bytes or len(source_bytes) > 256:
                    raise ValueError("GOSSIP_SOURCE_ID_INVALID")
            except Exception:
                self.rejected_signed_peer_records += len(entries)
                continue
            source_peer_id = hashlib.sha256(source_bytes).hexdigest()
            if self.replay_journal.contains(event.get("event_id"), source_peer_id):
                self.replayed_signed_peer_records += len(entries)
                continue
            accepted = 0
            batch_failed = False
            for item in entries:
                try:
                    record_store.put(item["key"], item["value"])
                    addresses = [
                        address for address in item["record"].get("listen_addresses", [])
                        if isinstance(address, str) and address.startswith("/")
                    ]
                    if addresses and item["record"].get("libp2p_peer_id"):
                        self.evidence_inbox.observe([{
                            "peer_id": item["record"]["libp2p_peer_id"],
                            "multiaddrs": addresses,
                            "source": "signed-record-gossip:" + source_peer_id,
                        }])
                    accepted += 1
                except Exception:
                    batch_failed = True
                    self.rejected_signed_peer_records += 1
            if batch_failed or accepted != len(entries):
                continue
            if not self.replay_journal.accept(
                event.get("event_id"), source_peer_id, event.get("expires_at"),
            ):
                self.rejected_signed_peer_records += len(entries)
                continue
            self.received_signed_peer_records += accepted

    async def publish_signed_peer_records(self, records: list[dict[str, Any]]) -> int:
        payload = build_signed_peer_record_batch(records)
        if payload is None:
            return 0
        entries = decode_signed_peer_record_batch(payload)
        if entries is None:
            return 0
        await self.pubsub.publish(SIGNED_RECORD_TOPIC, payload)
        self.published_signed_peer_records += len(entries)
        return len(entries)

    async def consume_onion_records_forever(self, subscription: Any, record_store: Any) -> None:
        from libp2p.peer.id import ID
        while True:
            message = await subscription.get()
            entries = decode_signed_onion_record_batch(message.data)
            if entries is None:
                self.rejected_onion_records += 1
                continue
            accepted = 0
            for item in entries:
                try:
                    record_store.put(item["key"], item["value"])
                    record = item["record"]
                    self.evidence_inbox.observe([{
                        "peer_id": record["libp2p_peer_id"],
                        "multiaddrs": [a for a in record["listen_addresses"]
                                       if isinstance(a, str) and a.startswith("/onion3/")],
                        "source": "signed-onion-gossip:" + ID(message.from_id).to_base58(),
                    }])
                    accepted += 1
                except Exception:
                    self.rejected_onion_records += 1
            self.received_onion_records += accepted

    async def publish_signed_onion_records(self, records: list[dict[str, Any]]) -> int:
        payload = build_signed_onion_record_batch(records)
        if payload is None:
            return 0
        entries = decode_signed_onion_record_batch(payload)
        if entries is None:
            return 0
        await self.pubsub.publish(ONION_RECORD_TOPIC, payload)
        self.published_onion_records += len(entries)
        return len(entries)

    async def consume_forever(self, subscription: Any) -> None:
        """Store received announcements as unverified candidate evidence."""
        while True:
            message = await subscription.get()
            candidates = decode_candidate_batch(message.data)
            if candidates is None:
                self.rejected_messages += 1
                continue
            event = json.loads(message.data.decode("utf-8"))
            source_bytes = message.from_id if isinstance(message.from_id, bytes) else bytes(message.from_id)
            source_peer_id = hashlib.sha256(source_bytes).hexdigest()
            if self.replay_journal.contains(event.get("event_id"), source_peer_id):
                self.replayed_messages += 1
                continue
            records = [
                {
                    "peer_id": item["peer_id"],
                    "multiaddrs": item["multiaddrs"],
                    "source": "gossipsub:" + source_peer_id,
                }
                for item in candidates
            ]
            try:
                self.evidence_inbox.observe(records)
            except Exception:
                self.rejected_messages += 1
                continue
            if not self.replay_journal.accept(
                event.get("event_id"), source_peer_id, event.get("expires_at"),
            ):
                self.rejected_messages += 1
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
            "published_batches": self.published_batches,
            "published_candidates": self.published_candidates,
            "onion_record_topic": ONION_RECORD_TOPIC,
            "signed_peer_record_topic": SIGNED_RECORD_TOPIC,
            "consensus_topic": CONSENSUS_TOPIC,
            "received_consensus_messages": self.received_consensus_messages,
            "published_consensus_messages": self.published_consensus_messages,
            "rejected_consensus_messages": self.rejected_consensus_messages,
            "replayed_consensus_messages": self.replayed_consensus_messages,
            "received_signed_peer_records": self.received_signed_peer_records,
            "published_signed_peer_records": self.published_signed_peer_records,
            "rejected_signed_peer_records": self.rejected_signed_peer_records,
            "replayed_signed_peer_records": self.replayed_signed_peer_records,
            "replay_journal": self.replay_journal.status(),
            "received_signed_onion_records": self.received_onion_records,
            "published_signed_onion_records": self.published_onion_records,
            "rejected_signed_onion_records": self.rejected_onion_records,
            "membership_granted_by_gossip": False,
            "capabilities_granted_by_gossip": False,
            "remote_code_executed": False,
        }
