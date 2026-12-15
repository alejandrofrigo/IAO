"""Signed, decentralized liveness pulses for IAO peers.

This module defines the protocol and durable replay protection. A transport
adapter (libp2p/onion) must carry the returned envelope; this module never
contacts a central coordinator or opens sockets itself.
"""
from __future__ import annotations

import base64
import json
import math
import sqlite3
import time
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

PULSE_TTL_SECONDS = 90
MAX_CLOCK_SKEW_SECONDS = 30


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _peer_id(public_key: bytes) -> str:
    """Return the canonical base58btc libp2p PeerId for an Ed25519 key."""
    if len(public_key) != 32:
        raise ValueError("INVALID_ED25519_PUBLIC_KEY")
    protobuf_key = bytes((0x08, 0x01, 0x12, 0x20)) + public_key
    multihash = bytes((0x00, len(protobuf_key))) + protobuf_key
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    value = int.from_bytes(multihash, "big")
    encoded = ""
    while value:
        value, remainder = divmod(value, 58)
        encoded = alphabet[remainder] + encoded
    leading_zeroes = len(multihash) - len(multihash.lstrip(bytes([0])))
    return "1" * leading_zeroes + encoded


def create_pulse(
    private_key: Ed25519PrivateKey,
    sequence: int,
    *,
    ttl_seconds: int = 90,
    timestamp: float | None = None,
) -> dict[str, Any]:
    """Create a signed peer liveness pulse; sequence must increase per identity."""
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise ValueError("INVALID_PULSE_SEQUENCE")
    if isinstance(ttl_seconds, bool) or ttl_seconds != PULSE_TTL_SECONDS:
        raise ValueError("INVALID_PULSE_TTL")
    stamp = time.time() if timestamp is None else timestamp
    if isinstance(stamp, bool) or not isinstance(stamp, int) or stamp < 0:
        raise ValueError("INVALID_PULSE_TIMESTAMP")
    public_key = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    if not float(stamp).is_integer() or stamp < 0:
        raise ValueError("INVALID_PULSE_TIMESTAMP")
    body = {
        "schema": "iaogpt-network-pulse",
        "version": 1,
        "peer_id": _peer_id(public_key),
        "public_key": base64.b64encode(public_key).decode("ascii"),
        "sequence": sequence,
        "timestamp": int(stamp),
        "ttl_seconds": PULSE_TTL_SECONDS,
    }
    signature = private_key.sign(_canonical(body))
    return {**body, "signature": base64.b64encode(signature).decode("ascii")}


def verify_pulse(
    envelope: dict[str, Any],
    *,
    now: float | None = None,
    max_clock_skew_seconds: int = MAX_CLOCK_SKEW_SECONDS,
    authenticated_source: str | None = None,
) -> dict[str, Any]:
    """Verify identity binding, signature, timestamp and bounded liveness TTL."""
    if not isinstance(envelope, dict) or set(envelope) != {
        "schema", "version", "peer_id", "public_key", "sequence", "timestamp", "ttl_seconds", "signature"
    }:
        raise ValueError("INVALID_PULSE_ENVELOPE")
    body = {key: envelope[key] for key in (
        "schema", "version", "peer_id", "public_key", "sequence", "timestamp", "ttl_seconds"
    )}
    if body["schema"] != "iaogpt-network-pulse" or body["version"] != 1:
        raise ValueError("UNSUPPORTED_PULSE_SCHEMA")
    if authenticated_source is not None and body["peer_id"] != authenticated_source:
        raise ValueError("PULSE_TRANSPORT_IDENTITY_MISMATCH")
    sequence, stamp, ttl = body["sequence"], body["timestamp"], body["ttl_seconds"]
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise ValueError("INVALID_PULSE_SEQUENCE")
    if isinstance(stamp, bool) or not isinstance(stamp, (int, float)) or not math.isfinite(stamp):
        raise ValueError("INVALID_PULSE_TIMESTAMP")
    if isinstance(ttl, bool) or ttl != PULSE_TTL_SECONDS:
        raise ValueError("INVALID_PULSE_TTL")
    try:
        public_key = base64.b64decode(body["public_key"], validate=True)
        signature = base64.b64decode(envelope["signature"], validate=True)
        if len(public_key) != 32 or len(signature) != 64:
            raise ValueError
        if body["peer_id"] != _peer_id(public_key):
            raise ValueError
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, _canonical(body))
    except (ValueError, TypeError, InvalidSignature):
        raise ValueError("INVALID_PULSE_SIGNATURE_OR_IDENTITY") from None
    current = time.time() if now is None else now
    age = current - float(stamp)
    if not math.isfinite(age) or age < -max_clock_skew_seconds:
        raise ValueError("PULSE_FROM_FUTURE")
    if age > ttl:
        raise ValueError("PULSE_EXPIRED")
    return {
        "peer_id": body["peer_id"],
        "sequence": sequence,
        "age_seconds": round(max(0.0, age), 3),
        "expires_at": float(stamp) + ttl,
    }


class PulseStore:
    """SQLite-backed anti-replay and latest-seen state, local to each peer."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS peer_pulses (
                    peer_id TEXT PRIMARY KEY,
                    sequence INTEGER NOT NULL,
                    last_seen REAL NOT NULL,
                    expires_at REAL NOT NULL
                )
            """)

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=10)
        db.execute("PRAGMA journal_mode=WAL")
        return db

    def accept(
        self,
        envelope: dict[str, Any],
        *,
        now: float | None = None,
        authenticated_source: str | None = None,
    ) -> dict[str, Any]:
        verified = verify_pulse(envelope, now=now, authenticated_source=authenticated_source)
        current = time.time() if now is None else now
        with self._connect() as db:
            row = db.execute(
                "SELECT sequence FROM peer_pulses WHERE peer_id=?",
                (verified["peer_id"],),
            ).fetchone()
            if row is not None and verified["sequence"] <= int(row[0]):
                raise ValueError("PULSE_REPLAY_OR_OUT_OF_ORDER")
            db.execute(
                """INSERT INTO peer_pulses(peer_id, sequence, last_seen, expires_at)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(peer_id) DO UPDATE SET
                     sequence=excluded.sequence,
                     last_seen=excluded.last_seen,
                     expires_at=excluded.expires_at""",
                (verified["peer_id"], verified["sequence"], current, verified["expires_at"]),
            )
        return verified

    def live_peers(self, *, now: float | None = None) -> list[dict[str, Any]]:
        current = time.time() if now is None else now
        with self._connect() as db:
            rows = db.execute(
                """SELECT peer_id, sequence, last_seen, expires_at
                   FROM peer_pulses WHERE expires_at > ? ORDER BY peer_id""",
                (current,),
            ).fetchall()
        return [
            {"peer_id": row[0], "sequence": row[1],
             "last_seen": row[2], "expires_at": row[3]}
            for row in rows
        ]
