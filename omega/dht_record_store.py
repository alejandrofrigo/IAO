"""Durable, signed application records for each IAOGPT libp2p DHT peer."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

DOMAIN = b"IAOGPT_DHT_PEER_RECORD_V1\x00"
SCHEMA = "IAOGPT_DHT_PEER_RECORD_V1"
MAX_RECORD_BYTES = 16_384
MIN_TTL_SECONDS = 300
MAX_TTL_SECONDS = 7 * 24 * 60 * 60


class DHTRecordRejected(ValueError):
    """A DHT application record failed validation or quota policy."""


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _node_id(public_raw: bytes) -> str:
    return hashlib.sha256(public_raw).hexdigest()[:16]


def validate_native_endpoints(value: Any) -> list[dict[str, str]]:
    """Validate bounded public TLS endpoint advertisements covered by peer signature."""
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > 16:
        raise DHTRecordRejected("DHT_NATIVE_ENDPOINTS_INVALID")
    allowed = {"http": ("https", "address"), "websocket": ("wss", "address"),
               "mqtt": ("mqtts", "address"), "quic": ("quic", "address"),
               "webrtc": ("https", "signaling_url")}
    clean: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for item in value:
        if not isinstance(item, dict):
            raise DHTRecordRejected("DHT_NATIVE_ENDPOINT_INVALID")
        transport = item.get("transport")
        if transport == "iroh":
            address = item.get("address")
            if (not isinstance(address, str) or not address.startswith("endpoint")
                    or len(address) > 4096):
                raise DHTRecordRejected("DHT_NATIVE_ENDPOINT_IROH_TICKET_INVALID")
            endpoint = {"transport": "iroh", "address": address}
            field = "address"
        else:
            if transport not in allowed:
                raise DHTRecordRejected("DHT_NATIVE_ENDPOINT_INVALID")
            scheme, field = allowed[transport]
            address = item.get(field)
            if not isinstance(address, str) or not 1 <= len(address) <= 2048:
                raise DHTRecordRejected("DHT_NATIVE_ENDPOINT_ADDRESS_INVALID")
            try:
                parsed = urlsplit(address)
            except ValueError as exc:
                raise DHTRecordRejected("DHT_NATIVE_ENDPOINT_URL_INVALID") from exc
            try:
                port = parsed.port
            except ValueError as exc:
                raise DHTRecordRejected("DHT_NATIVE_ENDPOINT_PORT_INVALID") from exc
            if (parsed.scheme != scheme or not parsed.hostname or parsed.username
                    or parsed.password or parsed.fragment or parsed.query or parsed.hostname in
                    {"localhost", "127.0.0.1", "::1"}):
                raise DHTRecordRejected("DHT_NATIVE_ENDPOINT_NOT_PUBLIC_TLS")
            if port is not None and not 1 <= port <= 65535:
                raise DHTRecordRejected("DHT_NATIVE_ENDPOINT_PORT_INVALID")
            endpoint = {"transport": transport, field: address}
        if transport == "mqtt":
            topic = item.get("topic")
            if (not isinstance(topic, str) or not topic or len(topic) > 256
                    or "+" in topic or "#" in topic or "\x00" in topic):
                raise DHTRecordRejected("DHT_NATIVE_ENDPOINT_MQTT_TOPIC_INVALID")
            endpoint["topic"] = topic
        elif "topic" in item:
            raise DHTRecordRejected("DHT_NATIVE_ENDPOINT_OPTION_INVALID")
        for optional in ("path", "server_name"):
            candidate = item.get(optional)
            if candidate is not None:
                if not isinstance(candidate, str) or not candidate or len(candidate) > 256:
                    raise DHTRecordRejected("DHT_NATIVE_ENDPOINT_OPTION_INVALID")
                endpoint[optional] = candidate
        identity = (transport, address, endpoint.get("topic", ""))
        if identity not in seen:
            seen.add(identity)
            clean.append(endpoint)
    return clean

def validate_iao_peer_record(key: str, value: bytes, *, now: float | None = None) -> dict[str, Any]:
    if (not isinstance(key, str) or not re.fullmatch(r"/iao/peer/[0-9a-f]{16}", key)
            or not isinstance(value, bytes) or not 1 <= len(value) <= MAX_RECORD_BYTES):
        raise DHTRecordRejected("DHT_RECORD_KEY_OR_SIZE_INVALID")
    try:
        document = json.loads(value.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise DHTRecordRejected("DHT_RECORD_JSON_INVALID") from exc
    if not isinstance(document, dict):
        raise DHTRecordRejected("DHT_RECORD_DOCUMENT_INVALID")
    signature = document.get("signature")
    body = {name: item for name, item in document.items() if name != "signature"}
    public_hex = body.get("public_key")
    peer_id = body.get("node_id")
    current = time.time() if now is None else now
    created = body.get("created_at")
    expires = body.get("expires_at")
    if body.get("key") != key:
        raise DHTRecordRejected("DHT_RECORD_KEY_BINDING_INVALID")
    if (body.get("schema") != SCHEMA
            or not isinstance(public_hex, str) or not re.fullmatch(r"[0-9a-f]{64}", public_hex)
            or not isinstance(peer_id, str) or not re.fullmatch(r"[0-9a-f]{16}", peer_id)
            or not isinstance(created, (int, float)) or isinstance(created, bool)
            or not isinstance(expires, (int, float)) or isinstance(expires, bool)
            or not current - MAX_TTL_SECONDS <= float(created) <= current + 60
            or not current < float(expires) <= current + MAX_TTL_SECONDS + 60
            or not isinstance(signature, str)):
        raise DHTRecordRejected("DHT_RECORD_FIELDS_INVALID")
    public_raw = bytes.fromhex(public_hex)
    if _node_id(public_raw) != peer_id or key != "/iao/peer/" + peer_id:
        raise DHTRecordRejected("DHT_RECORD_IDENTITY_MISMATCH")
    addresses = body.get("listen_addresses")
    if (not isinstance(addresses, list) or len(addresses) > 16
            or any(not isinstance(x, str) or not x.startswith("/") or len(x) > 512 for x in addresses)):
        raise DHTRecordRejected("DHT_RECORD_ADDRESSES_INVALID")
    native_endpoints = validate_native_endpoints(body.get("native_endpoints", []))
    libp2p_peer_id = body.get("libp2p_peer_id")
    if libp2p_peer_id is not None and (
        not isinstance(libp2p_peer_id, str) or not 20 <= len(libp2p_peer_id) <= 120
    ):
        raise DHTRecordRejected("DHT_RECORD_LIBP2P_PEER_ID_INVALID")
    onion = body.get("onion_hostname")
    if onion is not None and (
        not isinstance(onion, str) or not re.fullmatch(r"[a-z2-7]{56}\.onion", onion)
    ):
        raise DHTRecordRejected("DHT_RECORD_ONION_INVALID")
    if libp2p_peer_id is None and not native_endpoints and onion is None:
        raise DHTRecordRejected("DHT_RECORD_REQUIRES_TRANSPORT_ENDPOINT")
    capabilities = body.get("capabilities")
    if (not isinstance(capabilities, list) or len(capabilities) > 32
            or any(not isinstance(x, str) or not re.fullmatch(r"[a-z][a-z0-9_.-]{1,95}", x)
                   for x in capabilities)):
        raise DHTRecordRejected("DHT_RECORD_CAPABILITIES_INVALID")
    try:
        Ed25519PublicKey.from_public_bytes(public_raw).verify(
            base64.b64decode(signature, validate=True), DOMAIN + _canonical(body)
        )
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise DHTRecordRejected("DHT_RECORD_SIGNATURE_INVALID") from exc
    return body


def create_signed_peer_record(
    key: Ed25519PrivateKey,
    *,
    libp2p_peer_id: str | None = None,
    listen_addresses: list[str],
    onion_hostname: str | None,
    capabilities: list[str],
    ttl_seconds: int = 86_400,
    now: float | None = None,
    native_endpoints: list[dict[str, Any]] | None = None,
) -> tuple[str, bytes]:
    if isinstance(ttl_seconds, bool) or not MIN_TTL_SECONDS <= ttl_seconds <= MAX_TTL_SECONDS:
        raise DHTRecordRejected("DHT_RECORD_TTL_INVALID")
    if libp2p_peer_id is not None and (
        not isinstance(libp2p_peer_id, str) or not 20 <= len(libp2p_peer_id) <= 120
    ):
        raise DHTRecordRejected("DHT_RECORD_LIBP2P_PEER_ID_INVALID")
    public_raw = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    peer_id = _node_id(public_raw)
    record_key = "/iao/peer/" + peer_id
    issued = time.time() if now is None else float(now)
    body = {
        "schema": SCHEMA,
        "key": record_key,
        "node_id": peer_id,
        "public_key": public_raw.hex(),
        "libp2p_peer_id": libp2p_peer_id,
        "listen_addresses": list(listen_addresses)[:16],
        "onion_hostname": onion_hostname,
        "capabilities": sorted(set(capabilities))[:32],
        "native_endpoints": validate_native_endpoints(native_endpoints or []),
        "created_at": issued,
        "expires_at": issued + ttl_seconds,
    }
    signature = key.sign(DOMAIN + _canonical(body))
    value = _canonical({**body, "signature": base64.b64encode(signature).decode("ascii")})
    validate_iao_peer_record(record_key, value, now=issued)
    return record_key, value


class DurableDHTRecordStore:
    """SQLite-backed per-node records with expiry and optional local resource quotas.

    No peer-count or total-byte ceiling is imposed by default. A node may opt into
    local storage quotas, but those quotas never define federation membership.
    """

    def __init__(
        self,
        path: str | Path,
        *,
        max_records: int | None = None,
        max_total_bytes: int | None = None,
    ) -> None:
        if max_records is not None and (
            isinstance(max_records, bool) or not isinstance(max_records, int) or max_records < 1
        ):
            raise DHTRecordRejected("DHT_STORE_RECORD_QUOTA_INVALID")
        if max_total_bytes is not None and (
            isinstance(max_total_bytes, bool) or not isinstance(max_total_bytes, int)
            or max_total_bytes < 1
        ):
            raise DHTRecordRejected("DHT_STORE_BYTE_QUOTA_INVALID")
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.path.is_symlink():
            raise DHTRecordRejected("DHT_STORE_SYMLINK_REFUSED")
        self.max_records = max_records
        self.max_total_bytes = max_total_bytes
        with closing(self._connect()) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS dht_records (
                record_key TEXT PRIMARY KEY, value BLOB NOT NULL,
                expires_at REAL NOT NULL, last_published_at REAL NOT NULL DEFAULT 0,
                updated_at REAL NOT NULL)""")
            db.execute("CREATE INDEX IF NOT EXISTS idx_dht_records_expiry ON dht_records(expires_at)")
            db.execute("""CREATE TABLE IF NOT EXISTS dht_cycle_cursors (
                cursor_name TEXT PRIMARY KEY, cursor_value INTEGER NOT NULL,
                updated_at REAL NOT NULL)""")
            db.commit()
        import os
        os.chmod(self.path, 0o600)

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=30)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def put(self, key: str, value: bytes, *, now: float | None = None) -> None:
        record = validate_iao_peer_record(key, value, now=now)
        current = time.time() if now is None else now
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM dht_records WHERE expires_at<=?", (current,))
            if self.max_records is not None or self.max_total_bytes is not None:
                existing = db.execute(
                    "SELECT value FROM dht_records WHERE record_key=?", (key,)
                ).fetchone()
                if self.max_records is not None:
                    count = db.execute(
                        "SELECT COUNT(*) FROM dht_records"
                    ).fetchone()[0]
                    next_count = int(count) + (0 if existing else 1)
                    if next_count > self.max_records:
                        db.rollback()
                        raise DHTRecordRejected("DHT_STORE_QUOTA_EXCEEDED")
                if self.max_total_bytes is not None:
                    size = db.execute(
                        "SELECT COALESCE(SUM(length(value)),0) FROM dht_records"
                    ).fetchone()[0]
                    next_size = int(size) - (len(existing[0]) if existing else 0) + len(value)
                    if next_size > self.max_total_bytes:
                        db.rollback()
                        raise DHTRecordRejected("DHT_STORE_QUOTA_EXCEEDED")
            db.execute(
                """INSERT INTO dht_records(record_key,value,expires_at,last_published_at,updated_at)
                   VALUES(?,?,?,0,?) ON CONFLICT(record_key) DO UPDATE SET
                   value=excluded.value,expires_at=excluded.expires_at,
                   last_published_at=CASE WHEN dht_records.value=excluded.value
                     THEN dht_records.last_published_at ELSE 0 END,
                   updated_at=excluded.updated_at""",
                (key, value, float(record["expires_at"]), current),
            )
            db.commit()

    def get(self, key: str, *, now: float | None = None) -> bytes | None:
        current = time.time() if now is None else now
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT value FROM dht_records WHERE record_key=? AND expires_at>?",
                (key, current),
            ).fetchone()
        return bytes(row[0]) if row else None

    def pending_republication(self, *, limit: int = 64, interval_seconds: int = 3600,
                              force: bool = False, now: float | None = None,
                              offset: int = 0) -> list[dict[str, Any]]:
        if isinstance(limit, bool) or not 1 <= limit <= 256:
            raise DHTRecordRejected("DHT_REPUBLISH_LIMIT_INVALID")
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise DHTRecordRejected("DHT_REPUBLISH_OFFSET_INVALID")
        current = time.time() if now is None else now
        with closing(self._connect()) as db:
            db.execute("DELETE FROM dht_records WHERE expires_at<=?", (current,))
            if force:
                rows = db.execute(
                    "SELECT record_key,value FROM dht_records WHERE expires_at>? ORDER BY record_key LIMIT ? OFFSET ?",
                    (current, limit, offset),
                ).fetchall()
            else:
                rows = db.execute(
                    """SELECT record_key,value FROM dht_records
                       WHERE expires_at>? AND last_published_at<=?
                       ORDER BY last_published_at,record_key LIMIT ? OFFSET ?""",
                    (current, current - interval_seconds, limit, offset),
                ).fetchall()
            db.commit()
        return [{"key": row[0], "value": bytes(row[1])} for row in rows]

    def mark_published(self, key: str, *, now: float | None = None) -> None:
        current = time.time() if now is None else now
        with closing(self._connect()) as db:
            db.execute(
                "UPDATE dht_records SET last_published_at=? WHERE record_key=?",
                (current, key),
            )
            db.commit()

    def get_cursor(self, name: str) -> int:
        if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9_.-]{0,63}", name):
            raise DHTRecordRejected("DHT_CURSOR_NAME_INVALID")
        with closing(self._connect()) as db:
            row = db.execute("SELECT cursor_value FROM dht_cycle_cursors WHERE cursor_name=?", (name,)).fetchone()
        return int(row[0]) if row else 0

    def set_cursor(self, name: str, value: int, *, now: float | None = None) -> None:
        if (not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9_.-]{0,63}", name)
                or isinstance(value, bool) or not isinstance(value, int) or value < 0):
            raise DHTRecordRejected("DHT_CURSOR_VALUE_INVALID")
        current = time.time() if now is None else float(now)
        with closing(self._connect()) as db:
            db.execute("""INSERT INTO dht_cycle_cursors(cursor_name,cursor_value,updated_at)
                VALUES(?,?,?) ON CONFLICT(cursor_name) DO UPDATE SET
                cursor_value=excluded.cursor_value,updated_at=excluded.updated_at""",
                (name, value, current))
            db.commit()
    def status(self, *, now: float | None = None) -> dict[str, Any]:
        current = time.time() if now is None else now
        with closing(self._connect()) as db:
            db.execute("DELETE FROM dht_records WHERE expires_at<=?", (current,))
            count, size = db.execute(
                "SELECT COUNT(*), COALESCE(SUM(length(value)),0) FROM dht_records"
            ).fetchone()
            db.commit()
        return {"active_records": int(count), "bytes": int(size),
                "max_records": self.max_records, "max_bytes": self.max_total_bytes}


class IAORecordValidator:
    """py-libp2p namespace validator for self-authenticating IAO peer records."""

    def validate(self, key: str, value: bytes) -> None:
        validate_iao_peer_record(key, value)

    def select(self, key: str, values: list[bytes]) -> int:
        valid = []
        for index, value in enumerate(values):
            try:
                record = validate_iao_peer_record(key, value)
                valid.append((float(record["created_at"]), index))
            except DHTRecordRejected:
                continue
        if not valid:
            raise DHTRecordRejected("DHT_RECORD_SET_HAS_NO_VALID_VALUE")
        return max(valid)[1]
