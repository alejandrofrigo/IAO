"""Signed, expiring receipts for operator-run Tor onion package mirrors."""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

DOMAIN = b"IAOGPT_ONION_MIRROR_RECEIPT_V1\\x00"
SCHEMA = "IAOGPT_ONION_MIRROR_RECEIPT_V1"
TOPIC = "/iaogpt/distribution/onion-mirror/1.0.0"
MAX_TTL_SECONDS = 6 * 60 * 60
MAX_MESSAGE_BYTES = 8192
ONION_RE = re.compile(r"^http://[a-z2-7]{56}\\.onion(?::[0-9]{1,5})?$")


def canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def receipt_key(onion_url: str, sha256: str, public_key: str) -> str:
    material = (onion_url.rstrip("/") + "\\n" + sha256 + "\\n" + public_key).encode()
    return hashlib.sha256(material).hexdigest()


def create_receipt(
    key: Ed25519PrivateKey, *, onion_url: str, sha256: str, size_bytes: int,
    now: int | None = None, ttl_seconds: int = 3600,
) -> dict[str, Any]:
    issued = int(time.time()) if now is None else int(now)
    if not isinstance(onion_url, str) or not ONION_RE.fullmatch(onion_url):
        raise ValueError("MIRROR_ONION_URL_INVALID")
    if not isinstance(sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", sha256):
        raise ValueError("MIRROR_SHA256_INVALID")
    if isinstance(size_bytes, bool) or not isinstance(size_bytes, int) or not 1 <= size_bytes <= 128 * 1024 * 1024:
        raise ValueError("MIRROR_SIZE_INVALID")
    if isinstance(ttl_seconds, bool) or not 60 <= ttl_seconds <= MAX_TTL_SECONDS:
        raise ValueError("MIRROR_TTL_INVALID")
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    body = {
        "schema": SCHEMA, "onion_url": onion_url.rstrip("/"),
        "package_path": f"/{sha256}/iaogpt-peer-portable.zip",
        "sha256": sha256, "size_bytes": size_bytes,
        "issued_at": issued, "expires_at": issued + ttl_seconds,
        "mirror_public_key": public,
        "mirror_id": hashlib.sha256(bytes.fromhex(public)).hexdigest()[:16],
    }
    body["receipt_id"] = receipt_key(body["onion_url"], sha256, public)
    return {**body, "signature": key.sign(DOMAIN + canonical(body)).hex()}


def verify_receipt(document: Any, *, now: int | None = None) -> dict[str, Any]:
    required = {
        "schema", "onion_url", "package_path", "sha256", "size_bytes",
        "issued_at", "expires_at", "mirror_public_key", "mirror_id",
        "receipt_id", "signature",
    }
    if not isinstance(document, dict) or set(document) != required:
        raise ValueError("MIRROR_RECEIPT_FIELDS_INVALID")
    body = {k: v for k, v in document.items() if k != "signature"}
    try:
        public = bytes.fromhex(body["mirror_public_key"])
        if len(public) != 32:
            raise ValueError("invalid key")
        Ed25519PublicKey.from_public_bytes(public).verify(
            bytes.fromhex(document["signature"]), DOMAIN + canonical(body),
        )
    except Exception as exc:
        raise ValueError("MIRROR_RECEIPT_SIGNATURE_INVALID") from exc
    if body["schema"] != SCHEMA or body["mirror_id"] != hashlib.sha256(public).hexdigest()[:16]:
        raise ValueError("MIRROR_RECEIPT_IDENTITY_INVALID")
    if not isinstance(body["onion_url"], str) or not ONION_RE.fullmatch(body["onion_url"]):
        raise ValueError("MIRROR_ONION_URL_INVALID")
    digest = body["sha256"]
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("MIRROR_SHA256_INVALID")
    if body["package_path"] != f"/{digest}/iaogpt-peer-portable.zip":
        raise ValueError("MIRROR_PACKAGE_PATH_INVALID")
    size = body["size_bytes"]
    if isinstance(size, bool) or not isinstance(size, int) or not 1 <= size <= 128 * 1024 * 1024:
        raise ValueError("MIRROR_SIZE_INVALID")
    issued, expires = body["issued_at"], body["expires_at"]
    current = int(time.time()) if now is None else int(now)
    if (
        isinstance(issued, bool) or not isinstance(issued, int)
        or isinstance(expires, bool) or not isinstance(expires, int)
        or issued > current + 60 or expires < current or expires <= issued
        or expires - issued > MAX_TTL_SECONDS
    ):
        raise ValueError("MIRROR_RECEIPT_EXPIRED_OR_INVALID")
    if body["receipt_id"] != receipt_key(body["onion_url"], digest, body["mirror_public_key"]):
        raise ValueError("MIRROR_RECEIPT_ID_INVALID")
    return body


class MirrorReceiptValidator:
    """Kademlia validator for signed, expiring onion mirror receipts."""
    def validate(self, key: str, value: bytes, *, now: int | None = None) -> None:
        if not isinstance(value, bytes) or len(value) > MAX_MESSAGE_BYTES:
            raise ValueError("MIRROR_DHT_VALUE_INVALID")
        if not isinstance(key, str) or not re.fullmatch(r"/iaogpt-mirror/[0-9a-f]{64}", key):
            raise ValueError("MIRROR_DHT_KEY_INVALID")
        try:
            document = json.loads(value.decode("utf-8"))
        except Exception as exc:
            raise ValueError("MIRROR_DHT_VALUE_INVALID") from exc
        body = verify_receipt(document, now=now)
        if key != "/iaogpt-mirror/" + body["receipt_id"]:
            raise ValueError("MIRROR_DHT_KEY_BINDING_INVALID")

    def select(self, key: str, values: list[bytes]) -> int:
        valid = []
        for index, value in enumerate(values):
            try:
                self.validate(key, value)
                doc = json.loads(value.decode("utf-8"))
                valid.append((doc["issued_at"], index))
            except Exception:
                continue
        if not valid:
            raise ValueError("MIRROR_DHT_NO_VALID_VALUE")
        return max(valid)[1]


class MirrorReceiptGossipBus:
    """GossipSub receipt exchange and durable inbox/outbox watermark."""
    def __init__(self, inbox_path: str | Path, pubsub: Any):
        self.path = Path(inbox_path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.pubsub = pubsub
        with sqlite3.connect(self.path) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("CREATE TABLE IF NOT EXISTS mirror_receipts (receipt_id TEXT PRIMARY KEY, payload BLOB NOT NULL, received_at INTEGER NOT NULL, issued_at INTEGER NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS mirror_receipt_publications (receipt_id TEXT PRIMARY KEY, issued_at INTEGER NOT NULL, published_at INTEGER NOT NULL)")
        self.pubsub.set_topic_validator(TOPIC, self._validate_message, is_async_validator=False)
        self.received = 0
        self.rejected = 0
        self.published = 0

    @staticmethod
    def _validate_message(message: Any) -> bool:
        if not getattr(message, "from_id", b"") or not getattr(message, "signature", b""):
            return False
        try:
            verify_receipt(json.loads(message.data.decode("utf-8")))
            return len(message.data) <= MAX_MESSAGE_BYTES
        except Exception:
            return False

    async def subscribe(self) -> Any:
        await self.pubsub.wait_until_ready()
        return await self.pubsub.subscribe(TOPIC)

    async def publish(self, document: dict[str, Any]) -> None:
        verify_receipt(document)
        payload = canonical(document)
        if len(payload) > MAX_MESSAGE_BYTES:
            raise ValueError("MIRROR_RECEIPT_TOO_LARGE")
        await self.pubsub.publish(TOPIC, payload)
        self.published += 1

    async def publish_outbox(self, dht: Any, outbox_dir: str | Path) -> dict[str, int]:
        directory = Path(outbox_dir)
        published = rejected = 0
        if not directory.is_dir():
            return {"published": 0, "rejected": 0}
        for path in sorted(directory.glob("*.json"))[:128]:
            try:
                document = json.loads(path.read_text(encoding="utf-8"))
                body = verify_receipt(document)
                payload = canonical(document)
                if len(payload) > MAX_MESSAGE_BYTES:
                    raise ValueError("MIRROR_RECEIPT_TOO_LARGE")
                with sqlite3.connect(self.path) as db:
                    row = db.execute(
                        "SELECT issued_at FROM mirror_receipt_publications WHERE receipt_id=?",
                        (body["receipt_id"],),
                    ).fetchone()
                if row and row[0] >= body["issued_at"]:
                    continue
                await dht.put_value("/iaogpt-mirror/" + body["receipt_id"], payload)
                await self.publish(document)
                with sqlite3.connect(self.path) as db:
                    db.execute(
                        "INSERT INTO mirror_receipt_publications VALUES(?,?,?) "
                        "ON CONFLICT(receipt_id) DO UPDATE SET issued_at=excluded.issued_at, published_at=excluded.published_at",
                        (body["receipt_id"], body["issued_at"], int(time.time())),
                    )
                published += 1
            except Exception:
                rejected += 1
        return {"published": published, "rejected": rejected}

    async def consume_forever(self, subscription: Any) -> None:
        while True:
            message = await subscription.get()
            try:
                body = verify_receipt(json.loads(message.data.decode("utf-8")))
                with sqlite3.connect(self.path) as db:
                    row = db.execute(
                        "SELECT issued_at FROM mirror_receipts WHERE receipt_id=?",
                        (body["receipt_id"],),
                    ).fetchone()
                    if not row or body["issued_at"] > row[0]:
                        db.execute(
                            "INSERT INTO mirror_receipts VALUES(?,?,?,?) "
                            "ON CONFLICT(receipt_id) DO UPDATE SET payload=excluded.payload, received_at=excluded.received_at, issued_at=excluded.issued_at",
                            (body["receipt_id"], message.data, int(time.time()), body["issued_at"]),
                        )
                self.received += 1
            except Exception:
                self.rejected += 1
