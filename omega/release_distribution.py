"""Signed, expiring IAOGPT peer-package distribution announcements."""
from __future__ import annotations

import hashlib
import json
import re
import time
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

DOMAIN = b"IAOGPT_PEER_PACKAGE_DISTRIBUTION_V1\x00"
SCHEMA = "IAOGPT_PEER_PACKAGE_DISTRIBUTION_V1"
TOPIC = "/iaogpt/distribution/peer-package/1.0.0"
MAX_TTL_SECONDS = 7 * 24 * 60 * 60
MAX_MESSAGE_BYTES = 16 * 1024


def canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode()


def create_announcement(
    key: Ed25519PrivateKey,
    *,
    version: str,
    commit: str,
    sha256: str,
    package_url: str,
    manifest_url: str,
    onion_url: str | None = None,
    now: int | None = None,
    ttl_seconds: int = 86400,
) -> dict[str, Any]:
    """Create a bounded Ed25519-signed release announcement."""
    issued = int(time.time()) if now is None else now
    if not isinstance(version, str) or not re.fullmatch(
        r"[A-Za-z0-9._+-]{1,80}", version,
    ):
        raise ValueError("RELEASE_VERSION_INVALID")
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40,64}", commit):
        raise ValueError("RELEASE_COMMIT_INVALID")
    if not isinstance(sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", sha256):
        raise ValueError("RELEASE_SHA256_INVALID")
    for value in (package_url, manifest_url):
        if (
            not isinstance(value, str)
            or not value.startswith("https://")
            or len(value) > 2048
        ):
            raise ValueError("RELEASE_URL_INVALID")
    if onion_url is not None and (
        not isinstance(onion_url, str)
        or not re.fullmatch(
            r"http://[a-z2-7]{56}\.onion(?::[0-9]{1,5})?(/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*)?",
            onion_url,
        )
    ):
        raise ValueError("RELEASE_ONION_URL_INVALID")
    if isinstance(ttl_seconds, bool) or not 60 <= ttl_seconds <= MAX_TTL_SECONDS:
        raise ValueError("RELEASE_TTL_INVALID")

    public = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    )
    body = {
        "schema": SCHEMA,
        "version": version,
        "commit": commit,
        "sha256": sha256,
        "package_url": package_url,
        "manifest_url": manifest_url,
        "onion_url": onion_url,
        "issued_at": issued,
        "expires_at": issued + ttl_seconds,
        "publisher_public_key": public.hex(),
        "publisher_id": hashlib.sha256(public).hexdigest()[:16],
    }
    return {
        **body,
        "signature": key.sign(DOMAIN + canonical(body)).hex(),
    }


def verify_announcement(
    document: Any,
    *,
    now: int | None = None,
    trusted_public_keys: set[str] | None = None,
) -> dict[str, Any]:
    """Verify publisher signature, identity binding, content fields and expiry."""
    required = {
        "schema", "version", "commit", "sha256", "package_url",
        "manifest_url", "onion_url", "issued_at", "expires_at",
        "publisher_public_key", "publisher_id", "signature",
    }
    if not isinstance(document, dict) or set(document) != required:
        raise ValueError("RELEASE_ANNOUNCEMENT_FIELDS_INVALID")
    body = {key: value for key, value in document.items() if key != "signature"}
    try:
        public = bytes.fromhex(body["publisher_public_key"])
        if len(public) != 32:
            raise ValueError("RELEASE_PUBLIC_KEY_INVALID")
        Ed25519PublicKey.from_public_bytes(public).verify(
            bytes.fromhex(document["signature"]),
            DOMAIN + canonical(body),
        )
    except Exception as exc:
        raise ValueError("RELEASE_SIGNATURE_INVALID") from exc
    if (
        trusted_public_keys is not None
        and body["publisher_public_key"] not in trusted_public_keys
    ):
        raise ValueError("RELEASE_PUBLISHER_NOT_TRUSTED")
    if (
        body["schema"] != SCHEMA
        or body["publisher_id"] != hashlib.sha256(public).hexdigest()[:16]
    ):
        raise ValueError("RELEASE_IDENTITY_BINDING_INVALID")

    current = int(time.time()) if now is None else now
    issued = body["issued_at"]
    expires = body["expires_at"]
    if (
        isinstance(issued, bool)
        or not isinstance(issued, int)
        or isinstance(expires, bool)
        or not isinstance(expires, int)
        or issued > current + 60
        or expires < current
        or expires <= issued
        or expires - issued > MAX_TTL_SECONDS
    ):
        raise ValueError("RELEASE_ANNOUNCEMENT_EXPIRED_OR_INVALID")
    if (
        not isinstance(body["version"], str)
        or not re.fullmatch(r"[A-Za-z0-9._+-]{1,80}", body["version"])
        or not re.fullmatch(r"[0-9a-f]{40,64}", body["commit"])
        or not re.fullmatch(r"[0-9a-f]{64}", body["sha256"])
        or not isinstance(body["package_url"], str)
        or not body["package_url"].startswith("https://")
        or not isinstance(body["manifest_url"], str)
        or not body["manifest_url"].startswith("https://")
    ):
        raise ValueError("RELEASE_ANNOUNCEMENT_CONTENT_INVALID")
    if body["onion_url"] is not None and (
        not isinstance(body["onion_url"], str)
        or not re.fullmatch(
            r"http://[a-z2-7]{56}\.onion(?::[0-9]{1,5})?(/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*)?",
            body["onion_url"],
        )
    ):
        raise ValueError("RELEASE_ONION_URL_INVALID")
    return body


class ReleaseRecordValidator:
    """Kademlia validator for signed, expiring package announcements."""

    def validate(
        self, key: str, value: bytes, *, now: int | None = None,
    ) -> None:
        if not isinstance(key, str) or not re.fullmatch(
            r"/iaogpt-release/[0-9a-f]{64}", key,
        ):
            raise ValueError("RELEASE_DHT_KEY_INVALID")
        try:
            document = json.loads(value.decode("utf-8"))
        except Exception as exc:
            raise ValueError("RELEASE_DHT_VALUE_INVALID") from exc
        body = verify_announcement(document, now=now)
        if key != "/iaogpt-release/" + body["sha256"]:
            raise ValueError("RELEASE_DHT_KEY_BINDING_INVALID")
        if len(value) > MAX_MESSAGE_BYTES:
            raise ValueError("RELEASE_DHT_VALUE_TOO_LARGE")

    def select(self, key: str, values: list[bytes]) -> int:
        valid: list[tuple[int, int]] = []
        for index, value in enumerate(values):
            try:
                self.validate(key, value)
                document = json.loads(value.decode("utf-8"))
                valid.append((int(document["issued_at"]), index))
            except Exception:
                continue
        if not valid:
            raise ValueError("RELEASE_DHT_NO_VALID_VALUE")
        return max(valid)[1]


class ReleaseGossipBus:
    """Signed package announcements sharing the federation GossipSub router."""

    def __init__(self, host: Any, inbox_path: str, pubsub: Any | None = None):
        import sqlite3
        from pathlib import Path

        self.sqlite3 = sqlite3
        self.path = Path(inbox_path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with sqlite3.connect(self.path) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute(
                "CREATE TABLE IF NOT EXISTS release_announcements ("
                "sha256 TEXT PRIMARY KEY, payload BLOB NOT NULL, "
                "received_at INTEGER NOT NULL)"
            )
        if pubsub is None:
            raise ValueError("RELEASE_GOSSIP_REQUIRES_SHARED_FEDERATION_PUBSUB")
        self.pubsub = pubsub
        self.pubsub.set_topic_validator(
            TOPIC, self._validate_message, is_async_validator=False,
        )
        self.received = 0
        self.rejected = 0
        self.published = 0

    @staticmethod
    def _validate_message(message: Any) -> bool:
        if (
            not getattr(message, "from_id", b"")
            or not getattr(message, "signature", b"")
        ):
            return False
        try:
            verify_announcement(json.loads(message.data.decode("utf-8")))
            return len(message.data) <= MAX_MESSAGE_BYTES
        except Exception:
            return False

    async def subscribe(self) -> Any:
        await self.pubsub.wait_until_ready()
        return await self.pubsub.subscribe(TOPIC)

    async def publish(self, document: dict[str, Any]) -> None:
        verify_announcement(document)
        payload = canonical(document)
        if len(payload) > MAX_MESSAGE_BYTES:
            raise ValueError("RELEASE_ANNOUNCEMENT_TOO_LARGE")
        await self.pubsub.publish(TOPIC, payload)
        self.published += 1

    async def consume_forever(self, subscription: Any) -> None:
        while True:
            message = await subscription.get()
            try:
                body = verify_announcement(json.loads(message.data.decode("utf-8")))
                with self.sqlite3.connect(self.path) as db:
                    db.execute(
                        "INSERT OR IGNORE INTO release_announcements "
                        "VALUES(?,?,?)",
                        (body["sha256"], message.data, int(time.time())),
                    )
                self.received += 1
            except Exception:
                self.rejected += 1
