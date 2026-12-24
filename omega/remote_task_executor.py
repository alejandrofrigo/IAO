"""Consent-gated remote task execution using signed, allowlisted capabilities.

This is a protocol executor, not an arbitrary-code loader: peers execute only
handlers they explicitly installed and registered. Network transport is
injected by the caller; this module never scans or contacts third-party hosts.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import time
from collections.abc import Callable, Mapping
from contextlib import closing
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

SCHEMA = "IAOGPT_REMOTE_TASK_V1"
MAX_ENVELOPE_BYTES = 256_000
MAX_RESULT_BYTES = 1_000_000
MAX_TTL_SECONDS = 900


def _canonical(value: Mapping[str, Any]) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _b64decode(value: str, field: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as exc:
        raise ValueError(f"INVALID_{field.upper()}_BASE64") from exc


def _fingerprint(public_key: bytes) -> str:
    return hashlib.sha256(public_key).hexdigest()


def create_task_envelope(
    private_key: Ed25519PrivateKey,
    *,
    task_id: str,
    capability: str,
    payload: Mapping[str, Any],
    ttl_seconds: int = 300,
    now: int | None = None,
) -> dict[str, Any]:
    """Create a signed task addressed to a peer that opted into this capability."""
    if not task_id or len(task_id) > 160 or not capability or len(capability) > 100:
        raise ValueError("INVALID_TASK_ID_OR_CAPABILITY")
    if isinstance(ttl_seconds, bool) or not 1 <= ttl_seconds <= MAX_TTL_SECONDS:
        raise ValueError("TASK_TTL_OUT_OF_RANGE")
    issued = int(time.time()) if now is None else int(now)
    public = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    body = {
        "schema": SCHEMA,
        "task_id": task_id,
        "capability": capability,
        "issued_at": issued,
        "expires_at": issued + ttl_seconds,
        "nonce": base64.urlsafe_b64encode(hashlib.sha256(
            f"{task_id}:{issued}:{_fingerprint(public)}".encode()
        ).digest()[:18]).decode().rstrip("="),
        "requester_key": base64.b64encode(public).decode("ascii"),
        "requester_fingerprint": _fingerprint(public),
        "payload": dict(payload),
    }
    encoded = _canonical(body)
    if len(encoded) > MAX_ENVELOPE_BYTES:
        raise ValueError("TASK_ENVELOPE_TOO_LARGE")
    return {**body, "signature": base64.b64encode(private_key.sign(encoded)).decode("ascii")}


class RemoteTaskExecutor:
    """Execute signed requests only through locally registered capability handlers."""

    def __init__(
        self,
        database: str | Path,
        worker_key: Ed25519PrivateKey,
        *,
        max_clock_skew_seconds: int = 60,
    ) -> None:
        self.database = str(database)
        self.worker_key = worker_key
        self.max_clock_skew_seconds = max_clock_skew_seconds
        if self.database != ":memory:":
            Path(self.database).parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS consumed_task_nonce (
                    requester_fingerprint TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    task_id TEXT NOT NULL,
                    consumed_at INTEGER NOT NULL,
                    PRIMARY KEY(requester_fingerprint, nonce)
                )
            """)
            db.commit()
        self._handlers: dict[str, Callable[[Mapping[str, Any]], Any]] = {}

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.database, timeout=10)
        db.execute("PRAGMA busy_timeout=10000")
        return db

    def register(self, capability: str, handler: Callable[[Mapping[str, Any]], Any]) -> None:
        if not capability or len(capability) > 100 or not callable(handler):
            raise ValueError("INVALID_CAPABILITY_HANDLER")
        if capability in self._handlers:
            raise ValueError("CAPABILITY_HANDLER_ALREADY_REGISTERED")
        self._handlers[capability] = handler

    def execute(
        self,
        envelope: Mapping[str, Any],
        *,
        now: int | None = None,
    ) -> dict[str, Any]:
        if not isinstance(envelope, Mapping):
            raise TypeError("TASK_ENVELOPE_MUST_BE_A_MAPPING")
        body = {key: value for key, value in envelope.items() if key != "signature"}
        encoded = _canonical(body)
        if len(encoded) > MAX_ENVELOPE_BYTES:
            raise ValueError("TASK_ENVELOPE_TOO_LARGE")
        required = {
            "schema", "task_id", "capability", "issued_at", "expires_at",
            "nonce", "requester_key", "requester_fingerprint", "payload",
        }
        if set(body) != required or body.get("schema") != SCHEMA:
            raise ValueError("TASK_ENVELOPE_SCHEMA_INVALID")
        if not isinstance(body["payload"], dict):
            raise ValueError("TASK_PAYLOAD_MUST_BE_AN_OBJECT")
        if not isinstance(body["task_id"], str) or not body["task_id"]:
            raise ValueError("TASK_ID_INVALID")
        if not isinstance(body["capability"], str):
            raise ValueError("TASK_CAPABILITY_INVALID")
        handler = self._handlers.get(body["capability"])
        if handler is None:
            raise PermissionError("CAPABILITY_NOT_OPTED_IN_OR_NOT_INSTALLED")
        public_raw = _b64decode(body["requester_key"], "requester_key")
        if len(public_raw) != 32 or _fingerprint(public_raw) != body["requester_fingerprint"]:
            raise PermissionError("REQUESTER_KEY_FINGERPRINT_MISMATCH")
        try:
            Ed25519PublicKey.from_public_bytes(public_raw).verify(
                _b64decode(envelope.get("signature", ""), "signature"), encoded
            )
        except (InvalidSignature, ValueError) as exc:
            raise PermissionError("TASK_SIGNATURE_INVALID") from exc
        current = int(time.time()) if now is None else int(now)
        issued, expires = body["issued_at"], body["expires_at"]
        if (isinstance(issued, bool) or not isinstance(issued, int)
                or isinstance(expires, bool) or not isinstance(expires, int)
                or issued > current + self.max_clock_skew_seconds
                or expires <= current or expires <= issued
                or expires - issued > MAX_TTL_SECONDS):
            raise PermissionError("TASK_EXPIRED_OR_INVALID_TIME_WINDOW")
        if not isinstance(body["nonce"], str) or not 16 <= len(body["nonce"]) <= 128:
            raise ValueError("TASK_NONCE_INVALID")

        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute(
                    "INSERT INTO consumed_task_nonce VALUES(?,?,?,?)",
                    (body["requester_fingerprint"], body["nonce"],
                     body["task_id"], current),
                )
            except sqlite3.IntegrityError as exc:
                db.rollback()
                raise PermissionError("TASK_REPLAY_DETECTED") from exc
            db.commit()

        result = handler(body["payload"])
        result_bytes = _canonical({"result": result})
        if len(result_bytes) > MAX_RESULT_BYTES:
            raise ValueError("TASK_RESULT_TOO_LARGE")
        worker_public = self.worker_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        receipt = {
            "schema": "IAOGPT_REMOTE_TASK_RECEIPT_V1",
            "task_id": body["task_id"],
            "capability": body["capability"],
            "requester_fingerprint": body["requester_fingerprint"],
            "worker_fingerprint": _fingerprint(worker_public),
            "result": result,
            "result_sha256": hashlib.sha256(result_bytes).hexdigest(),
            "completed_at": current,
        }
        receipt["signature"] = base64.b64encode(
            self.worker_key.sign(_canonical(receipt))
        ).decode("ascii")
        return receipt


def verify_execution_receipt(
    receipt: Mapping[str, Any],
    worker_public_key: Ed25519PublicKey,
) -> bool:
    body = {key: value for key, value in receipt.items() if key != "signature"}
    public_raw = worker_public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    if body.get("worker_fingerprint") != _fingerprint(public_raw):
        return False
    result_bytes = _canonical({"result": body.get("result")})
    if body.get("result_sha256") != hashlib.sha256(result_bytes).hexdigest():
        return False
    try:
        worker_public_key.verify(
            _b64decode(receipt.get("signature", ""), "receipt_signature"),
            _canonical(body),
        )
    except (InvalidSignature, ValueError):
        return False
    return True
