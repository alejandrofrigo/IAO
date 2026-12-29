"""Signed aliases between a canonical IAOGPT identity and native transport IDs."""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import time
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

SCHEMA = "IAOGPT_TRANSPORT_IDENTITY_BINDING_V1"
DOMAIN = b"IAOGPT_TRANSPORT_IDENTITY_BINDING_V1\\x00"
MAX_CLOCK_SKEW_SECONDS = 180
MAX_BINDING_TTL_SECONDS = 24 * 60 * 60
_TRANSPORT_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_NODE_ID_RE = re.compile(r"^[0-9a-f]{16}$")
_NONCE_RE = re.compile(r"^[0-9a-f]{64}$")


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _node_id(public_raw: bytes) -> str:
    return hashlib.sha256(public_raw).hexdigest()[:16]


def create_transport_identity_binding(
    key: Ed25519PrivateKey,
    *,
    transport_id: str,
    transport_peer_id: str,
    now: int | None = None,
) -> dict[str, Any]:
    """Create a signed alias; it grants no membership or capabilities."""
    if (not isinstance(transport_id, str)
            or not _TRANSPORT_RE.fullmatch(transport_id)
            or not isinstance(transport_peer_id, str)
            or not 1 <= len(transport_peer_id) <= 512
            or any(ord(char) < 33 or ord(char) > 126 for char in transport_peer_id)):
        raise ValueError("TRANSPORT_IDENTITY_BINDING_FIELDS_INVALID")
    public_raw = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    )
    issued_at = int(time.time()) if now is None else int(now)
    body = {
        "schema": SCHEMA,
        "version": 1,
        "node_id": _node_id(public_raw),
        "public_key": public_raw.hex(),
        "transport_id": transport_id,
        "transport_peer_id": transport_peer_id,
        "issued_at": issued_at,
        "nonce": secrets.token_hex(32),
    }
    return {
        **body,
        "signature": key.sign(DOMAIN + _canonical(body)).hex(),
    }


def verify_transport_identity_binding(
    binding: Any,
    *,
    expected_transport_id: str | None = None,
    expected_transport_peer_id: str | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Verify a signed transport alias independently of transport reachability."""
    required = {
        "schema", "version", "node_id", "public_key", "transport_id",
        "transport_peer_id", "issued_at", "nonce", "signature",
    }
    if not isinstance(binding, dict) or set(binding) != required:
        raise ValueError("TRANSPORT_IDENTITY_BINDING_INVALID")
    public_hex = binding.get("public_key")
    signature_hex = binding.get("signature")
    if (binding.get("schema") != SCHEMA or binding.get("version") != 1
            or not isinstance(public_hex, str)
            or not isinstance(signature_hex, str)):
        raise ValueError("TRANSPORT_IDENTITY_BINDING_FIELDS_INVALID")
    try:
        public_raw = bytes.fromhex(public_hex)
        signature = bytes.fromhex(signature_hex)
        if len(public_raw) != 32 or len(signature) != 64:
            raise ValueError("TRANSPORT_IDENTITY_BINDING_KEY_OR_SIGNATURE_INVALID")
        body = {name: value for name, value in binding.items() if name != "signature"}
        Ed25519PublicKey.from_public_bytes(public_raw).verify(
            signature, DOMAIN + _canonical(body),
        )
    except (ValueError, TypeError, InvalidSignature) as exc:
        raise ValueError("TRANSPORT_IDENTITY_BINDING_SIGNATURE_INVALID") from exc

    transport_id = binding["transport_id"]
    transport_peer_id = binding["transport_peer_id"]
    issued_at = binding["issued_at"]
    current = int(time.time()) if now is None else int(now)
    if (
        not isinstance(transport_id, str) or not _TRANSPORT_RE.fullmatch(transport_id)
        or not isinstance(transport_peer_id, str)
        or not 1 <= len(transport_peer_id) <= 512
        or any(ord(char) < 33 or ord(char) > 126 for char in transport_peer_id)
        or not isinstance(binding["node_id"], str)
        or not _NODE_ID_RE.fullmatch(binding["node_id"])
        or binding["node_id"] != _node_id(public_raw)
        or isinstance(issued_at, bool) or not isinstance(issued_at, int)
        or abs(current - issued_at) > MAX_CLOCK_SKEW_SECONDS
        or not isinstance(binding["nonce"], str)
        or not _NONCE_RE.fullmatch(binding["nonce"])
    ):
        raise ValueError("TRANSPORT_IDENTITY_BINDING_CLAIMS_INVALID")
    if expected_transport_id is not None and transport_id != expected_transport_id:
        raise ValueError("TRANSPORT_IDENTITY_BINDING_TRANSPORT_MISMATCH")
    if (expected_transport_peer_id is not None
            and transport_peer_id != expected_transport_peer_id):
        raise ValueError("TRANSPORT_IDENTITY_BINDING_PEER_MISMATCH")
    return {
        **body,
        "signature": signature_hex,
        "binding_digest": hashlib.sha256(DOMAIN + _canonical(body) + signature).hexdigest(),
        "expires_at": issued_at + MAX_BINDING_TTL_SECONDS,
    }
