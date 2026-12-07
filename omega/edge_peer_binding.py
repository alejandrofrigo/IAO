"""Cryptographic binding between IAOGPT storage identities and libp2p PeerIDs.

A participant node_id is SHA-256(Ed25519 public key). Its libp2p PeerID is
derived from the same Ed25519 public key using libp2p's identity multihash.
This prevents a reward assignment from naming an unrelated network peer.
"""
from __future__ import annotations

import base64
import hashlib
import re
import time
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

DOMAIN = b"IAOGPT_EDGE_PEER_BINDING_V1\\0"
_HEX_32 = re.compile(r"^[a-f0-9]{64}$")
_PEER_ID = re.compile(r"^12D3KooW[1-9A-HJ-NP-Za-km-z]{40,}$")


class PeerBindingError(ValueError):
    """Raised when an Ed25519 identity is not bound to its libp2p PeerID."""


def _base58btc(raw: bytes) -> str:
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    number = int.from_bytes(raw, "big")
    encoded = ""
    while number:
        number, remainder = divmod(number, 58)
        encoded = alphabet[remainder] + encoded
    leading_zeroes = len(raw) - len(raw.lstrip(b"\\0"))
    return "1" * leading_zeroes + (encoded or ("" if leading_zeroes else "1"))


def derive_libp2p_peer_id(public_key: bytes) -> str:
    """Derive the canonical base58btc libp2p PeerID for an Ed25519 public key."""
    if not isinstance(public_key, bytes) or len(public_key) != 32:
        raise PeerBindingError("ED25519_PUBLIC_KEY_INVALID")
    # libp2p protobuf PublicKey { Type=Ed25519(1), Data=<32-byte key> }
    protobuf_key = b"\\x08\\x01\\x12\\x20" + public_key
    # identity multihash (code 0x00) with a one-byte length prefix.
    return _base58btc(b"\\x00" + bytes((len(protobuf_key),)) + protobuf_key)


def canonical_binding_body(binding: dict[str, Any]) -> bytes:
    import json

    body = {
        "issued_at": binding["issued_at"],
        "node_id": binding["node_id"],
        "nonce": binding["nonce"],
        "peer_id": binding["peer_id"],
        "public_key": binding["public_key"],
        "schema": "iaogpt-edge-peer-binding",
        "version": 1,
    }
    return json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def create_peer_binding(
    private_key: Ed25519PrivateKey,
    *,
    nonce: str,
    issued_at: int | None = None,
) -> dict[str, Any]:
    if not isinstance(private_key, Ed25519PrivateKey):
        raise PeerBindingError("ED25519_PRIVATE_KEY_REQUIRED")
    if not _HEX_32.fullmatch(nonce):
        raise PeerBindingError("PEER_BINDING_NONCE_INVALID")
    public_key = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    binding: dict[str, Any] = {
        "schema": "iaogpt-edge-peer-binding",
        "version": 1,
        "node_id": hashlib.sha256(public_key).hexdigest(),
        "public_key": public_key.hex(),
        "peer_id": derive_libp2p_peer_id(public_key),
        "issued_at": int(time.time()) if issued_at is None else issued_at,
        "nonce": nonce,
    }
    binding["signature"] = private_key.sign(
        DOMAIN + canonical_binding_body(binding)
    ).hex()
    return binding


def verify_peer_binding(
    binding: Any,
    *,
    expected_nonce: str,
    now: int | None = None,
    max_clock_skew_seconds: int = 300,
) -> dict[str, Any]:
    required = {
        "schema", "version", "node_id", "public_key", "peer_id",
        "issued_at", "nonce", "signature",
    }
    if not isinstance(binding, dict) or set(binding) != required:
        raise PeerBindingError("PEER_BINDING_SCHEMA_MISMATCH")
    if (
        binding["schema"] != "iaogpt-edge-peer-binding"
        or isinstance(binding["version"], bool) or binding["version"] != 1
        or not isinstance(binding["node_id"], str)
        or not _HEX_32.fullmatch(binding["node_id"])
        or not isinstance(binding["public_key"], str)
        or not _HEX_32.fullmatch(binding["public_key"])
        or not isinstance(binding["peer_id"], str)
        or not _PEER_ID.fullmatch(binding["peer_id"])
        or isinstance(binding["issued_at"], bool)
        or not isinstance(binding["issued_at"], int)
        or not isinstance(binding["nonce"], str)
        or not _HEX_32.fullmatch(binding["nonce"])
        or binding["nonce"] != expected_nonce
        or not isinstance(binding["signature"], str)
        or not re.fullmatch(r"[a-f0-9]{128}", binding["signature"])
    ):
        raise PeerBindingError("PEER_BINDING_INVALID")
    public_key = bytes.fromhex(binding["public_key"])
    if hashlib.sha256(public_key).hexdigest() != binding["node_id"]:
        raise PeerBindingError("PEER_BINDING_NODE_ID_MISMATCH")
    if derive_libp2p_peer_id(public_key) != binding["peer_id"]:
        raise PeerBindingError("PEER_BINDING_PEER_ID_MISMATCH")
    current = int(time.time()) if now is None else now
    if abs(current - binding["issued_at"]) > max_clock_skew_seconds:
        raise PeerBindingError("PEER_BINDING_TIME_INVALID")
    body = {key: value for key, value in binding.items() if key != "signature"}
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            bytes.fromhex(binding["signature"]),
            DOMAIN + canonical_binding_body(body),
        )
    except (InvalidSignature, ValueError):
        raise PeerBindingError("PEER_BINDING_SIGNATURE_INVALID") from None
    return {
        "node_id": binding["node_id"],
        "peer_id": binding["peer_id"],
        "public_key": binding["public_key"],
        "issued_at": binding["issued_at"],
        "nonce": binding["nonce"],
    }
