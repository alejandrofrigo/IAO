"""Offline-verifiable, dual-signed source-loss recovery evidence.

Each peer signs with its node identity and a separate operator-control key.
Distinct operator-control key fingerprints are cryptographically verifiable;
they do not prove distinct human/legal identities.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

DOMAIN = b"IAOGPT_INDEPENDENT_REPLICATION_ATTESTATION_V3\x00"
OPERATOR_CONTROL_DOMAIN = b"IAOGPT_OPERATOR_CONTROL_ATTESTATION_V1\x00"
HEX_64 = re.compile(r"^[0-9a-f]{64}$")
REQUIRED_EVENTS = {
    "source": "source_unavailable_and_plaintext_recovered",
    "replica": "replica_restarted_and_served",
}
_BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BINDING_FIELDS = (
    "challenge_id", "challenge_nonce", "manifest_id", "shard_sha256",
    "expected_plaintext_sha256",
)


def _fail(code: str) -> None:
    raise ValueError(code)


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False,
    ).encode()


def _libp2p_peer_id_from_ed25519_public_key(public_key: bytes) -> str:
    """Derive the canonical identity-multihash PeerID for a libp2p Ed25519 key."""
    if not isinstance(public_key, bytes) or len(public_key) != 32:
        _fail("ATTESTATION_PUBLIC_KEY_INVALID")
    protobuf_key = b"\x08\x01\x12\x20" + public_key
    multihash = b"\x00" + bytes([len(protobuf_key)]) + protobuf_key
    leading_zeroes = len(multihash) - len(multihash.lstrip(b"\x00"))
    number = int.from_bytes(multihash, "big")
    encoded = ""
    while number:
        number, remainder = divmod(number, 58)
        encoded = _BASE58[remainder] + encoded
    return "1" * leading_zeroes + encoded


def create_operator_attestation(
    role: str,
    *,
    peer_key: Ed25519PrivateKey,
    operator_key: Ed25519PrivateKey,
    peer_id: str,
    binding: dict[str, str],
    observed_at: int,
    recovered_plaintext_sha256: str | None = None,
) -> dict[str, Any]:
    """Create a peer-signed and separately operator-key-signed event attestation."""
    if role not in REQUIRED_EVENTS:
        raise ValueError("ATTESTATION_ROLE_INVALID")
    if not isinstance(peer_key, Ed25519PrivateKey) or not isinstance(
        operator_key, Ed25519PrivateKey
    ):
        raise ValueError("ATTESTATION_PRIVATE_KEY_INVALID")
    if not isinstance(binding, dict) or set(binding) != set(BINDING_FIELDS):
        raise ValueError("ATTESTATION_BINDING_INVALID")
    for field in BINDING_FIELDS:
        value = binding[field]
        if not isinstance(value, str) or not value:
            raise ValueError(f"ATTESTATION_BINDING_INVALID:{field}")
    peer_public = peer_key.public_key().public_bytes_raw()
    operator_public = operator_key.public_key().public_bytes_raw()
    if peer_public == operator_public:
        raise ValueError("OPERATOR_CONTROL_KEY_MUST_DIFFER_FROM_PEER_KEY")
    if _libp2p_peer_id_from_ed25519_public_key(peer_public) != peer_id:
        raise ValueError("ATTESTATION_PEER_ID_KEY_MISMATCH")
    if not isinstance(observed_at, int) or isinstance(observed_at, bool) or observed_at <= 0:
        raise ValueError("ATTESTATION_OBSERVED_AT_INVALID")
    body: dict[str, Any] = {
        "schema": "iaogpt-independent-operator-attestation",
        "version": 3,
        "operator_id": hashlib.sha256(operator_public).hexdigest(),
        "peer_id": peer_id,
        "event": REQUIRED_EVENTS[role],
        **binding,
        "observed_at": observed_at,
        "public_key": peer_public.hex(),
        "operator_public_key": operator_public.hex(),
    }
    if role == "source":
        if not isinstance(recovered_plaintext_sha256, str) or not HEX_64.fullmatch(
            recovered_plaintext_sha256
        ):
            raise ValueError("SOURCE_RECOVERED_CONTENT_HASH_INVALID")
        if recovered_plaintext_sha256 != binding["expected_plaintext_sha256"]:
            raise ValueError("SOURCE_RECOVERED_CONTENT_HASH_MISMATCH")
        body["recovered_plaintext_sha256"] = recovered_plaintext_sha256
    operator_signature = operator_key.sign(
        OPERATOR_CONTROL_DOMAIN + _canonical(body)
    ).hex()
    peer_signed_body = {**body, "operator_signature": operator_signature}
    peer_signature = peer_key.sign(DOMAIN + _canonical(peer_signed_body)).hex()
    return {
        **body,
        "operator_signature": operator_signature,
        "signature": peer_signature,
    }


def _verify_attestation(
    att: Any, *, role: str, binding: dict[str, Any],
) -> str:
    if not isinstance(att, dict):
        _fail(f"{role.upper()}_ATTESTATION_MISSING")
    required = {
        "schema", "version", "operator_id", "peer_id", "event",
        "challenge_id", "challenge_nonce", "manifest_id", "shard_sha256",
        "expected_plaintext_sha256", "observed_at", "public_key",
        "operator_public_key", "operator_signature", "signature",
    }
    if role == "source":
        required.add("recovered_plaintext_sha256")
    if set(att) != required:
        _fail(f"{role.upper()}_ATTESTATION_FIELDS_INVALID")
    if (
        att["schema"] != "iaogpt-independent-operator-attestation"
        or att["version"] != 3
    ):
        _fail(f"{role.upper()}_ATTESTATION_SCHEMA_INVALID")
    if att["event"] != REQUIRED_EVENTS[role]:
        _fail(f"{role.upper()}_ATTESTATION_EVENT_INVALID")
    for key in BINDING_FIELDS:
        if att[key] != binding[key]:
            _fail(f"{role.upper()}_ATTESTATION_BINDING_MISMATCH:{key}")
    if role == "source":
        recovered = att["recovered_plaintext_sha256"]
        if not isinstance(recovered, str) or not HEX_64.fullmatch(recovered):
            _fail("SOURCE_RECOVERED_CONTENT_HASH_INVALID")
        if recovered != binding["expected_plaintext_sha256"]:
            _fail("SOURCE_RECOVERED_CONTENT_HASH_MISMATCH")
    if not isinstance(att["observed_at"], int) or isinstance(att["observed_at"], bool) or att["observed_at"] <= 0:
        _fail(f"{role.upper()}_OBSERVED_AT_INVALID")
    for key in ("challenge_nonce", "manifest_id", "shard_sha256", "expected_plaintext_sha256"):
        if not isinstance(att[key], str) or not HEX_64.fullmatch(att[key]):
            _fail(f"{key.upper()}_INVALID")
    try:
        peer_public = bytes.fromhex(att["public_key"])
        operator_public = bytes.fromhex(att["operator_public_key"])
        operator_signature = bytes.fromhex(att["operator_signature"])
        peer_signature = bytes.fromhex(att["signature"])
    except (TypeError, ValueError):
        _fail(f"{role.upper()}_SIGNATURE_ENCODING_INVALID")
    if (
        len(peer_public) != 32 or len(operator_public) != 32
        or len(operator_signature) != 64 or len(peer_signature) != 64
    ):
        _fail(f"{role.upper()}_SIGNATURE_ENCODING_INVALID")
    if peer_public == operator_public:
        _fail(f"{role.upper()}_OPERATOR_CONTROL_KEY_NOT_SEPARATE")
    if hashlib.sha256(operator_public).hexdigest() != att["operator_id"]:
        _fail(f"{role.upper()}_OPERATOR_ID_FINGERPRINT_MISMATCH")
    if att["peer_id"] != binding[f"{role}_peer_id"]:
        _fail(f"{role.upper()}_PEER_ID_MISMATCH")
    if _libp2p_peer_id_from_ed25519_public_key(peer_public) != att["peer_id"]:
        _fail(f"{role.upper()}_PUBLIC_KEY_PEER_ID_MISMATCH")
    unsigned = {
        key: value for key, value in att.items()
        if key not in {"signature", "operator_signature"}
    }
    try:
        Ed25519PublicKey.from_public_bytes(operator_public).verify(
            operator_signature, OPERATOR_CONTROL_DOMAIN + _canonical(unsigned),
        )
    except InvalidSignature:
        _fail(f"{role.upper()}_OPERATOR_CONTROL_SIGNATURE_INVALID")
    peer_signed_body = {**unsigned, "operator_signature": att["operator_signature"]}
    try:
        Ed25519PublicKey.from_public_bytes(peer_public).verify(
            peer_signature, DOMAIN + _canonical(peer_signed_body),
        )
    except InvalidSignature:
        _fail(f"{role.upper()}_SIGNATURE_INVALID")
    return att["operator_id"]


def verify_document(document: Any, *, now: int | None = None) -> dict[str, Any]:
    if (
        not isinstance(document, dict)
        or document.get("schema") != "iaogpt-independent-source-loss-proof"
        or document.get("version") != 3
    ):
        _fail("PROOF_SCHEMA_INVALID")
    binding = {
        "challenge_id": document.get("challenge_id"),
        "challenge_nonce": document.get("challenge_nonce"),
        "manifest_id": document.get("manifest_id"),
        "shard_sha256": document.get("shard_sha256"),
        "expected_plaintext_sha256": document.get("expected_plaintext_sha256"),
        "source_peer_id": document.get("source_peer_id"),
        "replica_peer_id": document.get("replica_peer_id"),
    }
    if any(not isinstance(value, str) or not value for value in binding.values()):
        _fail("PROOF_BINDING_MISSING")
    for key in BINDING_FIELDS[1:]:
        if not HEX_64.fullmatch(binding[key]):
            _fail(f"PROOF_BINDING_INVALID:{key}")
    if binding["source_peer_id"] == binding["replica_peer_id"]:
        _fail("INDEPENDENT_PEERS_REQUIRED")
    source_attestation = document.get("source_attestation")
    replica_attestation = document.get("replica_attestation")
    source_operator = _verify_attestation(source_attestation, role="source", binding=binding)
    replica_operator = _verify_attestation(replica_attestation, role="replica", binding=binding)
    if source_operator == replica_operator:
        _fail("INDEPENDENT_OPERATOR_CONTROL_KEYS_REQUIRED")
    peer_public_keys = {
        source_attestation["public_key"], replica_attestation["public_key"],
    }
    operator_public_keys = {
        source_attestation["operator_public_key"],
        replica_attestation["operator_public_key"],
    }
    if peer_public_keys & operator_public_keys:
        _fail("OPERATOR_CONTROL_KEY_MUST_BE_DISTINCT_FROM_ALL_PEER_KEYS")
    if replica_attestation["observed_at"] > source_attestation["observed_at"]:
        _fail("REPLICA_RESTART_MUST_PRECEDE_SOURCE_RECOVERY")
    current = int(time.time()) if now is None else int(now)
    for role, attestation in (
        ("SOURCE", source_attestation), ("REPLICA", replica_attestation),
    ):
        observed_at = attestation["observed_at"]
        if observed_at > current + 180 or observed_at < current - 7 * 24 * 60 * 60:
            _fail(f"{role}_OPERATOR_ATTESTATION_STALE_OR_FUTURE")
    recovery = document.get("source_loss_recovery")
    if not isinstance(recovery, dict):
        _fail("SOURCE_LOSS_RECOVERY_MISSING")
    if recovery.get("source_was_unavailable") is not True:
        _fail("SOURCE_UNAVAILABILITY_NOT_ATTESTED")
    if recovery.get("replica_restarted") is not True:
        _fail("REPLICA_RESTART_NOT_ATTESTED")
    if recovery.get("manifest_and_ciphertext_fetched_from_replica") is not True:
        _fail("POST_RESTART_REMOTE_FETCH_NOT_ATTESTED")
    recovered_hash = recovery.get("recovered_plaintext_sha256")
    if recovered_hash != source_attestation.get("recovered_plaintext_sha256"):
        _fail("RECOVERED_CONTENT_HASH_NOT_SIGNED")
    if recovered_hash != binding["expected_plaintext_sha256"]:
        _fail("RECOVERED_CONTENT_HASH_MISMATCH")
    return {
        "result": "INDEPENDENT_SOURCE_LOSS_PROOF_VALID",
        "source_peer_id": binding["source_peer_id"],
        "replica_peer_id": binding["replica_peer_id"],
        "source_peer_public_key": source_attestation["public_key"],
        "replica_peer_public_key": replica_attestation["public_key"],
        "source_operator_control_key_id": source_operator,
        "replica_operator_control_key_id": replica_operator,
        "operator_identity_scope": "DISTINCT_CRYPTOGRAPHIC_CONTROL_KEYS_NOT_HUMAN_IDENTITY_UNIQUENESS",
        "manifest_id": binding["manifest_id"],
        "shard_sha256": binding["shard_sha256"],
        "recovered_plaintext_sha256": recovered_hash,
        "worldwide_autonomy_proven": False,
    }
