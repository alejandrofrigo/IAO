"""Platform-neutral signed leases and checkpoints for federated execution.

This module deliberately has no filesystem, process, Linux, SSH, or host-service
dependency. Browser/WASM, Android, desktop, and server participants can implement
the same backend contract while retaining cryptographic fencing and recovery.
"""
from __future__ import annotations

import base64
import hashlib
import json
import time
from typing import Any, Protocol, runtime_checkable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

PROTOCOL = "iaogpt-federated-execution-v1"
MAX_LEASE_TTL_MS = 15 * 60 * 1000
MAX_CLOCK_SKEW_MS = 60 * 1000


class ContractError(ValueError):
    """Raised when a signed federation contract is malformed or invalid."""


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def public_key_b64(private_key: Ed25519PrivateKey) -> str:
    raw = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return base64.b64encode(raw).decode("ascii")


def _decode_key(value: str) -> Ed25519PublicKey:
    try:
        raw = base64.b64decode(value, validate=True)
        if len(raw) != 32:
            raise ValueError
        return Ed25519PublicKey.from_public_bytes(raw)
    except (ValueError, TypeError) as exc:
        raise ContractError("INVALID_ED25519_PUBLIC_KEY") from exc


def _sign(body: dict[str, Any], private_key: Ed25519PrivateKey) -> dict[str, Any]:
    public = public_key_b64(private_key)
    return {
        "body": body,
        "publicKey": public,
        "signature": base64.b64encode(
            private_key.sign(canonical_json(body))
        ).decode("ascii"),
    }


def _verify(envelope: Any, public_key: str) -> dict[str, Any]:
    if not isinstance(envelope, dict) or set(envelope) != {
        "body", "publicKey", "signature"
    }:
        raise ContractError("INVALID_SIGNED_ENVELOPE")
    if envelope["publicKey"] != public_key or not isinstance(envelope["body"], dict):
        raise ContractError("SIGNER_IDENTITY_MISMATCH")
    try:
        signature = base64.b64decode(envelope["signature"], validate=True)
        _decode_key(public_key).verify(signature, canonical_json(envelope["body"]))
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise ContractError("INVALID_ED25519_SIGNATURE") from exc
    return envelope["body"]


def sign_lease(
    *,
    task_id: str,
    lease_id: str,
    issuer_peer_id: str,
    holder_peer_id: str,
    fencing_token: int,
    capability: str,
    policy_digest: str,
    issued_at_ms: int,
    expires_at_ms: int,
    private_key: Ed25519PrivateKey,
    consent_digest: str | None = None,
) -> dict[str, Any]:
    body = {
        "protocol": PROTOCOL,
        "kind": "lease",
        "taskId": task_id,
        "leaseId": lease_id,
        "issuerPeerId": issuer_peer_id,
        "holderPeerId": holder_peer_id,
        "fencingToken": fencing_token,
        "capability": capability,
        "policyDigest": policy_digest,
        "issuedAt": issued_at_ms,
        "expiresAt": expires_at_ms,
        "consentDigest": consent_digest,
    }
    return _sign(body, private_key)


def verify_lease(
    envelope: Any,
    *,
    trusted_issuer_public_key: str,
    expected_holder_peer_id: str | None = None,
    required_capability: str | None = None,
    now_ms: int | None = None,
    max_ttl_ms: int = MAX_LEASE_TTL_MS,
) -> dict[str, Any]:
    body = _verify(envelope, trusted_issuer_public_key)
    now = int(time.time() * 1000) if now_ms is None else now_ms
    issued, expires, token = (
        body.get("issuedAt"), body.get("expiresAt"), body.get("fencingToken")
    )
    if body.get("protocol") != PROTOCOL or body.get("kind") != "lease":
        raise ContractError("LEASE_PROTOCOL_MISMATCH")
    required_strings = (
        "taskId", "leaseId", "issuerPeerId", "holderPeerId", "capability",
        "policyDigest",
    )
    if any(not isinstance(body.get(key), str) or not body[key] for key in required_strings):
        raise ContractError("LEASE_FIELDS_INVALID")
    if isinstance(token, bool) or not isinstance(token, int) or token < 1:
        raise ContractError("LEASE_FENCING_TOKEN_INVALID")
    if (
        isinstance(issued, bool) or not isinstance(issued, int)
        or isinstance(expires, bool) or not isinstance(expires, int)
        or issued > now + MAX_CLOCK_SKEW_MS
        or expires <= now or expires <= issued
        or expires - issued > max_ttl_ms
    ):
        raise ContractError("LEASE_EXPIRED_OR_INVALID")
    if expected_holder_peer_id and body["holderPeerId"] != expected_holder_peer_id:
        raise ContractError("LEASE_HOLDER_MISMATCH")
    if required_capability and body["capability"] != required_capability:
        raise ContractError("LEASE_CAPABILITY_MISMATCH")
    return body


def sign_checkpoint(
    *,
    task_id: str,
    lease_id: str,
    holder_peer_id: str,
    fencing_token: int,
    sequence: int,
    state_cid: str,
    state_digest: str,
    created_at_ms: int,
    private_key: Ed25519PrivateKey,
) -> dict[str, Any]:
    body = {
        "protocol": PROTOCOL,
        "kind": "checkpoint",
        "taskId": task_id,
        "leaseId": lease_id,
        "holderPeerId": holder_peer_id,
        "fencingToken": fencing_token,
        "sequence": sequence,
        "stateCid": state_cid,
        "stateDigest": state_digest,
        "createdAt": created_at_ms,
    }
    return _sign(body, private_key)


def verify_checkpoint(
    envelope: Any,
    *,
    holder_public_key: str,
    lease: dict[str, Any],
    now_ms: int | None = None,
) -> dict[str, Any]:
    body = _verify(envelope, holder_public_key)
    now = int(time.time() * 1000) if now_ms is None else now_ms
    if body.get("protocol") != PROTOCOL or body.get("kind") != "checkpoint":
        raise ContractError("CHECKPOINT_PROTOCOL_MISMATCH")
    for key in ("taskId", "leaseId", "holderPeerId", "fencingToken"):
        lease_key = {
            "taskId": "taskId", "leaseId": "leaseId",
            "holderPeerId": "holderPeerId", "fencingToken": "fencingToken",
        }[key]
        if body.get(key) != lease.get(lease_key):
            raise ContractError("CHECKPOINT_LEASE_BINDING_MISMATCH")
    sequence = body.get("sequence")
    created = body.get("createdAt")
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise ContractError("CHECKPOINT_SEQUENCE_INVALID")
    if isinstance(created, bool) or not isinstance(created, int) or created > now + MAX_CLOCK_SKEW_MS:
        raise ContractError("CHECKPOINT_TIMESTAMP_INVALID")
    cid, digest = body.get("stateCid"), body.get("stateDigest")
    if not isinstance(cid, str) or not cid.startswith("sha256:"):
        raise ContractError("CHECKPOINT_CID_INVALID")
    if not isinstance(digest, str) or len(digest) != 64:
        raise ContractError("CHECKPOINT_DIGEST_INVALID")
    try:
        int(digest, 16)
    except ValueError as exc:
        raise ContractError("CHECKPOINT_DIGEST_INVALID") from exc
    if cid != "sha256:" + digest:
        raise ContractError("CHECKPOINT_CONTENT_ADDRESS_MISMATCH")
    if created > int(lease.get("expiresAt", 0)):
        raise ContractError("CHECKPOINT_AFTER_LEASE_EXPIRY")
    return body


@runtime_checkable
class LeaseCheckpointBackend(Protocol):
    """Replicated backend contract; implementations enforce monotonic fencing."""

    def claim(self, task_id: str, participant_peer_id: str) -> dict[str, Any] | None: ...
    def renew(self, signed_lease: dict[str, Any]) -> dict[str, Any] | None: ...
    def commit_checkpoint(
        self, signed_lease: dict[str, Any], signed_checkpoint: dict[str, Any]
    ) -> bool: ...
    def latest_checkpoint(self, task_id: str) -> dict[str, Any] | None: ...
    def release(self, signed_lease: dict[str, Any]) -> bool: ...


@runtime_checkable
class ParticipantExecutor(Protocol):
    """Portable execution surface implemented by browser/WASM/mobile/desktop peers."""

    def capabilities(self) -> set[str]: ...
    def execute(
        self, capability: str, payload: dict[str, Any],
        checkpoint: dict[str, Any] | None,
    ) -> dict[str, Any]: ...


def content_digest(payload: bytes) -> str:
    """Return the SHA-256 digest used by checkpoint content addressing."""
    return hashlib.sha256(payload).hexdigest()
