"""Persistent, independently identified Xandita libp2p host.

This runtime deliberately does not claim federation membership. It owns a
persistent libp2p transport identity and a separately persisted Ed25519
application-signing key. BASIC admission remains blocked until a scoped,
bilateral consent/lease protocol is implemented and verified.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import stat
import tempfile
import time
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

STATUS_SCHEMA = "IAOGPT_XANDITA_RUNTIME_STATUS_V1"
STATUS_DOMAIN = b"IAOGPT_XANDITA_RUNTIME_STATUS_V1\x00"
CONSENT_SCHEMA = "IAOGPT_XANDITA_BILATERAL_CONSENT_V1"
CONSENT_DOMAIN = b"IAOGPT_XANDITA_BILATERAL_CONSENT_V1\x00"
MAX_CONSENT_LEASE_SECONDS = 86400


TRANSPORT_BINDING_SCHEMA = "IAOGPT_XANDITA_TRANSPORT_BINDING_V1"
TRANSPORT_BINDING_DOMAIN = b"IAOGPT_XANDITA_TRANSPORT_BINDING_V1\x00"


def _peer_id_embedded_public_key(peer_id: str) -> bytes:
    """Return the public key embedded in an identity-multihash libp2p PeerID."""
    from libp2p.peer.id import ID

    parsed = ID.from_base58(peer_id)
    public = parsed.extract_public_key()
    if public is None:
        raise ValueError("XANDITA_TRANSPORT_PEER_ID_KEY_NOT_EMBEDDED")
    return public.serialize()


def create_transport_identity_binding(
    signing_key: Ed25519PrivateKey, *, peer_id: str,
    transport_public_key: bytes, created_at: int | None = None,
) -> dict[str, Any]:
    """Bind Xandita's app identity to the public key cryptographically encoded in PeerID."""
    if not isinstance(transport_public_key, bytes) or not transport_public_key:
        raise ValueError("XANDITA_TRANSPORT_PUBLIC_KEY_INVALID")
    if _peer_id_embedded_public_key(peer_id) != transport_public_key:
        raise ValueError("XANDITA_TRANSPORT_PEER_ID_KEY_MISMATCH")
    identity = _public_identity(signing_key)
    body = {
        "schema": TRANSPORT_BINDING_SCHEMA,
        **identity,
        "libp2p_peer_id": peer_id,
        "transport_public_key": transport_public_key.hex(),
        "created_at": int(time.time()) if created_at is None else created_at,
    }
    return {**body, "signature": signing_key.sign(
        TRANSPORT_BINDING_DOMAIN + _canonical(body)
    ).hex()}


def verify_transport_identity_binding(
    document: Any, *, now: int | None = None,
) -> bool:
    required = {
        "schema", "node_id", "public_key", "libp2p_peer_id",
        "transport_public_key", "created_at", "signature",
    }
    if not isinstance(document, dict) or set(document) != required:
        return False
    if document.get("schema") != TRANSPORT_BINDING_SCHEMA:
        return False
    try:
        public = bytes.fromhex(document["public_key"])
        transport_public = bytes.fromhex(document["transport_public_key"])
        signature = bytes.fromhex(document["signature"])
        created_at = document["created_at"]
        if len(public) != 32 or not transport_public:
            return False
        if (isinstance(created_at, bool) or not isinstance(created_at, int)
                or abs((int(time.time()) if now is None else int(now)) - created_at) > 86400):
            return False
        if hashlib.sha256(public).hexdigest()[:16] != document["node_id"]:
            return False
        body = {key: value for key, value in document.items() if key != "signature"}
        Ed25519PublicKey.from_public_bytes(public).verify(
            signature, TRANSPORT_BINDING_DOMAIN + _canonical(body),
        )
        return _peer_id_embedded_public_key(document["libp2p_peer_id"]) == transport_public
    except (InvalidSignature, TypeError, ValueError, KeyError):
        return False



AUTH_CHALLENGE_SCHEMA = "IAOGPT_XANDITA_AUTH_CHALLENGE_V1"
AUTH_RESPONSE_SCHEMA = "IAOGPT_XANDITA_AUTH_RESPONSE_V1"
AUTH_CHALLENGE_DOMAIN = b"IAOGPT_XANDITA_AUTH_CHALLENGE_V1\x00"
AUTH_RESPONSE_DOMAIN = b"IAOGPT_XANDITA_AUTH_RESPONSE_V1\x00"
MAX_AUTH_CHALLENGE_SECONDS = 120


def create_auth_challenge(
    key: Ed25519PrivateKey, *, local_peer_id: str,
    remote_node_id: str, remote_public_key: str, remote_peer_id: str,
    issued_at: int | None = None, lifetime_seconds: int = 60,
) -> dict[str, Any]:
    """Create a signed, short-lived nonce challenge for one expected peer."""
    try:
        remote_raw = bytes.fromhex(remote_public_key)
    except (TypeError, ValueError) as exc:
        raise ValueError("XANDITA_AUTH_REMOTE_KEY_INVALID") from exc
    if (len(remote_raw) != 32
            or hashlib.sha256(remote_raw).hexdigest()[:16] != remote_node_id):
        raise ValueError("XANDITA_AUTH_REMOTE_IDENTITY_INVALID")
    if (not isinstance(local_peer_id, str) or not local_peer_id
            or not isinstance(remote_peer_id, str) or not remote_peer_id
            or local_peer_id == remote_peer_id):
        raise ValueError("XANDITA_AUTH_PEER_BINDING_INVALID")
    if (isinstance(lifetime_seconds, bool) or not isinstance(lifetime_seconds, int)
            or not 1 <= lifetime_seconds <= MAX_AUTH_CHALLENGE_SECONDS):
        raise ValueError("XANDITA_AUTH_LIFETIME_INVALID")
    issued = int(time.time()) if issued_at is None else issued_at
    if isinstance(issued, bool) or not isinstance(issued, int):
        raise ValueError("XANDITA_AUTH_TIME_INVALID")
    local = _public_identity(key)
    body = {
        "schema": AUTH_CHALLENGE_SCHEMA,
        "challenge_id": secrets.token_hex(16),
        "nonce": secrets.token_hex(32),
        "initiator_node_id": local["node_id"],
        "initiator_public_key": local["public_key"],
        "initiator_peer_id": local_peer_id,
        "responder_node_id": remote_node_id,
        "responder_public_key": remote_public_key,
        "responder_peer_id": remote_peer_id,
        "issued_at": issued,
        "expires_at": issued + lifetime_seconds,
    }
    return {**body, "signature": key.sign(
        AUTH_CHALLENGE_DOMAIN + _canonical(body)
    ).hex()}


def _verify_auth_challenge(
    challenge: Any, *, now: int,
) -> dict[str, Any]:
    required = {
        "schema", "challenge_id", "nonce", "initiator_node_id",
        "initiator_public_key", "initiator_peer_id", "responder_node_id",
        "responder_public_key", "responder_peer_id", "issued_at",
        "expires_at", "signature",
    }
    if not isinstance(challenge, dict) or set(challenge) != required:
        raise ValueError("XANDITA_AUTH_CHALLENGE_INVALID")
    body = {k: v for k, v in challenge.items() if k != "signature"}
    try:
        public = bytes.fromhex(body["initiator_public_key"])
        signature = bytes.fromhex(challenge["signature"])
        responder_public = bytes.fromhex(body["responder_public_key"])
        if len(public) != 32 or len(responder_public) != 32:
            raise ValueError("invalid key")
        if hashlib.sha256(public).hexdigest()[:16] != body["initiator_node_id"]:
            raise ValueError("invalid initiator identity")
        if hashlib.sha256(responder_public).hexdigest()[:16] != body["responder_node_id"]:
            raise ValueError("invalid responder identity")
        Ed25519PublicKey.from_public_bytes(public).verify(
            signature, AUTH_CHALLENGE_DOMAIN + _canonical(body),
        )
    except Exception as exc:
        raise ValueError("XANDITA_AUTH_CHALLENGE_SIGNATURE_INVALID") from exc
    issued, expires = body["issued_at"], body["expires_at"]
    if (
        body["schema"] != AUTH_CHALLENGE_SCHEMA
        or not isinstance(body["challenge_id"], str)
        or not re.fullmatch(r"[0-9a-f]{32}", body["challenge_id"])
        or not isinstance(body["nonce"], str)
        or not re.fullmatch(r"[0-9a-f]{64}", body["nonce"])
        or not isinstance(body["initiator_peer_id"], str)
        or not body["initiator_peer_id"]
        or not isinstance(body["responder_peer_id"], str)
        or not body["responder_peer_id"]
        or body["initiator_peer_id"] == body["responder_peer_id"]
        or isinstance(issued, bool) or not isinstance(issued, int)
        or isinstance(expires, bool) or not isinstance(expires, int)
        or issued > now + 15 or expires <= now
        or expires <= issued or expires - issued > MAX_AUTH_CHALLENGE_SECONDS
    ):
        raise ValueError("XANDITA_AUTH_CHALLENGE_EXPIRED_OR_INVALID")
    return body


def create_auth_response(
    key: Ed25519PrivateKey, challenge: Any, *, local_peer_id: str,
    now: int | None = None,
) -> dict[str, Any]:
    """Sign a nonce response only when the challenge names this local identity."""
    current = int(time.time()) if now is None else int(now)
    body = _verify_auth_challenge(challenge, now=current)
    local = _public_identity(key)
    if (body["responder_node_id"] != local["node_id"]
            or body["responder_public_key"] != local["public_key"]
            or body["responder_peer_id"] != local_peer_id):
        raise ValueError("XANDITA_AUTH_CHALLENGE_NOT_FOR_THIS_PEER")
    response_body = {
        "schema": AUTH_RESPONSE_SCHEMA,
        "challenge_id": body["challenge_id"],
        "nonce": body["nonce"],
        "challenge_hash": hashlib.sha256(_canonical(body)).hexdigest(),
        "responder_node_id": local["node_id"],
        "responder_public_key": local["public_key"],
        "responder_peer_id": local_peer_id,
        "responded_at": current,
    }
    return {**response_body, "signature": key.sign(
        AUTH_RESPONSE_DOMAIN + _canonical(response_body)
    ).hex()}


def verify_auth_response(
    challenge: Any, response: Any, *,
    expected_responder_node_id: str, expected_responder_peer_id: str,
    now: int | None = None,
) -> bool:
    """Verify the signed nonce response; caller must persist used challenge IDs."""
    current = int(time.time()) if now is None else int(now)
    try:
        body = _verify_auth_challenge(challenge, now=current)
        required = {
            "schema", "challenge_id", "nonce", "challenge_hash",
            "responder_node_id", "responder_public_key", "responder_peer_id",
            "responded_at", "signature",
        }
        if not isinstance(response, dict) or set(response) != required:
            return False
        unsigned = {k: v for k, v in response.items() if k != "signature"}
        public = bytes.fromhex(response["responder_public_key"])
        if len(public) != 32:
            return False
        responded_at = response["responded_at"]
        if (isinstance(responded_at, bool) or not isinstance(responded_at, int)
                or abs(current - responded_at) > MAX_AUTH_CHALLENGE_SECONDS):
            return False
        if (
            response["schema"] != AUTH_RESPONSE_SCHEMA
            or response["challenge_id"] != body["challenge_id"]
            or response["nonce"] != body["nonce"]
            or response["challenge_hash"] != hashlib.sha256(_canonical(body)).hexdigest()
            or response["responder_node_id"] != expected_responder_node_id
            or response["responder_peer_id"] != expected_responder_peer_id
            or response["responder_node_id"] != body["responder_node_id"]
            or response["responder_peer_id"] != body["responder_peer_id"]
            or hashlib.sha256(public).hexdigest()[:16] != expected_responder_node_id
            or public.hex() != body["responder_public_key"]
        ):
            return False
        Ed25519PublicKey.from_public_bytes(public).verify(
            bytes.fromhex(response["signature"]),
            AUTH_RESPONSE_DOMAIN + _canonical(unsigned),
        )
        return True
    except (InvalidSignature, TypeError, ValueError, KeyError):
        return False


def consume_auth_response_once(
    receipt_directory: str | Path, challenge: Any, response: Any, *,
    expected_responder_node_id: str, expected_responder_peer_id: str,
    now: int | None = None,
) -> bool:
    """Verify and durably consume a challenge ID exactly once on this state store.

    Atomic directory creation prevents two concurrent local callers from
    accepting the same challenge. A separate store is required per peer
    identity; this is not a distributed consensus or cross-host replay guard.
    """
    current = int(time.time()) if now is None else int(now)
    if not verify_auth_response(
        challenge, response,
        expected_responder_node_id=expected_responder_node_id,
        expected_responder_peer_id=expected_responder_peer_id,
        now=current,
    ):
        return False
    challenge_id = challenge["challenge_id"]
    root = Path(receipt_directory)
    _ensure_private_dir(root)
    receipt_dir = root / challenge_id
    try:
        os.mkdir(receipt_dir, 0o700)
    except FileExistsError:
        return False
    except OSError as exc:
        raise RuntimeError("XANDITA_AUTH_REPLAY_STORE_UNAVAILABLE") from exc
    try:
        os.chmod(receipt_dir, 0o700)
        record = {
            "schema": "IAOGPT_XANDITA_AUTH_RECEIPT_V1",
            "challenge_id": challenge_id,
            "challenge_hash": hashlib.sha256(
                _canonical({k: v for k, v in challenge.items() if k != "signature"})
            ).hexdigest(),
            "response_hash": hashlib.sha256(_canonical(response)).hexdigest(),
            "consumed_at": current,
        }
        path = receipt_dir / "receipt.json"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(record, stream, sort_keys=True, separators=(",", ":"))
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        dir_fd = os.open(receipt_dir, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
        return True
    except Exception:
        try:
            (receipt_dir / "receipt.json").unlink(missing_ok=True)
            receipt_dir.rmdir()
        except OSError:
            pass
        raise

def _state_dir() -> Path:
    configured = os.environ.get("IAO_STATE_DIR")
    root = Path(configured).expanduser() if configured else Path.home() / ".iao"
    return root / "xandita"


def _ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink() or not path.is_dir():
        raise RuntimeError("XANDITA_STATE_DIRECTORY_REFUSED")
    os.chmod(path, 0o700)
    if stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise RuntimeError("XANDITA_STATE_DIRECTORY_PERMISSIONS_INVALID")


def _read_private_key(path: Path) -> Ed25519PrivateKey:
    if path.is_symlink() or not path.is_file():
        raise RuntimeError("XANDITA_SIGNING_KEY_PATH_REFUSED")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise RuntimeError("XANDITA_SIGNING_KEY_PATH_REFUSED") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise RuntimeError("XANDITA_SIGNING_KEY_PATH_REFUSED")
        os.fchmod(fd, 0o600)
        raw = os.read(fd, 33)
    finally:
        os.close(fd)
    if len(raw) != 32:
        raise RuntimeError("XANDITA_SIGNING_KEY_INVALID")
    return Ed25519PrivateKey.from_private_bytes(raw)


def load_or_create_signing_key(path: str | Path) -> Ed25519PrivateKey:
    """Load or atomically create Xandita's independent Ed25519 signing key."""
    target = Path(path)
    _ensure_private_dir(target.parent)
    if target.exists() or target.is_symlink():
        return _read_private_key(target)

    raw = secrets.token_bytes(32)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(target, flags, 0o600)
    except FileExistsError:
        return _read_private_key(target)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(fd)
    return Ed25519PrivateKey.from_private_bytes(raw)


def _public_identity(key: Ed25519PrivateKey) -> dict[str, str]:
    public = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    )
    return {
        "node_id": hashlib.sha256(public).hexdigest()[:16],
        "public_key": public.hex(),
    }


def _canonical(document: dict[str, Any]) -> bytes:
    return json.dumps(
        document, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")


def create_signed_status(
    key: Ed25519PrivateKey, *, peer_id: str, runtime_state: str,
    listen_addresses: list[str], updated_at: float | None = None,
    transport_identity_binding: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Create a public status that explicitly cannot be mistaken for admission."""
    identity = _public_identity(key)
    document: dict[str, Any] = {
        "schema": STATUS_SCHEMA,
        "agent": "xandita",
        **identity,
        "libp2p_peer_id": peer_id,
        "transport": "libp2p",
        "runtime_state": runtime_state,
        "updated_at": time.time() if updated_at is None else updated_at,
        "listen_addresses": list(listen_addresses),
        "consent_status": "NOT_ESTABLISHED",
        "membership_status": "NOT_ADMITTED",
        "granted_capabilities": [],
        "chatgpt_session_dependency": False,
    }
    if transport_identity_binding is not None:
        if (not verify_transport_identity_binding(
                transport_identity_binding,
                now=int(time.time() if updated_at is None else updated_at),
            )
                or transport_identity_binding.get("libp2p_peer_id") != peer_id
                or transport_identity_binding.get("node_id") != identity["node_id"]):
            raise ValueError("XANDITA_TRANSPORT_BINDING_INVALID")
        document["transport_identity_binding"] = transport_identity_binding
    document["signature"] = key.sign(STATUS_DOMAIN + _canonical(document)).hex()
    return document


def verify_signed_status(document: Any, *, now: float | None = None) -> bool:
    if not isinstance(document, dict) or document.get("schema") != STATUS_SCHEMA:
        return False
    signature = document.get("signature")
    public_hex = document.get("public_key")
    if not isinstance(signature, str) or not isinstance(public_hex, str):
        return False
    try:
        public = bytes.fromhex(public_hex)
        if len(public) != 32:
            return False
        unsigned = {key: value for key, value in document.items() if key != "signature"}
        Ed25519PublicKey.from_public_bytes(public).verify(
            bytes.fromhex(signature), STATUS_DOMAIN + _canonical(unsigned),
        )
    except (InvalidSignature, ValueError, TypeError):
        return False
    current = time.time() if now is None else now
    updated = document.get("updated_at")
    if (isinstance(updated, bool) or not isinstance(updated, (int, float))
            or abs(current - float(updated)) > 86400):
        return False
    expected_id = hashlib.sha256(public).hexdigest()[:16]
    return (
        document.get("node_id") == expected_id
        and document.get("agent") == "xandita"
        and document.get("membership_status") == "NOT_ADMITTED"
        and document.get("consent_status") == "NOT_ESTABLISHED"
        and document.get("granted_capabilities") == []
        and document.get("chatgpt_session_dependency") is False
        and (
            "transport_identity_binding" not in document
            or (
                verify_transport_identity_binding(
                    document["transport_identity_binding"], now=int(current),
                )
                and document["transport_identity_binding"].get("libp2p_peer_id")
                    == document.get("libp2p_peer_id")
                and document["transport_identity_binding"].get("node_id")
                    == document.get("node_id")
            )
        )
    )



def create_scoped_consent(
    key: Ed25519PrivateKey, *, remote_node_id: str,
    remote_public_key: str, local_peer_id: str, remote_peer_id: str,
    lease_id: str, issued_at: int, expires_at: int,
) -> dict[str, Any]:
    """Sign one endpoint's explicit message-only consent for a shared lease.

    The caller must obtain local operator authorization before invoking this
    function. Cryptographic signing proves key possession, not human intent.
    """
    try:
        remote_raw = bytes.fromhex(remote_public_key)
    except (TypeError, ValueError) as exc:
        raise ValueError("XANDITA_CONSENT_REMOTE_KEY_INVALID") from exc
    if len(remote_raw) != 32:
        raise ValueError("XANDITA_CONSENT_REMOTE_KEY_INVALID")
    remote_derived_id = hashlib.sha256(remote_raw).hexdigest()[:16]
    if remote_node_id != remote_derived_id:
        raise ValueError("XANDITA_CONSENT_REMOTE_IDENTITY_MISMATCH")
    if (not isinstance(lease_id, str)
            or not re.fullmatch(r"[0-9a-f]{32}", lease_id)):
        raise ValueError("XANDITA_CONSENT_LEASE_ID_INVALID")
    if (not isinstance(local_peer_id, str) or not local_peer_id
            or len(local_peer_id) > 256
            or not isinstance(remote_peer_id, str) or not remote_peer_id
            or len(remote_peer_id) > 256):
        raise ValueError("XANDITA_CONSENT_PEER_BINDING_INVALID")
    if (isinstance(issued_at, bool) or not isinstance(issued_at, int)
            or isinstance(expires_at, bool) or not isinstance(expires_at, int)
            or not issued_at < expires_at
            or expires_at - issued_at > MAX_CONSENT_LEASE_SECONDS):
        raise ValueError("XANDITA_CONSENT_LEASE_TIME_INVALID")
    local = _public_identity(key)
    body = {
        "schema": CONSENT_SCHEMA,
        "version": 1,
        "lease_id": lease_id,
        "issuer_node_id": local["node_id"],
        "issuer_public_key": local["public_key"],
        "subject_node_id": remote_node_id,
        "subject_public_key": remote_public_key,
        "issuer_peer_id": local_peer_id,
        "subject_peer_id": remote_peer_id,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "capabilities": ["federation.message"],
    }
    return {**body, "signature": key.sign(CONSENT_DOMAIN + _canonical(body)).hex()}


def verify_bilateral_consent(
    statements: Any, *, expected_peer_ids: tuple[str, str],
    now: int | None = None,
) -> dict[str, Any]:
    """Verify reciprocal signatures and return a message-only lease.

    This verifies the consent artifacts; it does not itself admit a peer or
    activate a protocol handler.
    """
    if not isinstance(statements, (list, tuple)) or len(statements) != 2:
        raise ValueError("XANDITA_BILATERAL_CONSENT_REQUIRED")
    required = {
        "schema", "version", "lease_id", "issuer_node_id", "issuer_public_key",
        "subject_node_id", "subject_public_key", "issuer_peer_id",
        "subject_peer_id", "issued_at", "expires_at", "capabilities", "signature",
    }
    verified: list[dict[str, Any]] = []
    for statement in statements:
        if not isinstance(statement, dict) or set(statement) != required:
            raise ValueError("XANDITA_CONSENT_DOCUMENT_INVALID")
        body = {k: v for k, v in statement.items() if k != "signature"}
        try:
            public = bytes.fromhex(body["issuer_public_key"])
            signature = bytes.fromhex(statement["signature"])
            subject_public = bytes.fromhex(body["subject_public_key"])
            if len(public) != 32 or len(subject_public) != 32:
                raise ValueError("XANDITA_CONSENT_KEY_INVALID")
            if hashlib.sha256(public).hexdigest()[:16] != body["issuer_node_id"]:
                raise ValueError("XANDITA_CONSENT_ISSUER_IDENTITY_INVALID")
            if hashlib.sha256(subject_public).hexdigest()[:16] != body["subject_node_id"]:
                raise ValueError("XANDITA_CONSENT_SUBJECT_IDENTITY_INVALID")
            Ed25519PublicKey.from_public_bytes(public).verify(
                signature, CONSENT_DOMAIN + _canonical(body),
            )
        except Exception as exc:
            raise ValueError("XANDITA_CONSENT_SIGNATURE_INVALID") from exc
        verified.append(body)

    first, second = verified
    reciprocal = (
        first["issuer_node_id"] == second["subject_node_id"]
        and first["subject_node_id"] == second["issuer_node_id"]
        and first["issuer_public_key"] == second["subject_public_key"]
        and first["subject_public_key"] == second["issuer_public_key"]
        and first["issuer_peer_id"] == second["subject_peer_id"]
        and first["subject_peer_id"] == second["issuer_peer_id"]
    )
    shared = all(
        first[field] == second[field]
        for field in ("schema", "version", "lease_id", "issued_at",
                      "expires_at", "capabilities")
    )
    peer_pair = {first["issuer_peer_id"], first["subject_peer_id"]}
    if not reciprocal or not shared or peer_pair != set(expected_peer_ids):
        raise ValueError("XANDITA_CONSENT_RECIPROCITY_INVALID")
    issued_at, expires_at = first["issued_at"], first["expires_at"]
    current = int(time.time()) if now is None else int(now)
    if (
        first["schema"] != CONSENT_SCHEMA or isinstance(first["version"], bool) or first["version"] != 1
        or not isinstance(first["lease_id"], str)
        or not re.fullmatch(r"[0-9a-f]{32}", first["lease_id"])
        or isinstance(issued_at, bool) or not isinstance(issued_at, int)
        or isinstance(expires_at, bool) or not isinstance(expires_at, int)
        or issued_at > current + 180 or expires_at <= current
        or expires_at <= issued_at
        or expires_at - issued_at > MAX_CONSENT_LEASE_SECONDS
        or first["capabilities"] != ["federation.message"]
    ):
        raise ValueError("XANDITA_CONSENT_SCOPE_OR_EXPIRY_INVALID")
    return {
        "schema": CONSENT_SCHEMA,
        "lease_id": first["lease_id"],
        "peer_ids": sorted(peer_pair),
        "node_ids": sorted({first["issuer_node_id"], first["subject_node_id"]}),
        "issued_at": issued_at,
        "expires_at": expires_at,
        "capabilities": ["federation.message"],
        "consent_status": "BILATERAL_VERIFIED",
        "membership_status": "NOT_ADMITTED",
    }


def persist_bilateral_consent_lease(
    path: str | Path, statements: Any, *,
    expected_peer_ids: tuple[str, str], now: int | None = None,
) -> dict[str, Any]:
    """Verify and atomically persist consent evidence without admitting peers."""
    lease = verify_bilateral_consent(
        statements, expected_peer_ids=expected_peer_ids, now=now,
    )
    target = Path(path)
    _ensure_private_dir(target.parent)
    if target.is_symlink():
        raise RuntimeError("XANDITA_CONSENT_LEASE_PATH_REFUSED")
    fd, temporary = tempfile.mkstemp(prefix=".xandita-consent-", dir=str(target.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump({"lease": lease, "statements": list(statements)},
                      stream, sort_keys=True, separators=(",", ":"))
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
        os.chmod(target, 0o600)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return lease


def basic_admission_opt_in(environ: dict[str, str] | None = None) -> bool:
    """Require two explicit local flags before enabling BASIC inbound admission."""
    values = os.environ if environ is None else environ
    truthy = {"1", "true", "yes", "on"}
    federation = values.get("IAO_LIBP2P_FEDERATION_CONSENT", "").strip().lower()
    basic = values.get("IAO_LIBP2P_AUTO_ADMIT_BASIC", "").strip().lower()
    return federation in truthy and basic in truthy


def register_xandita_admission_protocol(
    host: Any, signing_key: Ed25519PrivateKey, ledger: Any, *,
    basic_consent_enabled: bool,
) -> None:
    """Attach the existing bilateral sovereign protocol with BASIC-only scope.

    The handler rejects admission unless the local operator enabled both
    BASIC consent flags. No storage, relay, compute, or task capabilities are
    advertised by this Xandita runtime.
    """
    from omega.sovereign_libp2p_transport import register_sovereign_protocol

    register_sovereign_protocol(
        host, signing_key, ledger, [], consent=False,
        basic_auto_admit=basic_consent_enabled,
    )


def write_signed_status(path: str | Path, document: dict[str, Any]) -> None:
    """Atomically publish a signed, secret-free status document."""
    target = Path(path)
    _ensure_private_dir(target.parent)
    if target.is_symlink():
        raise RuntimeError("XANDITA_STATUS_PATH_REFUSED")
    fd, temporary = tempfile.mkstemp(prefix=".xandita-status-", dir=str(target.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(document, stream, sort_keys=True, separators=(",", ":"))
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
        os.chmod(target, 0o600)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


async def run_xandita() -> None:
    """Run Xandita transport and a fail-closed, operator-opt-in BASIC handler."""
    import trio
    from libp2p import new_host
    from omega.sovereign_peer_cycle import SovereignPeerLedger
    from libp2p.identity_utils import (
        create_identity_from_seed, load_identity, save_identity,
    )
    from omega.libp2p_discovery import (
        _load_or_create_identity, _state_dir as _libp2p_state_dir,
        build_multi_transport_listen_multiaddrs,
    )

    state = _state_dir()
    _ensure_private_dir(state)
    host_state = _libp2p_state_dir()
    _ensure_private_dir(host_state)
    transport_key_path = host_state / "peer-identity.key"
    transport_key = _load_or_create_identity(
        transport_key_path, create_identity_from_seed, load_identity, save_identity,
    )
    signing_key = load_or_create_signing_key(state / "xandita-ed25519.key")

    port_raw = os.environ.get("IAO_XANDITA_LISTEN_PORT", "").strip()
    listen_addresses: list[str] = []
    if port_raw:
        try:
            port = int(port_raw)
        except ValueError as exc:
            raise ValueError("XANDITA_LISTEN_PORT_INVALID") from exc
        listen_addresses = build_multi_transport_listen_multiaddrs(port)

    host = new_host(
        key_pair=transport_key,
        enable_tcp=True,
        enable_quic=True,
        enable_websocket=True,
    )
    # Reuse the repository's tested bilateral admission/message protocol.
    # A disabled local opt-in still registers a handler that rejects admission.
    sovereign_ledger = SovereignPeerLedger(state / "sovereign-peer-ledger.sqlite3")
    register_xandita_admission_protocol(
        host, signing_key, sovereign_ledger,
        basic_consent_enabled=basic_admission_opt_in(),
    )
    status_path = state / "runtime-status.json"
    async with host.run(listen_addrs=listen_addresses):
        peer_id = str(host.get_id())
        transport_public_key = host.get_public_key().serialize()
        binding = create_transport_identity_binding(
            signing_key, peer_id=peer_id,
            transport_public_key=transport_public_key,
        )
        status = create_signed_status(
            signing_key, peer_id=peer_id, runtime_state="RUNNING",
            listen_addresses=listen_addresses,
            transport_identity_binding=binding,
        )
        write_signed_status(status_path, status)
        try:
            await trio.sleep_forever()
        finally:
            stopped = create_signed_status(
                signing_key, peer_id=peer_id, runtime_state="STOPPING",
                listen_addresses=listen_addresses,
                transport_identity_binding=binding,
            )
            write_signed_status(status_path, stopped)


def main() -> None:
    import trio
    trio.run(run_xandita)


if __name__ == "__main__":
    main()
