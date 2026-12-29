"""Authenticated end-to-end encryption for federation payloads.

Tor protects the onion transport; this module additionally encrypts each
payload to the recipient's X25519 key and authenticates ciphertext with the
sender's Ed25519 identity. This primitive is not yet wired into legacy v1.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from omega.secure_file_permissions import open_private_file, secure_private_file

PROTOCOL = "iao-federation-e2e"
VERSION = 1
MAX_PLAINTEXT_BYTES = 32 * 1024
_ID = re.compile(r"^[0-9a-f]{16,64}$")


class EncryptedEnvelopeError(ValueError):
    """Invalid, unauthenticated, misrouted, or undecryptable envelope."""


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def _decode(value: Any, expected: int | None = None) -> bytes:
    if not isinstance(value, str) or len(value) > 100_000:
        raise EncryptedEnvelopeError("INVALID_BASE64_FIELD")
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception as exc:
        raise EncryptedEnvelopeError("INVALID_BASE64_FIELD") from exc
    if expected is not None and len(raw) != expected:
        raise EncryptedEnvelopeError("INVALID_KEY_OR_NONCE_LENGTH")
    return raw


def public_encryption_key(key: X25519PrivateKey) -> str:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()


def load_or_create_encryption_key(path: str | Path) -> X25519PrivateKey:
    """Load/create a node-specific X25519 key without overwriting existing identity."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if target.is_symlink():
        raise RuntimeError("ENCRYPTION_KEY_PATH_SYMLINK_REFUSED")
    if target.exists():
        if not target.is_file():
            raise RuntimeError("ENCRYPTION_KEY_PATH_NOT_REGULAR_FILE")
        fd = open_private_file(target, os.O_RDONLY)
        with os.fdopen(fd, "rb") as stream:
            raw = stream.read(33)
        if len(raw) != 32:
            raise RuntimeError("ENCRYPTION_KEY_INVALID_LENGTH")
        return X25519PrivateKey.from_private_bytes(raw)

    key = X25519PrivateKey.generate()
    raw = key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    fd, temporary = tempfile.mkstemp(prefix=".x25519-", dir=str(target.parent))
    try:
        temporary_path = Path(temporary)
        secure_private_file(temporary_path, fd)
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temporary, target)
            selected = raw
        except FileExistsError:
            if target.is_symlink() or not target.is_file():
                raise RuntimeError("ENCRYPTION_KEY_PATH_REFUSED")
            fd = open_private_file(target, os.O_RDONLY)
            with os.fdopen(fd, "rb") as stream:
                selected = stream.read(33)
            if len(selected) != 32:
                raise RuntimeError("ENCRYPTION_KEY_INVALID_LENGTH")
        secure_private_file(target)
        if os.name != "nt":
            directory_fd = os.open(target.parent, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
    return X25519PrivateKey.from_private_bytes(selected)


def seal_message(
    plaintext: bytes, *, sender_id: str, recipient_id: str,
    recipient_encryption_public_key: str,
    sender_signing_key: Ed25519PrivateKey, message_id: str | None = None,
) -> dict[str, Any]:
    """Encrypt with ephemeral X25519, HKDF-SHA256 and ChaCha20-Poly1305."""
    if not isinstance(plaintext, bytes) or len(plaintext) > MAX_PLAINTEXT_BYTES:
        raise EncryptedEnvelopeError("PLAINTEXT_SIZE_INVALID")
    if not isinstance(sender_id, str) or not _ID.fullmatch(sender_id):
        raise EncryptedEnvelopeError("NODE_ID_INVALID")
    if not isinstance(recipient_id, str) or not _ID.fullmatch(recipient_id):
        raise EncryptedEnvelopeError("NODE_ID_INVALID")
    if message_id is None:
        message_id = os.urandom(16).hex()
    if not isinstance(message_id, str) or not re.fullmatch(r"[0-9a-f]{32}", message_id):
        raise EncryptedEnvelopeError("MESSAGE_ID_INVALID")
    if not isinstance(recipient_encryption_public_key, str) or not re.fullmatch(
        r"[0-9a-f]{64}", recipient_encryption_public_key
    ):
        raise EncryptedEnvelopeError("RECIPIENT_ENCRYPTION_KEY_INVALID")
    recipient_raw = bytes.fromhex(recipient_encryption_public_key)

    ephemeral = X25519PrivateKey.generate()
    ephemeral_public = ephemeral.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    nonce = os.urandom(12)
    context = {
        "protocol": PROTOCOL, "version": VERSION, "from": sender_id,
        "to": recipient_id, "message_id": message_id,
        "ephemeral_key": ephemeral_public.hex(),
    }
    aad = _canonical(context)
    shared = ephemeral.exchange(X25519PublicKey.from_public_bytes(recipient_raw))
    key = HKDF(
        algorithm=SHA256(), length=32, salt=hashlib.sha256(aad).digest(),
        info=b"IAOGPT federation E2E v1",
    ).derive(shared)
    ciphertext = ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
    body = {
        **context, "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode(),
    }
    return {**body, "signature": base64.b64encode(
        sender_signing_key.sign(_canonical(body))
    ).decode()}


def open_message(
    envelope: dict[str, Any], *, expected_sender_id: str,
    expected_recipient_id: str, sender_signing_public_key: bytes,
    recipient_encryption_private_key: X25519PrivateKey,
) -> bytes:
    """Verify signature and routing before decrypting/authenticating payload."""
    required = {
        "protocol", "version", "from", "to", "message_id", "ephemeral_key",
        "nonce", "ciphertext", "signature",
    }
    if not isinstance(envelope, dict) or set(envelope) != required:
        raise EncryptedEnvelopeError("ENVELOPE_FIELDS_INVALID")
    if (
        envelope.get("protocol") != PROTOCOL or envelope.get("version") != VERSION
        or envelope.get("from") != expected_sender_id
        or envelope.get("to") != expected_recipient_id
        or not isinstance(expected_sender_id, str) or not _ID.fullmatch(expected_sender_id)
        or not isinstance(expected_recipient_id, str) or not _ID.fullmatch(expected_recipient_id)
        or not isinstance(envelope.get("message_id"), str)
        or not re.fullmatch(r"[0-9a-f]{32}", envelope["message_id"])
    ):
        raise EncryptedEnvelopeError("ENVELOPE_ROUTING_INVALID")
    body = {key: value for key, value in envelope.items() if key != "signature"}
    try:
        Ed25519PublicKey.from_public_bytes(sender_signing_public_key).verify(
            _decode(envelope["signature"], 64), _canonical(body)
        )
    except (InvalidSignature, ValueError, TypeError, EncryptedEnvelopeError) as exc:
        raise EncryptedEnvelopeError("SENDER_SIGNATURE_INVALID") from exc

    ephemeral_hex = envelope["ephemeral_key"]
    if not isinstance(ephemeral_hex, str) or not re.fullmatch(r"[0-9a-f]{64}", ephemeral_hex):
        raise EncryptedEnvelopeError("EPHEMERAL_KEY_INVALID")
    nonce = _decode(envelope["nonce"], 12)
    ciphertext = _decode(envelope["ciphertext"])
    if len(ciphertext) < 16 or len(ciphertext) > MAX_PLAINTEXT_BYTES + 16:
        raise EncryptedEnvelopeError("CIPHERTEXT_SIZE_INVALID")
    context = {key: envelope[key] for key in (
        "protocol", "version", "from", "to", "message_id", "ephemeral_key"
    )}
    aad = _canonical(context)
    shared = recipient_encryption_private_key.exchange(
        X25519PublicKey.from_public_bytes(bytes.fromhex(ephemeral_hex))
    )
    key = HKDF(
        algorithm=SHA256(), length=32, salt=hashlib.sha256(aad).digest(),
        info=b"IAOGPT federation E2E v1",
    ).derive(shared)
    try:
        return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise EncryptedEnvelopeError("CIPHERTEXT_AUTHENTICATION_FAILED") from exc
