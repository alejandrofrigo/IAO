"""Encrypted, signed IAOGPT shard distribution for storage-only edge nodes.

Storage peers receive opaque AES-256-GCM ciphertext and a signed manifest. They
cannot decrypt shards and this module never executes received content.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import tempfile
import threading
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

SCHEMA = "iaogpt-encrypted-shards"
VERSION = 1
MAX_CHUNK_BYTES = 256 * 1024
MAX_MANIFEST_BYTES = 256 * 1024
MAX_SHARDS = 4096
DOMAIN = b"IAOGPT_EDGE_SHARD_MANIFEST_V1\x00"
_ID_RE = re.compile(r"^[a-f0-9]{64}$")


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _public_bytes(key: Ed25519PrivateKey) -> bytes:
    from cryptography.hazmat.primitives import serialization
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def build_encrypted_shards(
    payload: bytes,
    *,
    encryption_key: bytes,
    signing_key: Ed25519PrivateKey,
    chunk_bytes: int = 64 * 1024,
    model_version: str = "1",
) -> tuple[dict[str, Any], list[bytes]]:
    """Encrypt chunks before distribution and sign their integrity manifest.

    The 32-byte encryption key is returned to the caller only by remaining in
    caller custody; it is deliberately not embedded in the manifest or shards.
    """
    if not isinstance(payload, bytes) or not payload:
        raise ValueError("EDGE_PAYLOAD_REQUIRED")
    if not isinstance(encryption_key, bytes) or len(encryption_key) != 32:
        raise ValueError("EDGE_AES256_KEY_REQUIRED")
    if not isinstance(chunk_bytes, int) or isinstance(chunk_bytes, bool) or not 1 <= chunk_bytes <= MAX_CHUNK_BYTES:
        raise ValueError("EDGE_CHUNK_SIZE_INVALID")
    if not isinstance(model_version, str) or not 1 <= len(model_version) <= 64:
        raise ValueError("EDGE_MODEL_VERSION_INVALID")

    aes = AESGCM(encryption_key)
    shards: list[bytes] = []
    entries = []
    for index, offset in enumerate(range(0, len(payload), chunk_bytes)):
        clear = payload[offset:offset + chunk_bytes]
        nonce = os.urandom(12)
        aad = f"{SCHEMA}:{VERSION}:{model_version}:{index}".encode()
        ciphertext = aes.encrypt(nonce, clear, aad)
        envelope = b"IAOS" + bytes([VERSION]) + nonce + ciphertext
        digest = hashlib.sha256(envelope).hexdigest()
        shards.append(envelope)
        entries.append({
            "index": index,
            "sha256": digest,
            "bytes": len(envelope),
            "plaintext_bytes": len(clear),
            "aad": aad.decode(),
        })

    body = {
        "schema": SCHEMA,
        "version": VERSION,
        "model_version": model_version,
        "algorithm": "AES-256-GCM",
        "signing_public_key": _public_bytes(signing_key).hex(),
        "payload_sha256": hashlib.sha256(payload).hexdigest(),
        "payload_bytes": len(payload),
        "shard_count": len(shards),
        "shards": entries,
        "remote_code_execution": False,
        "private_data_access": False,
    }
    signature = signing_key.sign(DOMAIN + _canonical(body))
    manifest = {**body, "signature": base64.b64encode(signature).decode("ascii")}
    if len(_canonical(manifest)) > MAX_MANIFEST_BYTES:
        raise ValueError("EDGE_MANIFEST_TOO_LARGE")
    return manifest, shards


def verify_manifest(manifest: Any) -> dict[str, Any]:
    """Validate signed manifest structure; does not establish key trust by itself."""
    if not isinstance(manifest, dict):
        return {"ok": False, "error": "EDGE_MANIFEST_INVALID"}
    required = {
        "schema", "version", "model_version", "algorithm", "signing_public_key",
        "payload_sha256", "payload_bytes", "shard_count", "shards",
        "remote_code_execution", "private_data_access", "signature",
    }
    if set(manifest) != required:
        return {"ok": False, "error": "EDGE_MANIFEST_FIELDS_INVALID"}
    unsigned = {k: v for k, v in manifest.items() if k != "signature"}
    try:
        if len(_canonical(manifest)) > MAX_MANIFEST_BYTES:
            return {"ok": False, "error": "EDGE_MANIFEST_TOO_LARGE"}
        public = bytes.fromhex(manifest["signing_public_key"])
        signature = base64.b64decode(manifest["signature"], validate=True)
        if len(public) != 32:
            raise ValueError("key")
        Ed25519PublicKey.from_public_bytes(public).verify(signature, DOMAIN + _canonical(unsigned))
    except (ValueError, TypeError, KeyError, InvalidSignature):
        return {"ok": False, "error": "EDGE_MANIFEST_SIGNATURE_INVALID"}
    shards = manifest["shards"]
    if (manifest["schema"] != SCHEMA or manifest["version"] != VERSION
            or manifest["algorithm"] != "AES-256-GCM"
            or manifest["remote_code_execution"] is not False
            or manifest["private_data_access"] is not False
            or not isinstance(shards, list) or not 1 <= len(shards) <= MAX_SHARDS
            or manifest["shard_count"] != len(shards)
            or not isinstance(manifest["payload_bytes"], int)
            or isinstance(manifest["payload_bytes"], bool)
            or manifest["payload_bytes"] < 1
            or not isinstance(manifest["payload_sha256"], str)
            or not _ID_RE.fullmatch(manifest["payload_sha256"])):
        return {"ok": False, "error": "EDGE_MANIFEST_POLICY_INVALID"}
    total_plain = 0
    for expected_index, item in enumerate(shards):
        if not isinstance(item, dict) or set(item) != {"index", "sha256", "bytes", "plaintext_bytes", "aad"}:
            return {"ok": False, "error": "EDGE_SHARD_ENTRY_INVALID"}
        if (item["index"] != expected_index or not isinstance(item["sha256"], str)
                or not _ID_RE.fullmatch(item["sha256"])
                or not isinstance(item["bytes"], int) or isinstance(item["bytes"], bool)
                or not 33 <= item["bytes"] <= MAX_CHUNK_BYTES + 64
                or not isinstance(item["plaintext_bytes"], int)
                or isinstance(item["plaintext_bytes"], bool)
                or not 1 <= item["plaintext_bytes"] <= MAX_CHUNK_BYTES
                or not isinstance(item["aad"], str) or len(item["aad"]) > 256):
            return {"ok": False, "error": "EDGE_SHARD_ENTRY_INVALID"}
        total_plain += item["plaintext_bytes"]
    if total_plain != manifest["payload_bytes"]:
        return {"ok": False, "error": "EDGE_PAYLOAD_LENGTH_MISMATCH"}
    return {"ok": True, "status": "SIGNED_ENCRYPTED_SHARD_MANIFEST", "shard_count": len(shards)}


def decrypt_and_reassemble(
    manifest: Any,
    shards: list[bytes],
    *,
    encryption_key: bytes,
    expected_signing_public_key: bytes | None = None,
) -> bytes:
    """Reassemble/decrypt only at an explicitly authorized key-holding node.

    Storage peers should never call this function. The optional pinned key
    binds the self-signed manifest to an independently trusted federation
    identity; signature verification alone proves possession, not trust.
    """
    verified = verify_manifest(manifest)
    if not verified.get("ok"):
        raise ValueError(verified.get("error", "EDGE_MANIFEST_INVALID"))
    if expected_signing_public_key is not None:
        if (not isinstance(expected_signing_public_key, bytes)
                or len(expected_signing_public_key) != 32
                or manifest["signing_public_key"] != expected_signing_public_key.hex()):
            raise ValueError("EDGE_SIGNING_KEY_NOT_TRUSTED")
    if not isinstance(encryption_key, bytes) or len(encryption_key) != 32:
        raise ValueError("EDGE_AES256_KEY_REQUIRED")
    if not isinstance(shards, list) or len(shards) != manifest["shard_count"]:
        raise ValueError("EDGE_SHARD_SET_INCOMPLETE")

    aes = AESGCM(encryption_key)
    clear_parts: list[bytes] = []
    for index, (entry, envelope) in enumerate(zip(manifest["shards"], shards)):
        if not isinstance(envelope, bytes) or len(envelope) != entry["bytes"]:
            raise ValueError("EDGE_SHARD_SIZE_MISMATCH")
        if hashlib.sha256(envelope).hexdigest() != entry["sha256"]:
            raise ValueError("EDGE_SHARD_HASH_MISMATCH")
        if envelope[:5] != b"IAOS" + bytes([VERSION]):
            raise ValueError("EDGE_SHARD_ENVELOPE_INVALID")
        expected_aad = f"{SCHEMA}:{VERSION}:{manifest['model_version']}:{index}"
        if entry["aad"] != expected_aad:
            raise ValueError("EDGE_SHARD_AAD_INVALID")
        try:
            clear = aes.decrypt(envelope[5:17], envelope[17:], expected_aad.encode())
        except Exception as exc:
            raise ValueError("EDGE_SHARD_AUTHENTICATION_FAILED") from exc
        if len(clear) != entry["plaintext_bytes"]:
            raise ValueError("EDGE_SHARD_PLAINTEXT_SIZE_MISMATCH")
        clear_parts.append(clear)

    payload = b"".join(clear_parts)
    if (len(payload) != manifest["payload_bytes"]
            or hashlib.sha256(payload).hexdigest() != manifest["payload_sha256"]):
        raise ValueError("EDGE_REASSEMBLED_PAYLOAD_MISMATCH")
    return payload


class QuotaExceededError(ValueError):
    pass


class EncryptedShardStore:
    """Atomic opaque shard storage with per-node byte and object ceilings."""

    def __init__(self, root: str | Path, *, max_bytes: int, max_shards: int = 4096):
        if (not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes < 1
                or not isinstance(max_shards, int) or isinstance(max_shards, bool) or max_shards < 1):
            raise ValueError("EDGE_QUOTA_INVALID")
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.root.is_symlink() or not self.root.is_dir():
            raise ValueError("EDGE_STORE_PATH_INVALID")
        os.chmod(self.root, 0o700)
        self.max_bytes = max_bytes
        self.max_shards = max_shards
        self._lock = threading.RLock()

    def _used(self) -> tuple[int, int]:
        total = count = 0
        for path in self.root.iterdir():
            if path.is_symlink() or not path.is_file() or not _ID_RE.fullmatch(path.name):
                continue
            total += path.stat().st_size
            count += 1
        return total, count

    def put(self, digest: str, ciphertext: bytes) -> dict[str, Any]:
        if not isinstance(digest, str) or not _ID_RE.fullmatch(digest):
            raise ValueError("EDGE_SHARD_ID_INVALID")
        if not isinstance(ciphertext, bytes) or not 33 <= len(ciphertext) <= MAX_CHUNK_BYTES + 64:
            raise ValueError("EDGE_CIPHERTEXT_SIZE_INVALID")
        if hashlib.sha256(ciphertext).hexdigest() != digest:
            raise ValueError("EDGE_SHARD_HASH_MISMATCH")
        target = self.root / digest
        with self._lock:
            if target.exists():
                if target.is_symlink() or not target.is_file() or target.read_bytes() != ciphertext:
                    raise ValueError("EDGE_EXISTING_SHARD_CONFLICT")
                return {"stored": True, "duplicate": True, "bytes": len(ciphertext)}
            used, count = self._used()
            if used + len(ciphertext) > self.max_bytes or count + 1 > self.max_shards:
                raise QuotaExceededError("EDGE_STORAGE_QUOTA_EXCEEDED")
            fd, temp_name = tempfile.mkstemp(prefix=".incoming-", dir=self.root)
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "wb") as stream:
                    stream.write(ciphertext)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.link(temp_name, target)
            except FileExistsError:
                raise ValueError("EDGE_CONCURRENT_SHARD_CONFLICT") from None
            finally:
                try:
                    os.unlink(temp_name)
                except FileNotFoundError:
                    pass
        return {"stored": True, "duplicate": False, "bytes": len(ciphertext)}

    def get(self, digest: str) -> bytes:
        if not isinstance(digest, str) or not _ID_RE.fullmatch(digest):
            raise ValueError("EDGE_SHARD_ID_INVALID")
        path = self.root / digest
        if path.is_symlink() or not path.is_file():
            raise FileNotFoundError(digest)
        value = path.read_bytes()
        if hashlib.sha256(value).hexdigest() != digest:
            raise ValueError("EDGE_STORED_SHARD_CORRUPT")
        return value

    def status(self) -> dict[str, int]:
        with self._lock:
            used, count = self._used()
        return {"used_bytes": used, "max_bytes": self.max_bytes,
                "stored_shards": count, "max_shards": self.max_shards}
