"""Peer-independent Genesis initialization for IAOGPT."""
from __future__ import annotations
import base64
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from .federation_identity import load_or_create_key

SCHEMA = "IAOGPT_GENESIS_MESH_V1"
PROTOCOL = "iaogpt-genesis-mesh/1"
KEY_NAME = "genesis-ed25519.key"
RECORD_NAME = "genesis.json"

def _reject_symlink_ancestors(path: Path) -> None:
    absolute = path.absolute()
    for component in (absolute, *absolute.parents):
        if component.is_symlink():
            raise RuntimeError("GENESIS_STATE_PATH_ANCESTOR_MUST_NOT_BE_SYMLINK")

def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")

def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))

def verify_genesis(record: object) -> bool:
    """Verify the self-certifying genesis body and Ed25519 signature."""
    if not isinstance(record, dict):
        return False
    body = record.get("body")
    if not isinstance(body, dict) or record.get("schema") != SCHEMA:
        return False
    if body.get("protocol") != PROTOCOL or body.get("peer_count") != 0:
        return False
    if body.get("bootstrap_required") is not False or body.get("central_authority") is not False:
        return False
    try:
        public_raw = _unb64(record["public_key"])
        signature = _unb64(record["signature"])
        if len(public_raw) != 32 or len(signature) != 64:
            return False
        if body.get("identity_fingerprint") != hashlib.sha256(public_raw).hexdigest():
            return False
        if record.get("genesis_id") != hashlib.sha256(_canonical(body)).hexdigest():
            return False
        Ed25519PublicKey.from_public_bytes(public_raw).verify(signature, _canonical(body))
        return True
    except (KeyError, TypeError, ValueError, OSError):
        return False

def initialize_genesis(
    state_dir: str | Path, *, identity_key_path: str | Path | None = None,
) -> dict[str, Any]:
    """Create/load signed local genesis without networking or known peers."""
    root = Path(state_dir)
    _reject_symlink_ancestors(root)
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    if root.is_symlink() or not root.is_dir():
        raise RuntimeError("GENESIS_STATE_DIR_MUST_BE_LOCAL_DIRECTORY")
    os.chmod(root, 0o700)
    key = load_or_create_key(identity_key_path or root / KEY_NAME)
    public_raw = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    public_text = _b64(public_raw)
    body: dict[str, Any] = {
        "protocol": PROTOCOL,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "identity_fingerprint": hashlib.sha256(public_raw).hexdigest(),
        "operating_mode": "AUTONOMOUS_LOCAL",
        "state": "AUTONOMOUS_READY",
        "peer_count": 0,
        "bootstrap_required": False,
        "central_authority": False,
        "network_discovery": "OPTIONAL_NOT_REQUIRED_FOR_OPERATION",
        "remote_replication": "UNAVAILABLE_UNTIL_ANOTHER_OPERATOR_VOLUNTARILY_CONNECTS",
    }
    record_path = root / RECORD_NAME
    if record_path.is_symlink():
        raise RuntimeError("GENESIS_RECORD_MUST_NOT_BE_SYMLINK")
    if record_path.exists():
        try:
            existing = json.loads(record_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError("GENESIS_RECORD_INVALID") from exc
        if not verify_genesis(existing) or existing.get("public_key") != public_text:
            raise RuntimeError("GENESIS_RECORD_SIGNATURE_OR_IDENTITY_INVALID")
        return existing
    record = {
        "schema": SCHEMA,
        "genesis_id": hashlib.sha256(_canonical(body)).hexdigest(),
        "public_key": public_text,
        "body": body,
        "signature": _b64(key.sign(_canonical(body))),
    }
    if not verify_genesis(record):
        raise RuntimeError("GENESIS_SELF_VERIFICATION_FAILED")
    encoded = json.dumps(record, sort_keys=True, indent=2, ensure_ascii=False).encode("utf-8") + b"\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(str(record_path), flags, 0o600)
    except FileExistsError:
        return initialize_genesis(root, identity_key_path=identity_key_path)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        try:
            record_path.unlink()
        except OSError:
            pass
        raise
    os.chmod(record_path, 0o600)
    return record

__all__ = ["initialize_genesis", "verify_genesis"]
