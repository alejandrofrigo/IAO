"""Self-hosted IAOGPT content-addressed replica peer.

Run with: python -m omega.replica_node
The peer stores immutable SHA-256 blocks and signs receipts only after fsync.
Expose it only behind HTTPS (or uvicorn TLS); never expose its state directory.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field

STATE_DIR = Path(os.environ.get("IAO_REPLICA_STATE_DIR", "./.iao-replica-state")).resolve()
MAX_BLOCK_BYTES = int(os.environ.get("IAO_REPLICA_MAX_BLOCK_BYTES", str(4 * 1024 * 1024)))
MAX_TOTAL_BYTES = int(os.environ.get("IAO_REPLICA_MAX_TOTAL_BYTES", str(1024 * 1024 * 1024)))
MAX_RETENTION_MS = int(os.environ.get("IAO_REPLICA_MAX_RETENTION_MS", str(365 * 24 * 60 * 60 * 1000)))
_LOCK = threading.RLock()


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=".iao-tmp-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_name, path)
        dir_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)


def _identity() -> tuple[Ed25519PrivateKey, bytes, str]:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    key_path = STATE_DIR / "peer-ed25519.key"
    if key_path.exists():
        raw = key_path.read_bytes()
        if len(raw) != 32:
            raise RuntimeError("REPLICA_IDENTITY_KEY_INVALID")
        private = Ed25519PrivateKey.from_private_bytes(raw)
    else:
        private = Ed25519PrivateKey.generate()
        raw = private.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        _atomic_write(key_path, raw)
        try:
            key_path.chmod(0o600)
        except OSError:
            pass
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return private, public, _b64(hashlib.sha256(public).digest())


PRIVATE_KEY, PUBLIC_KEY, PEER_ID = _identity()
app = FastAPI(title="IAOGPT self-hosted replica peer", version="1.0.0")


class BlockEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid")
    cid: str
    bytes: str


class StoreRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    block: BlockEnvelope
    retentionUntil: int = Field(gt=0)
    durable: bool


def _paths(cid: str) -> tuple[Path, Path]:
    digest = cid.removeprefix("sha256:")
    return STATE_DIR / "blocks" / digest[:2] / digest, STATE_DIR / "leases" / (digest + ".json")


def _stored_bytes() -> int:
    root = STATE_DIR / "blocks"
    return sum(p.stat().st_size for p in root.rglob("*") if p.is_file()) if root.exists() else 0


@app.get("/health/live")
def health() -> dict[str, str]:
    return {"status": "live", "role": "iaogpt-replica-peer"}


@app.get("/v1/replica/identity")
def identity() -> dict[str, str]:
    return {"schema": "IAOGPT_REPLICA_IDENTITY_V1", "peerId": PEER_ID, "publicKey": _b64(PUBLIC_KEY)}


@app.post("/v1/replica/blocks")
def store_block(request: StoreRequest) -> dict[str, Any]:
    now = int(time.time() * 1000)
    if request.durable is not True:
        raise HTTPException(400, "DURABLE_STORAGE_REQUIRED")
    if request.retentionUntil <= now or request.retentionUntil > now + MAX_RETENTION_MS:
        raise HTTPException(400, "INVALID_RETENTION_LEASE")
    if not request.block.cid.startswith("sha256:") or len(request.block.cid) != 71:
        raise HTTPException(400, "INVALID_BLOCK_CID")
    try:
        raw = _unb64(request.block.bytes)
    except Exception as exc:
        raise HTTPException(400, "INVALID_BLOCK_ENCODING") from exc
    if len(raw) > MAX_BLOCK_BYTES:
        raise HTTPException(413, "REPLICA_BLOCK_TOO_LARGE")
    actual_cid = "sha256:" + hashlib.sha256(raw).hexdigest()
    if actual_cid != request.block.cid:
        raise HTTPException(400, "REPLICA_BLOCK_CONTENT_HASH_MISMATCH")
    block_path, lease_path = _paths(actual_cid)
    with _LOCK:
        existing = block_path.stat().st_size if block_path.exists() else 0
        if _stored_bytes() - existing + len(raw) > MAX_TOTAL_BYTES:
            raise HTTPException(507, "REPLICA_STORAGE_QUOTA_EXCEEDED")
        _atomic_write(block_path, raw)
        lease = {"cid": actual_cid, "retentionUntil": request.retentionUntil}
        _atomic_write(lease_path, _canonical(lease))
    body = {
        "peerId": PEER_ID,
        "cid": actual_cid,
        "storedAt": now,
        "retentionUntil": request.retentionUntil,
        "durable": True,
    }
    return {
        "schema": "IAOGPT_REPLICA_RECEIPT_V1",
        "body": body,
        "publicKey": _b64(PUBLIC_KEY),
        "signature": _b64(PRIVATE_KEY.sign(_canonical(body))),
    }


@app.get("/v1/replica/blocks/{cid}")
def fetch_block(cid: str) -> dict[str, str] | None:
    if not cid.startswith("sha256:") or len(cid) != 71:
        raise HTTPException(400, "INVALID_BLOCK_CID")
    block_path, lease_path = _paths(cid)
    if not block_path.is_file() or not lease_path.is_file():
        raise HTTPException(404, "REPLICA_BLOCK_NOT_FOUND")
    lease = json.loads(lease_path.read_text(encoding="utf-8"))
    if lease.get("cid") != cid or lease.get("retentionUntil", 0) < int(time.time() * 1000):
        raise HTTPException(404, "REPLICA_RETENTION_EXPIRED")
    raw = block_path.read_bytes()
    if "sha256:" + hashlib.sha256(raw).hexdigest() != cid:
        raise HTTPException(500, "REPLICA_LOCAL_BLOCK_CORRUPT")
    return {"cid": cid, "bytes": _b64(raw)}


if __name__ == "__main__":
    import uvicorn

    cert = os.environ.get("IAO_REPLICA_TLS_CERT")
    key = os.environ.get("IAO_REPLICA_TLS_KEY")
    options: dict[str, Any] = {"host": os.environ.get("HOST", "0.0.0.0"), "port": int(os.environ.get("PORT", "8765"))}
    if cert and key:
        options.update(ssl_certfile=cert, ssl_keyfile=key)
    uvicorn.run(app, **options)
