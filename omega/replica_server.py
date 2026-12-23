"""Persistent, content-addressed IAOGPT replica peer.

The server accepts only author-signed immutable blocks, commits them to a
SQLite WAL database with synchronous=FULL, reads them back before issuing an
Ed25519 receipt, and retains its peer identity in a private state directory.
"""
from __future__ import annotations

import base64
from contextlib import contextmanager
import hashlib
import json
import os
import sqlite3
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse


MAX_BLOCK_BYTES = 8 * 1024 * 1024
MAX_RETENTION_MS = 365 * 24 * 60 * 60 * 1000


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(value: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as exc:
        raise ValueError("INVALID_BASE64") from exc


def _canonical(value: Any) -> bytes:
    # Matches JSON.stringify for the ASCII/UTF-8 JSON objects used by the
    # browser protocol: compact separators and insertion-ordered properties.
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _peer_identity(state_dir: Path) -> tuple[Ed25519PrivateKey, str, str]:
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(state_dir, 0o700)
    except OSError:
        pass
    key_path = state_dir / "replica-ed25519.key"
    try:
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raw = key_path.read_bytes()
    else:
        key = Ed25519PrivateKey.generate()
        raw = key.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    if len(raw) != 32:
        raise RuntimeError("INVALID_REPLICA_IDENTITY_KEY")
    private_key = Ed25519PrivateKey.from_private_bytes(raw)
    public_raw = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    public_key = _b64(public_raw)
    peer_id = _b64(hashlib.sha256(public_key.encode("utf-8")).digest())
    return private_key, public_key, peer_id


@contextmanager
def _database(state_dir: Path):
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    db_path = state_dir / "replica.sqlite3"
    connection = sqlite3.connect(db_path, timeout=30, isolation_level=None)
    try:
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA synchronous=FULL")
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute(
            """CREATE TABLE IF NOT EXISTS peer_announcements (
                announcement_id TEXT PRIMARY KEY,
                peer_id TEXT NOT NULL,
                record_json BLOB NOT NULL,
                expires_at INTEGER NOT NULL,
                received_at INTEGER NOT NULL
            )"""
        )
        connection.execute(
            """CREATE TABLE IF NOT EXISTS blocks (
                cid TEXT PRIMARY KEY,
                block_json BLOB NOT NULL,
                retention_until INTEGER NOT NULL,
                stored_at INTEGER NOT NULL
            )"""
        )
        yield connection
    finally:
        connection.close()


def _verify_block(block: Any) -> tuple[str, bytes]:
    if not isinstance(block, dict):
        raise ValueError("INVALID_BLOCK")
    cid = block.get("cid")
    encoded = block.get("bytes")
    metadata = block.get("metadata")
    signature = block.get("signature")
    if not all(isinstance(item, str) and item for item in (cid, encoded, signature)):
        raise ValueError("INVALID_BLOCK_FIELDS")
    if not isinstance(metadata, dict):
        raise ValueError("INVALID_BLOCK_METADATA")
    raw = _unb64(encoded)
    if len(raw) > MAX_BLOCK_BYTES:
        raise ValueError("BLOCK_TOO_LARGE")
    if _b64(hashlib.sha256(raw).digest()) != cid or metadata.get("cid") != cid:
        raise ValueError("BLOCK_CID_MISMATCH")
    if metadata.get("schema") != "iaogpt-block-v1":
        raise ValueError("UNSUPPORTED_BLOCK_SCHEMA")
    public_key_text = metadata.get("authorPublicKey")
    if not isinstance(public_key_text, str):
        raise ValueError("AUTHOR_PUBLIC_KEY_REQUIRED")
    public_raw = _unb64(public_key_text)
    if len(public_raw) != 32:
        raise ValueError("INVALID_AUTHOR_PUBLIC_KEY")
    author_id = _b64(hashlib.sha256(public_key_text.encode("utf-8")).digest())
    if metadata.get("authorId") != author_id:
        raise ValueError("AUTHOR_ID_MISMATCH")
    try:
        Ed25519PublicKey.from_public_bytes(public_raw).verify(
            _unb64(signature), _canonical(metadata)
        )
    except Exception as exc:
        raise ValueError("AUTHOR_SIGNATURE_INVALID") from exc
    if metadata.get("size") != len(raw):
        raise ValueError("BLOCK_SIZE_MISMATCH")
    return cid, raw


def create_replica_router(
    state_dir: str | Path | None = None, *, enabled: bool | None = None
) -> APIRouter:
    root = Path(state_dir or os.environ.get("IAO_REPLICA_STATE_DIR", "/var/lib/iao/replica"))
    opt_in = enabled if enabled is not None else os.environ.get(
        "IAO_REPLICA_NODE_ENABLED", "false"
    ).strip().lower() in {"1", "true", "yes", "on"}
    router = APIRouter()

    def require_opt_in() -> None:
        if not opt_in:
            raise HTTPException(status_code=404, detail="REPLICA_NODE_NOT_ENABLED")

    @router.get("/v1/replica/status")
    def replica_status():
        require_opt_in()
        try:
            _private, public_key, peer_id = _peer_identity(root)
            with _database(root) as db:
                count = db.execute("SELECT COUNT(*) FROM blocks").fetchone()[0]
            return JSONResponse(
                {"status": "ready", "peerId": peer_id, "publicKey": public_key,
                 "storedBlocks": count, "durability": "sqlite-wal-synchronous-full"},
                headers={"Cache-Control": "no-store"},
            )
        except Exception:
            raise HTTPException(status_code=503, detail="REPLICA_STORAGE_UNAVAILABLE")

    @router.post("/v1/replica/blocks")
    async def store_block(request: Request):
        require_opt_in()
        try:
            payload = await request.json()
            if not isinstance(payload, dict):
                raise ValueError("INVALID_REQUEST")
            cid, _raw = _verify_block(payload.get("block"))
            retention_until = payload.get("retentionUntil")
            if isinstance(retention_until, bool) or not isinstance(retention_until, (int, float)):
                raise ValueError("INVALID_RETENTION_LEASE")
            now_ms = int(time.time() * 1000)
            retention_until = int(retention_until)
            if retention_until <= now_ms or retention_until > now_ms + MAX_RETENTION_MS:
                raise ValueError("RETENTION_LEASE_OUT_OF_RANGE")
            if payload.get("durable") is not True:
                raise ValueError("DURABLE_STORAGE_REQUIRED")

            private_key, public_key, peer_id = _peer_identity(root)
            stored_at = int(time.time() * 1000)
            block_json = _canonical(payload["block"])
            with _database(root) as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute(
                    """INSERT INTO blocks(cid, block_json, retention_until, stored_at)
                       VALUES(?, ?, ?, ?)
                       ON CONFLICT(cid) DO UPDATE SET
                         block_json=excluded.block_json,
                         retention_until=MAX(blocks.retention_until, excluded.retention_until)""",
                    (cid, block_json, retention_until, stored_at),
                )
                db.execute("COMMIT")
                row = db.execute(
                    "SELECT block_json, retention_until FROM blocks WHERE cid=?", (cid,)
                ).fetchone()
                if row is None or bytes(row[0]) != block_json or row[1] < retention_until:
                    raise RuntimeError("REPLICA_READBACK_FAILED")
            receipt_body = {
                "cid": cid,
                "peerId": peer_id,
                "durable": True,
                "retentionUntil": int(row[1]),
                "storedAt": stored_at,
            }
            receipt = {
                **receipt_body,
                "publicKey": public_key,
                "signature": _b64(private_key.sign(_canonical(receipt_body))),
            }
            return JSONResponse(receipt, headers={"Cache-Control": "no-store"})
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=503, detail="REPLICA_COMMIT_FAILED") from exc

    @router.get("/v1/replica/audit/{cid:path}")
    def audit_block(cid: str, challenge: str):
        require_opt_in()
        if not challenge or len(challenge) < 16 or len(challenge) > 256:
            raise HTTPException(status_code=400, detail="INVALID_AUDIT_CHALLENGE")
        try:
            private_key, public_key, peer_id = _peer_identity(root)
            with _database(root) as db:
                row = db.execute(
                    "SELECT block_json, retention_until, stored_at FROM blocks WHERE cid=?",
                    (cid,),
                ).fetchone()
            now_ms = int(time.time() * 1000)
            if row is None or row[1] <= now_ms:
                raise HTTPException(status_code=404, detail="REPLICA_BLOCK_NOT_AVAILABLE")
            block = json.loads(bytes(row[0]).decode("utf-8"))
            verified_cid, _raw = _verify_block(block)
            if verified_cid != cid:
                raise RuntimeError("REPLICA_AUDIT_CID_MISMATCH")
            body = {
                "protocol": "iaogpt-replica-peer-v1",
                "peerId": peer_id,
                "cid": cid,
                "challenge": challenge,
                "durable": True,
                "retentionUntil": int(row[1]),
                "storedAt": int(row[2]),
                "auditedAt": now_ms,
            }
            return JSONResponse(
                {**body, "publicKey": public_key,
                 "signature": _b64(private_key.sign(_canonical(body)))},
                headers={"Cache-Control": "no-store"},
            )
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=503, detail="REPLICA_AUDIT_FAILED") from exc

    # Base64 CIDs contain '/' and '='. The path converter preserves the full
    # identifier instead of treating '/' as a path-segment separator.
    @router.get("/v1/replica/blocks/{cid:path}")
    def fetch_block(cid: str):
        require_opt_in()
        try:
            with _database(root) as db:
                row = db.execute(
                    "SELECT block_json, retention_until FROM blocks WHERE cid=?", (cid,)
                ).fetchone()
            if row is None or row[1] < int(time.time() * 1000):
                raise HTTPException(status_code=404, detail="REPLICA_BLOCK_NOT_FOUND")
            block = json.loads(bytes(row[0]).decode("utf-8"))
            verified_cid, _raw = _verify_block(block)
            if verified_cid != cid:
                raise RuntimeError("REPLICA_READBACK_CID_MISMATCH")
            return JSONResponse(block, headers={"Cache-Control": "no-store"})
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=503, detail="REPLICA_READBACK_FAILED") from exc


    @router.get("/v1/peers/identity")
    def publish_peer_identity():
        """Publish this opted-in node's short-lived, self-signed discovery record."""
        require_opt_in()
        from omega.replica_discovery import PROTOCOL, validate_endpoint
        endpoint = os.environ.get("IAO_REPLICA_PUBLIC_ENDPOINT", "").strip().rstrip("/")
        if not validate_endpoint(endpoint):
            raise HTTPException(status_code=503, detail="PUBLIC_REPLICA_ENDPOINT_REQUIRED")
        try:
            private_key, public_key, peer_id = _peer_identity(root)
            issued_at = int(time.time() * 1000)
            body = {
                "protocol": PROTOCOL,
                "peerId": peer_id,
                "publicKey": public_key,
                "endpoint": endpoint,
                "capabilities": ["replica.store", "replica.audit", "peer.gossip"],
                "issuedAt": issued_at,
                "expiresAt": issued_at + 6 * 60 * 60 * 1000,
            }
            record = {
                "body": body,
                "publicKey": public_key,
                "signature": _b64(private_key.sign(_canonical(body))),
            }
            return JSONResponse(record, headers={"Cache-Control": "no-store"})
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=503, detail="PEER_IDENTITY_UNAVAILABLE") from exc

    @router.post("/v1/peers/announce")
    async def receive_peer_announcement(request: Request):
        """Persist a signed, expiring peer announcement for later discovery."""
        require_opt_in()
        try:
            raw = await request.body()
            if len(raw) > 65_536:
                raise ValueError("ANNOUNCEMENT_TOO_LARGE")
            payload = json.loads(raw.decode("utf-8"))
            if not isinstance(payload, dict) or set(payload) != {"record", "hopLimit"}:
                raise ValueError("INVALID_ANNOUNCEMENT_ENVELOPE")
            hop_limit = payload["hopLimit"]
            if isinstance(hop_limit, bool) or not isinstance(hop_limit, int) or not 0 <= hop_limit <= 8:
                raise ValueError("INVALID_GOSSIP_HOP_LIMIT")
            record = payload["record"]
            from omega.replica_discovery import verify_peer_record
            now_ms = int(time.time() * 1000)
            if not verify_peer_record(record, now_ms=now_ms):
                raise ValueError("INVALID_OR_EXPIRED_SIGNED_ANNOUNCEMENT")
            peer_id = record["body"]["peerId"]
            announcement_id = hashlib.sha256(_canonical(record)).hexdigest()
            encoded = _canonical(record)
            with _database(root) as db:
                db.execute(
                    """INSERT OR IGNORE INTO peer_announcements(
                        announcement_id, peer_id, record_json, expires_at, received_at
                    ) VALUES(?, ?, ?, ?, ?)""",
                    (announcement_id, peer_id, encoded, record["body"]["expiresAt"], now_ms),
                )
                db.execute("DELETE FROM peer_announcements WHERE expires_at <= ?", (now_ms,))
                row = db.execute(
                    "SELECT record_json FROM peer_announcements WHERE announcement_id=?",
                    (announcement_id,),
                ).fetchone()
                if row is None or bytes(row[0]) != encoded:
                    raise RuntimeError("ANNOUNCEMENT_PERSISTENCE_FAILED")
            return JSONResponse(
                {"accepted": True, "peerId": peer_id, "announcementId": announcement_id,
                 "expiresAt": record["body"]["expiresAt"], "hopLimit": hop_limit},
                headers={"Cache-Control": "no-store"},
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=503, detail="PEER_ANNOUNCEMENT_STORE_FAILED") from exc

    @router.get("/v1/peers/announcements")
    def list_peer_announcements(limit: int = 100):
        """Return persisted, unexpired signed announcements for peer rotation."""
        require_opt_in()
        if limit < 1 or limit > 500:
            raise HTTPException(status_code=400, detail="INVALID_ANNOUNCEMENT_LIMIT")
        now_ms = int(time.time() * 1000)
        try:
            with _database(root) as db:
                db.execute("DELETE FROM peer_announcements WHERE expires_at <= ?", (now_ms,))
                rows = db.execute(
                    "SELECT record_json FROM peer_announcements WHERE expires_at > ? "
                    "ORDER BY received_at DESC LIMIT ?", (now_ms, limit),
                ).fetchall()
            records = [json.loads(bytes(row[0]).decode("utf-8")) for row in rows]
            return JSONResponse({"records": records}, headers={"Cache-Control": "no-store"})
        except Exception as exc:
            raise HTTPException(status_code=503, detail="PEER_ANNOUNCEMENT_READ_FAILED") from exc

    return router
