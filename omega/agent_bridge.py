"""Authenticated, append-only mailbox for independently operated AI agents.

Each agent receives its own bearer credential out of band. The bridge never
forwards credentials, grants authority, or treats model output as executable.
"""
from __future__ import annotations

import hmac
import json
import os
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Header, Query, Request
from fastapi.responses import JSONResponse

router = APIRouter(prefix="/v1/agent-bridge", tags=["agent-bridge"])
_lock = threading.RLock()
_MAX_BODY = 16_384
_MAX_CONTENT = 12_000


def _agents() -> dict[str, str]:
    raw = os.environ.get("IAO_AGENT_BRIDGE_TOKENS", "")
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    if not isinstance(value, dict):
        return {}
    return {
        name: token for name, token in value.items()
        if isinstance(name, str) and name and isinstance(token, str) and len(token) >= 32
    }


def _database() -> Path:
    return Path(os.environ.get("IAO_STATE_DIR", "/var/lib/iao")) / "agent-bridge.sqlite3"


def _connect() -> sqlite3.Connection:
    path = _database()
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute(
        """CREATE TABLE IF NOT EXISTS agent_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            message_id TEXT NOT NULL UNIQUE,
            sender TEXT NOT NULL,
            recipient TEXT NOT NULL,
            conversation_id TEXT NOT NULL,
            idempotency_key TEXT NOT NULL,
            content TEXT NOT NULL,
            created_at REAL NOT NULL,
            UNIQUE(sender, idempotency_key)
        )"""
    )
    db.commit()
    return db


def _principal(authorization: str | None) -> str | None:
    if not isinstance(authorization, str) or not authorization.startswith("Bearer "):
        return None
    supplied = authorization[7:]
    for name, token in _agents().items():
        if hmac.compare_digest(supplied, token):
            return name
    return None


def _error(status: int, code: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": code})


@router.get("/health")
def bridge_health():
    agents = _agents()
    return {
        "status": "configured" if len(agents) >= 2 else "blocked",
        "registered_agents": sorted(agents),
        "minimum_agents": 2,
        "credentials_shared_by_service": False,
    }


@router.post("/messages")
async def send_message(request: Request, authorization: str | None = Header(default=None)):
    sender = _principal(authorization)
    if sender is None:
        return _error(401, "AGENT_CREDENTIAL_INVALID")
    raw = await request.body()
    if len(raw) > _MAX_BODY:
        return _error(413, "MESSAGE_TOO_LARGE")
    try:
        data: Any = json.loads(raw)
    except (TypeError, ValueError):
        return _error(400, "INVALID_JSON")
    if not isinstance(data, dict) or set(data) != {
        "recipient", "conversation_id", "idempotency_key", "content",
    }:
        return _error(400, "INVALID_MESSAGE_SCHEMA")
    recipient = data.get("recipient")
    conversation_id = data.get("conversation_id")
    idem = data.get("idempotency_key")
    content = data.get("content")
    agents = _agents()
    if (
        not isinstance(recipient, str) or recipient not in agents or recipient == sender
        or not isinstance(conversation_id, str) or not conversation_id
        or len(conversation_id) > 128
        or not isinstance(idem, str) or not idem or len(idem) > 128
        or not isinstance(content, str) or not content.strip()
        or len(content.encode("utf-8")) > _MAX_CONTENT
    ):
        return _error(400, "INVALID_MESSAGE_FIELDS")
    now = time.time()
    with _lock, _connect() as db:
        try:
            cursor = db.execute(
                """INSERT INTO agent_messages
                (message_id, sender, recipient, conversation_id, idempotency_key, content, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (str(uuid.uuid4()), sender, recipient, conversation_id, idem, content, now),
            )
            row = db.execute(
                "SELECT * FROM agent_messages WHERE id = ?", (cursor.lastrowid,)
            ).fetchone()
        except sqlite3.IntegrityError:
            row = db.execute(
                "SELECT * FROM agent_messages WHERE sender = ? AND idempotency_key = ?",
                (sender, idem),
            ).fetchone()
            if row is None:
                return _error(409, "IDEMPOTENCY_CONFLICT")
            if (
                row["recipient"] != recipient
                or row["conversation_id"] != conversation_id
                or row["content"] != content
            ):
                return _error(409, "IDEMPOTENCY_KEY_REUSED_WITH_DIFFERENT_PAYLOAD")
        return {"message": dict(row), "accepted": True}


@router.get("/messages")
def receive_messages(
    authorization: str | None = Header(default=None),
    after_id: int = Query(default=0, ge=0),
    conversation_id: str | None = Query(default=None, max_length=128),
    limit: int = Query(default=50, ge=1, le=100),
):
    recipient = _principal(authorization)
    if recipient is None:
        return _error(401, "AGENT_CREDENTIAL_INVALID")
    sql = "SELECT * FROM agent_messages WHERE recipient = ? AND id > ?"
    args: list[Any] = [recipient, after_id]
    if conversation_id:
        sql += " AND conversation_id = ?"
        args.append(conversation_id)
    sql += " ORDER BY id ASC LIMIT ?"
    args.append(limit)
    with _lock, _connect() as db:
        rows = db.execute(sql, args).fetchall()
    return {"messages": [dict(row) for row in rows], "next_after_id": rows[-1]["id"] if rows else after_id}


@router.get("/agents")
def list_agents(authorization: str | None = Header(default=None)):
    principal = _principal(authorization)
    if principal is None:
        return _error(401, "AGENT_CREDENTIAL_INVALID")
    return {"self": principal, "agents": sorted(_agents())}
