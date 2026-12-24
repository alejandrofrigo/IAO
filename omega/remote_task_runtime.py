"""Safe runtime helpers for opt-in sovereign remote status tasks."""
from __future__ import annotations

import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any, Mapping

REMOTE_TASK_STATUS_CAPABILITY = "federation.task.status"
_STATUS_PROTOCOL = "IAOGPT_REMOTE_STATUS_TASK_V1"


def build_status_task_result(
    payload: Mapping[str, Any],
    *,
    node_id: str,
    capabilities: list[str],
    now: int | None = None,
) -> dict[str, Any]:
    """Return bounded, non-sensitive local status; never expose files or secrets."""
    if not isinstance(payload, Mapping) or dict(payload) != {"request": "status"}:
        raise ValueError("REMOTE_STATUS_TASK_PAYLOAD_INVALID")
    if not isinstance(node_id, str) or not node_id or len(node_id) > 256:
        raise ValueError("REMOTE_STATUS_TASK_NODE_ID_INVALID")
    safe_capabilities = sorted({
        item for item in capabilities
        if isinstance(item, str) and item and len(item) <= 100
    })
    return {
        "schema": _STATUS_PROTOCOL,
        "status": "OK",
        "node_id": node_id,
        "capabilities": safe_capabilities,
        "observed_at": int(time.time()) if now is None else int(now),
        "execution_scope": "LOCAL_STATUS_ONLY",
    }


def record_verified_remote_task_receipt(
    database: str | Path,
    result: Mapping[str, Any],
    *,
    recorded_at: int | None = None,
) -> None:
    """Persist only receipts already signature-verified by the libp2p sender."""
    if not isinstance(result, Mapping):
        raise ValueError("REMOTE_TASK_RESULT_INVALID")
    peer_id, task_id = result.get("peer_id"), result.get("task_id")
    receipt = result.get("receipt")
    if (result.get("status") != "REMOTE_TASK_RECEIPT_VERIFIED"
            or not isinstance(peer_id, str) or not peer_id or len(peer_id) > 256
            or not isinstance(task_id, str) or not task_id or len(task_id) > 160
            or not isinstance(receipt, Mapping)):
        raise ValueError("REMOTE_TASK_RECEIPT_NOT_VERIFIED")
    encoded = json.dumps(
        dict(receipt), sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    )
    path = Path(database)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with closing(sqlite3.connect(str(path), timeout=10)) as db:
        db.execute("PRAGMA busy_timeout=10000")
        db.execute("""
            CREATE TABLE IF NOT EXISTS verified_remote_task_receipts (
                task_id TEXT PRIMARY KEY,
                peer_id TEXT NOT NULL,
                receipt_json TEXT NOT NULL,
                recorded_at INTEGER NOT NULL
            )
        """)
        db.execute(
            "INSERT INTO verified_remote_task_receipts VALUES(?,?,?,?)",
            (task_id, peer_id, encoded,
             int(time.time()) if recorded_at is None else int(recorded_at)),
        )
        db.commit()
