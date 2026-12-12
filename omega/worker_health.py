"""Read-only health probe for the persistent IAO build worker.

The probe never enqueues or claims work and never prints authorization material.
It is safe to run from a container HEALTHCHECK or an operator's service monitor.
"""
from __future__ import annotations

import json
import os
import sqlite3
import sys
import time
from pathlib import Path


def read_health(db_path: str | Path, *, stale_after_seconds: int = 90) -> dict[str, object]:
    path = Path(db_path)
    if not path.exists():
        return {"ok": False, "code": "QUEUE_DB_MISSING"}

    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=2)
        conn.row_factory = sqlite3.Row
        now = time.time()
        meta = {
            str(row["key"]): str(row["value"])
            for row in conn.execute("SELECT key, value FROM meta").fetchall()
        }
        counts = {
            str(row["state"]).lower(): int(row["n"])
            for row in conn.execute(
                "SELECT state, COUNT(*) AS n FROM build_tasks GROUP BY state"
            ).fetchall()
        }
        last_event = conn.execute(
            "SELECT created_at FROM build_events ORDER BY event_id DESC LIMIT 1"
        ).fetchone()
        conn.close()
    except sqlite3.Error:
        return {"ok": False, "code": "QUEUE_DB_UNREADABLE"}

    last_event_at = float(last_event["created_at"]) if last_event else None
    stale = last_event_at is not None and (now - last_event_at) > stale_after_seconds
    result: dict[str, object] = {
        "ok": not stale,
        "code": "HEALTHY" if not stale else "HEARTBEAT_STALE",
        "schema_version": meta.get("schema_version"),
        "queue": counts,
        "last_event_age_seconds": None if last_event_at is None else round(max(0.0, now - last_event_at), 3),
    }
    return result


def main() -> int:
    db = os.environ.get("IAO_BUILD_DB", "/var/lib/iao/build-supervisor.sqlite3")
    payload = read_health(db)
    print(json.dumps(payload, sort_keys=True))
    return 0 if payload.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
