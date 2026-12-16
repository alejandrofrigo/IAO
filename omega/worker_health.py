"""Read-only liveness probe for the actual persistent IAO task worker.

The container runs omega.task_worker, whose authoritative liveness signal is
omega.worker_heartbeat. This probe intentionally does not inspect the separate
build-supervisor SQLite queue.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from omega.worker_heartbeat import read_worker_heartbeat


def read_health(state_dir: str | Path, *, stale_after_seconds: float = 45.0) -> dict[str, object]:
    heartbeat = read_worker_heartbeat(
        state_dir, max_age_seconds=stale_after_seconds,
    )
    if not heartbeat.get("running"):
        reason = str(heartbeat.get("reason", "HEARTBEAT_INVALID"))
        code = {
            "HEARTBEAT_MISSING": "WORKER_HEARTBEAT_MISSING",
            "HEARTBEAT_STALE_OR_INVALID": "WORKER_HEARTBEAT_STALE",
            "HEARTBEAT_PROCESS_NOT_ALIVE": "WORKER_HEARTBEAT_PROCESS_EXITED",
            "HEARTBEAT_INVALID": "WORKER_HEARTBEAT_INVALID",
        }.get(reason, "WORKER_HEARTBEAT_INVALID")
        return {"ok": False, "code": code}

    return {
        "ok": True,
        "code": "HEALTHY",
        "heartbeat_age_seconds": heartbeat.get("age_seconds"),
    }


def main() -> int:
    state_dir = os.environ.get("OMEGA_STATE_DIR", "/var/lib/iao")
    payload = read_health(state_dir)
    print(json.dumps(payload, sort_keys=True))
    return 0 if payload.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
