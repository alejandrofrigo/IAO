"""Atomic liveness heartbeat for the dedicated IAO task worker."""
from __future__ import annotations

import json
import math
import os
import time
from pathlib import Path


def heartbeat_path(state_dir: str | Path) -> Path:
    return Path(state_dir) / "task-worker-heartbeat.json"


def _pid_is_alive(pid: int) -> bool:
    """Check process existence in this container's PID namespace; fail closed."""
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except (ProcessLookupError, OSError):
        return False


def write_worker_heartbeat(
    state_dir: str | Path, worker_id: str, *, status: str = "RUNNING",
) -> None:
    if status not in {"RUNNING", "STOPPED"}:
        raise ValueError("INVALID_WORKER_STATUS")
    directory = Path(state_dir)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = heartbeat_path(directory)
    if path.is_symlink():
        raise RuntimeError("WORKER_HEARTBEAT_SYMLINK_REFUSED")
    payload = {
        "schema": 1,
        "worker_id": worker_id[:128],
        "pid": os.getpid(),
        "status": status,
        "heartbeat_at": time.time(),
    }
    tmp = directory / (path.name + "." + str(os.getpid()) + ".tmp")
    if tmp.is_symlink():
        raise RuntimeError("WORKER_HEARTBEAT_TEMP_SYMLINK_REFUSED")
    fd = os.open(
        tmp, os.O_CREAT | os.O_TRUNC | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        os.write(fd, (json.dumps(payload, sort_keys=True) + "\n").encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    os.chmod(path, 0o600)
    dir_fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def read_worker_heartbeat(
    state_dir: str | Path, *, max_age_seconds: float = 45.0,
    now: float | None = None,
) -> dict:
    path = heartbeat_path(state_dir)
    if path.is_symlink() or not path.is_file():
        return {"running": False, "reason": "HEARTBEAT_MISSING"}
    try:
        if path.stat().st_size > 4096:
            return {"running": False, "reason": "HEARTBEAT_INVALID"}
        data = json.loads(path.read_text(encoding="utf-8"))
        stamp = data.get("heartbeat_at")
        pid = data.get("pid")
        worker_id = data.get("worker_id")
        current = time.time() if now is None else now
        if isinstance(stamp, bool) or not isinstance(stamp, (int, float)):
            return {"running": False, "reason": "HEARTBEAT_STALE_OR_INVALID"}
        age = current - float(stamp)
        if (not math.isfinite(age)
                or data.get("schema") != 1 or data.get("status") != "RUNNING"
                or isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0
                or not isinstance(worker_id, str) or not worker_id
                or age < -5 or age > max_age_seconds):
            return {"running": False, "reason": "HEARTBEAT_STALE_OR_INVALID"}
        if not _pid_is_alive(pid):
            return {"running": False, "reason": "HEARTBEAT_PROCESS_NOT_ALIVE"}
        return {
            "running": True, "worker_id": worker_id,
            "pid": pid, "age_seconds": round(age, 2),
        }
    except (OSError, ValueError, TypeError, KeyError):
        return {"running": False, "reason": "HEARTBEAT_INVALID"}
