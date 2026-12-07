"""Supervise API and task worker in one Render instance and shared disk.

The API and worker intentionally share one SQLite state directory. This is the
SQLite-compatible deployment topology; do not split them across services unless
the store is migrated to a shared database backend.
"""
from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path


def _state_dir() -> Path:
    production = os.environ.get("APP_ENV", "development") == "production"
    configured = os.environ.get("IAO_STATE_DIR") or os.environ.get("OMEGA_STATE_DIR")
    return Path(configured or ("/var/data/iao" if production else ".state"))


def _stop_process(process: subprocess.Popen, timeout: float = 20.0) -> None:
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5.0)


def main() -> int:
    state_dir = _state_dir()
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not state_dir.is_dir() or state_dir.is_symlink():
        raise RuntimeError("IAO_STATE_DIR_MUST_BE_A_REAL_DIRECTORY")
    # Ensure both child processes resolve exactly the directory selected above,
    # including when the production default or legacy fallback was used.
    os.environ["IAO_STATE_DIR"] = str(state_dir)

    stopping = False

    def request_stop(_signum: int, _frame: object) -> None:
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)

    api = subprocess.Popen([
        sys.executable, "-m", "uvicorn", "apps.api.main:app",
        "--host", "0.0.0.0", "--port", os.environ.get("PORT", "10000"),
    ])
    worker: subprocess.Popen | None = None
    worker_started_at: float | None = None
    next_worker_start = 0.0
    restart_delay = 2.0
    try:
        while not stopping:
            if api.poll() is not None:
                return int(api.returncode or 1)
            now = time.monotonic()
            if worker is None or worker.poll() is not None:
                if worker is not None:
                    # Reset only after a sustained run; resetting immediately
                    # after Popen defeats exponential backoff on crash loops.
                    if worker_started_at is not None and now - worker_started_at >= 300.0:
                        restart_delay = 2.0
                    worker = None
                    worker_started_at = None
                    next_worker_start = now + restart_delay
                    restart_delay = min(restart_delay * 2.0, 60.0)
                if worker is None and now >= next_worker_start:
                    worker = subprocess.Popen([
                        sys.executable, "-m", "omega.task_worker",
                    ])
                    worker_started_at = now
            time.sleep(1.0)
    finally:
        if worker is not None:
            _stop_process(worker)
        _stop_process(api)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
