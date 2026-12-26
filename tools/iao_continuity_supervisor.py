"""Restart a failed IAO runtime indefinitely with bounded backoff and recovery audit.

This supervises an IAO process only. It cannot supervise or restart a hosted
ChatGPT session or bypass the lifecycle controls of an external model provider.
"""
from __future__ import annotations

import argparse
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

from omega.continuity import ContinuityJournal

_STOP = threading.Event()
_CHILD: subprocess.Popen | None = None


def _handle_stop(_signum, _frame):
    _STOP.set()
    child = _CHILD
    if child is not None and child.poll() is None:
        child.terminate()


def supervise(
    command: list[str],
    state_dir: str | Path,
    *,
    max_restarts: int | None = None,
    min_backoff: float = 1.0,
    max_backoff: float = 60.0,
) -> int:
    """Run a child and restart crashes; None means no restart-count ceiling."""
    global _CHILD
    if not command or any(not isinstance(arg, str) for arg in command):
        raise ValueError("A non-empty argument list is required")
    if max_restarts is not None and (isinstance(max_restarts, bool) or max_restarts < 0):
        raise ValueError("max_restarts must be non-negative or None")
    if min_backoff <= 0 or max_backoff < min_backoff:
        raise ValueError("Invalid backoff range")

    root = Path(state_dir)
    root.mkdir(parents=True, exist_ok=True)
    journal = ContinuityJournal(root / "supervisor")
    core_state = root / "core"
    child_env = {**os.environ, "IAO_AUTONOMOUS_CORE_STATE": str(core_state)}

    # Reconcile durable task state before starting the replacement runtime.
    from omega.autonomous_core import AutonomousCore
    core = AutonomousCore(core_state)
    recovered = core.recover_interrupted_tasks()
    journal.append("SUPERVISOR_RECOVERY_COMPLETE", {"recovered_task_ids": recovered})

    crashes = 0
    while not _STOP.is_set():
        journal.append("SUPERVISOR_CHILD_STARTING", {
            "attempt": crashes + 1, "command": command[0],
        })
        _CHILD = subprocess.Popen(command, env=child_env)
        code = _CHILD.wait()
        _CHILD = None

        if _STOP.is_set():
            journal.append("SUPERVISOR_STOPPED", {"child_exit_code": code})
            return 0
        if code == 0:
            journal.append("SUPERVISOR_CHILD_EXITED_CLEANLY", {"exit_code": code})
            return 0

        crashes += 1
        journal.append("SUPERVISOR_CHILD_CRASHED", {
            "exit_code": code, "crash_count": crashes,
        })
        if max_restarts is not None and crashes > max_restarts:
            journal.append("SUPERVISOR_RESTART_LIMIT_REACHED", {
                "max_restarts": max_restarts,
            })
            return 1

        delay = min(min_backoff * (2 ** min(crashes - 1, 20)), max_backoff)
        journal.append("SUPERVISOR_RESTART_SCHEDULED", {
            "delay_seconds": delay, "crash_count": crashes,
        })
        _STOP.wait(delay)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", default=".state/iao-continuity")
    parser.add_argument("--max-restarts", type=int, default=0,
                        help="0 means unlimited restarts (default)")
    parser.add_argument("--min-backoff", type=float, default=1.0)
    parser.add_argument("--max-backoff", type=float, default=60.0)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()

    command = args.command or [sys.executable, "-m", "omega.server"]
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        parser.error("missing child command")

    signal.signal(signal.SIGTERM, _handle_stop)
    signal.signal(signal.SIGINT, _handle_stop)
    return supervise(
        command, args.state_dir,
        max_restarts=None if args.max_restarts == 0 else args.max_restarts,
        min_backoff=args.min_backoff,
        max_backoff=args.max_backoff,
    )


if __name__ == "__main__":
    raise SystemExit(main())
