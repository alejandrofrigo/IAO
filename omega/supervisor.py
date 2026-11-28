"""Bounded, single-instance process supervisor with durable operational state."""
from __future__ import annotations

import fcntl
import json
import os
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from types import FrameType


class SupervisorAlreadyRunning(RuntimeError):
    """Raised when another supervisor owns the configured lock."""


class _DurableState:
    def __init__(self, directory: str | None):
        self.directory = Path(directory) if directory else None
        self.lock_file = None
        if self.directory is not None:
            self.directory.mkdir(parents=True, exist_ok=True)
            self.lock_file = (self.directory / "supervisor.lock").open("a+", encoding="utf-8")
            try:
                fcntl.flock(self.lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                self.lock_file.close()
                self.lock_file = None
                raise SupervisorAlreadyRunning("SUPERVISOR_ALREADY_RUNNING") from exc

    def write(self, state: str, **fields) -> None:
        if self.directory is None:
            return
        record = {
            "state": state,
            "supervisor_pid": os.getpid(),
            "updated_at": datetime.now(timezone.utc).isoformat(),
            **fields,
        }
        target = self.directory / "status.json"
        temporary = self.directory / ("status.json.tmp-" + str(os.getpid()))
        temporary.write_text(json.dumps(record, sort_keys=True) + "\\n", encoding="utf-8")
        os.replace(temporary, target)
        with (self.directory / "events.jsonl").open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(record, sort_keys=True) + "\\n")
            stream.flush()
            os.fsync(stream.fileno())

    def close(self) -> None:
        if self.lock_file is not None:
            fcntl.flock(self.lock_file.fileno(), fcntl.LOCK_UN)
            self.lock_file.close()
            self.lock_file = None


def supervise(
    cmd: list[str],
    max_restarts: int | None = 5,
    window: float = 60.0,
    shutdown_grace: float = 5.0,
    state_dir: str | None = None,
) -> int:
    if not cmd or not all(isinstance(part, str) and part for part in cmd):
        raise ValueError("INVALID_SUPERVISOR_COMMAND")
    if max_restarts is not None and (type(max_restarts) is not int or max_restarts < 0):
        raise ValueError("INVALID_SUPERVISOR_RESTART_LIMIT")
    if not isinstance(window, (int, float)) or isinstance(window, bool) or not 0 < window <= 86400:
        raise ValueError("INVALID_SUPERVISOR_RESTART_WINDOW")
    if not isinstance(shutdown_grace, (int, float)) or isinstance(shutdown_grace, bool) or not 0 < shutdown_grace <= 120:
        raise ValueError("INVALID_SUPERVISOR_SHUTDOWN_GRACE")

    durable = _DurableState(state_dir)
    restarts: list[float] = []
    child: dict[str, subprocess.Popen[bytes] | None] = {"p": None}
    stopping = {"v": False}

    def record(state: str, **fields) -> None:
        durable.write(state, restart_count=len(restarts), **fields)

    def terminate_child(force: bool = False) -> None:
        p = child["p"]
        if p is None or p.poll() is not None:
            return
        try:
            os.killpg(p.pid, signal.SIGKILL if force else signal.SIGTERM)
        except ProcessLookupError:
            pass

    def stop(_s: int, _f: FrameType | None) -> None:
        stopping["v"] = True
        terminate_child()

    previous_handlers = {}
    for sig in (signal.SIGTERM, signal.SIGINT):
        previous_handlers[sig] = signal.signal(sig, stop)

    try:
        record("STARTING", command=cmd)
        while True:
            if stopping["v"]:
                record("STOPPED")
                return 0
            p = subprocess.Popen(cmd, env=os.environ.copy(), start_new_session=True)
            child["p"] = p
            record("CHILD_STARTED", child_pid=p.pid)
            shutdown_deadline: float | None = None
            try:
                while p.poll() is None:
                    if stopping["v"]:
                        if shutdown_deadline is None:
                            terminate_child()
                            shutdown_deadline = time.monotonic() + shutdown_grace
                        elif time.monotonic() >= shutdown_deadline:
                            terminate_child(force=True)
                            break
                    time.sleep(0.05)
                code = p.wait()
            finally:
                child["p"] = None
            if stopping["v"] or code == 0:
                record("STOPPED", exit_code=code)
                return 0
            now = time.monotonic()
            restarts = [t for t in restarts if now - t < window] + [now]
            record("CHILD_EXITED", exit_code=code, child_pid=p.pid)
            sys.stderr.write(
                f'{{"event":"runtime_exit","code":{code},"restarts_in_window":{len(restarts)}}}\\n'
            )
            if max_restarts is not None and len(restarts) > max_restarts:
                record("HALTED", reason="restart_limit", exit_code=code)
                sys.stderr.write('{"event":"HALT","reason":"restart_limit"}\\n')
                return 1
            delay = min(0.25 * 2 ** len(restarts), 5)
            record("RESTART_BACKOFF", delay_seconds=delay, exit_code=code)
            deadline = time.monotonic() + delay
            while not stopping["v"] and time.monotonic() < deadline:
                time.sleep(min(0.1, deadline - time.monotonic()))
    finally:
        terminate_child(force=True)
        durable.close()
        for sig, handler in previous_handlers.items():
            signal.signal(sig, handler)


if __name__ == "__main__":
    command = sys.argv[1:]
    if command[:1] == ["--"]:
        command = command[1:]
    if not command:
        command = [sys.executable, "-m", "omega.server"]
    restart_limit = os.environ.get("IAO_SUPERVISOR_MAX_RESTARTS", "5").strip().lower()
    if restart_limit in {"unlimited", "none", "infinite"}:
        max_restarts = None
    else:
        try:
            max_restarts = int(restart_limit)
        except ValueError:
            raise SystemExit("IAO_SUPERVISOR_MAX_RESTARTS must be a non-negative integer or 'unlimited'")
    state_dir = os.environ.get("IAO_SUPERVISOR_STATE_DIR") or None
    raise SystemExit(supervise(command, max_restarts=max_restarts, state_dir=state_dir))
