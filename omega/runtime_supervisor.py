"""Single-container supervisor for the API and its durable task worker.

Render's persistent disk is attached to one service. Running both processes in
that service gives them the same SQLite database, identity files, peer store,
audit chain and heartbeat path without pretending that a disk is shared across
independent Render services. Readiness remains fail-closed if the worker cannot
start or its heartbeat expires.
"""
from __future__ import annotations

import os
import re
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from threading import Event

STOP = Event()
_CHILDREN: list[subprocess.Popen] = []

_SENSITIVE_FIELD = re.compile(r"(?:token|secret|password|credential|authorization|api[_-]?key)", re.I)
_BEARER_VALUE = re.compile(r"(?i)\bBearer\s+[^\s,;]+")


def _safe_log_value(key: str, value: object) -> str:
    if _SENSITIVE_FIELD.search(key):
        return "[REDACTED]"
    text = str(value).replace("\r", " ").replace("\n", " ").replace(r"\r", " ").replace(r"\n", " ")
    text = _BEARER_VALUE.sub("Bearer [REDACTED]", text)
    return text[:160]


def _next_restart_delay(failures: int, *, base: float = 2.0, maximum: float = 60.0) -> float:
    if failures < 1 or base <= 0 or maximum < base:
        raise ValueError("INVALID_RESTART_BACKOFF")
    return min(maximum, base * (2 ** min(failures - 1, 16)))


def _log(event: str, **fields: object) -> None:
    safe = " ".join(f"{key}={_safe_log_value(key, value)}" for key, value in fields.items())
    print(f"IAO_SUPERVISOR {event}" + (f" {safe}" if safe else ""), flush=True)


def _stop(signum: int, _frame: object) -> None:
    _log("STOP_SIGNAL", signal=signum)
    STOP.set()


def _terminate(child: subprocess.Popen, *, grace: float = 12.0) -> None:
    if child.poll() is not None:
        return
    child.terminate()
    try:
        child.wait(timeout=grace)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait(timeout=5)


def _api_url() -> str:
    host = os.environ.get("IAO_SUPERVISOR_HEALTH_HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8000"))
    return f"http://{host}:{port}/health/live"


def _wait_for_api(child: subprocess.Popen, timeout: float = 60.0) -> bool:
    deadline = time.monotonic() + timeout
    url = _api_url()
    while time.monotonic() < deadline and not STOP.is_set():
        if child.poll() is not None:
            return False
        try:
            request = urllib.request.Request(url, headers={"Accept": "application/json"})
            with urllib.request.urlopen(request, timeout=2.0) as response:
                if response.status == 200:
                    return True
        except (OSError, urllib.error.URLError):
            pass
        STOP.wait(1.0)
    return False


def _worker_configuration_valid() -> tuple[bool, str]:
    production = os.environ.get("APP_ENV", "development") == "production"
    token_name = "OMEGA_TOKEN_KEY" if production else "OMEGA_DEV_TOKEN_KEY"
    token = os.environ.get(token_name, "")
    if len(token) < (32 if production else 16):
        return False, token_name + "_MISSING_OR_TOO_SHORT"
    if len(os.environ.get("AUDIT_HMAC_KEY", "")) < 32:
        return False, "AUDIT_HMAC_KEY_MISSING_OR_TOO_SHORT"

    api_state = Path(os.environ.get("IAO_STATE_DIR", "/var/lib/iao")).expanduser()
    worker_state = Path(os.environ.get("OMEGA_STATE_DIR", "/var/lib/iao")).expanduser()
    try:
        if api_state.resolve(strict=False) != worker_state.resolve(strict=False):
            return False, "API_AND_WORKER_STATE_DIR_MISMATCH"
    except OSError:
        return False, "STATE_DIR_INVALID"
    return True, "CONFIGURED"


def main() -> int:
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    # Create durable auth/audit keys before either child process starts.
    # If the mounted state volume is unavailable or unsafe, fail closed.
    try:
        from omega.runtime_secrets import ensure_runtime_secrets

        state_dir = os.environ.get("IAO_STATE_DIR", "/var/lib/iao")
        secret_result = ensure_runtime_secrets(state_dir)
        _log("RUNTIME_SECRETS_READY", names=secret_result["generated_or_loaded"])
    except Exception as exc:
        _log("RUNTIME_SECRETS_FAILED", reason=getattr(exc, "args", ["INITIALIZATION_FAILED"])[0])
        return 1

    host = os.environ.get("HOST", "0.0.0.0")
    port = str(int(os.environ.get("PORT", "8000")))
    api_command = [
        sys.executable, "-m", "uvicorn", "apps.api.main:app",
        "--host", host, "--port", port,
    ]
    api = subprocess.Popen(api_command, env=os.environ.copy())
    _CHILDREN.append(api)
    _log("API_STARTED", pid=api.pid, port=port)

    if not _wait_for_api(api):
        _log("API_STARTUP_FAILED", exit_code=api.poll())
        _terminate(api)
        return 1

    valid, reason = _worker_configuration_valid()
    worker_enabled = os.environ.get("IAO_TASK_WORKER_ENABLED", "true").lower() in {
        "1", "true", "yes", "on",
    }
    peer_gossip_enabled = os.environ.get("IAO_PEER_GOSSIP_ENABLED", "false").lower() in {
        "1", "true", "yes", "on",
    }
    peer_gossip: subprocess.Popen | None = None
    if peer_gossip_enabled:
        peer_gossip = subprocess.Popen(
            [sys.executable, "-m", "omega.peer_gossip_supervisor"],
            env=os.environ.copy(),
        )
        _CHILDREN.append(peer_gossip)
        _log("PEER_GOSSIP_SUPERVISOR_STARTED", pid=peer_gossip.pid)
    worker: subprocess.Popen | None = None
    if valid and worker_enabled:
        worker = subprocess.Popen(
            [sys.executable, "-m", "omega.task_worker"],
            env=os.environ.copy(),
        )
        _CHILDREN.append(worker)
        _log("TASK_WORKER_STARTED", pid=worker.pid)
    else:
        _log("TASK_WORKER_BLOCKED", reason=reason if not valid else "DISABLED_BY_POLICY")

    failures = 0
    gossip_failures = 0
    max_backoff = max(2.0, float(os.environ.get("IAO_WORKER_RESTART_MAX_SECONDS", "60")))
    worker_started_at = time.monotonic() if worker is not None else None
    gossip_started_at = time.monotonic() if peer_gossip is not None else None
    try:
        while not STOP.wait(2.0):
            api_exit = api.poll()
            if api_exit is not None:
                _log("API_EXITED", exit_code=api_exit)
                return int(api_exit or 0)
            if peer_gossip_enabled and peer_gossip is not None and peer_gossip.poll() is not None:
                gossip_code = peer_gossip.returncode
                if gossip_started_at is not None and time.monotonic() - gossip_started_at >= 60.0:
                    gossip_failures = 0
                gossip_failures += 1
                gossip_backoff = _next_restart_delay(gossip_failures, maximum=max_backoff)
                _log("PEER_GOSSIP_SUPERVISOR_EXITED", exit_code=gossip_code,
                     restart_after=gossip_backoff, failures=gossip_failures)
                if STOP.wait(gossip_backoff):
                    break
                peer_gossip = subprocess.Popen(
                    [sys.executable, "-m", "omega.peer_gossip_supervisor"],
                    env=os.environ.copy(),
                )
                _CHILDREN.append(peer_gossip)
                gossip_started_at = time.monotonic()
                _log("PEER_GOSSIP_SUPERVISOR_RESTARTED", pid=peer_gossip.pid)
            elif peer_gossip is not None and peer_gossip.poll() is None:
                if gossip_started_at is not None and time.monotonic() - gossip_started_at >= 60.0:
                    gossip_failures = 0
            if worker is not None and worker.poll() is not None:
                code = worker.returncode
                if worker_started_at is not None and time.monotonic() - worker_started_at >= 60.0:
                    failures = 0
                failures += 1
                backoff = _next_restart_delay(failures, maximum=max_backoff)
                _log("TASK_WORKER_EXITED", exit_code=code, restart_after=backoff, failures=failures)
                if STOP.wait(backoff):
                    break
                valid, reason = _worker_configuration_valid()
                if not valid:
                    _log("TASK_WORKER_RESTART_BLOCKED", reason=reason)
                    worker = None
                    continue
                worker = subprocess.Popen(
                    [sys.executable, "-m", "omega.task_worker"],
                    env=os.environ.copy(),
                )
                _CHILDREN.append(worker)
                worker_started_at = time.monotonic()
                _log("TASK_WORKER_RESTARTED", pid=worker.pid)
            elif worker is not None and worker.poll() is None:
                if worker_started_at is not None and time.monotonic() - worker_started_at >= 60.0:
                    failures = 0
            elif worker is None and valid and worker_enabled:
                worker = subprocess.Popen(
                    [sys.executable, "-m", "omega.task_worker"],
                    env=os.environ.copy(),
                )
                _CHILDREN.append(worker)
                worker_started_at = time.monotonic()
                _log("TASK_WORKER_STARTED", pid=worker.pid)
    finally:
        for child in reversed(_CHILDREN):
            _terminate(child)
        _log("STOPPED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
