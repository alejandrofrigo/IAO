"""Single-container supervisor for the API and its durable task worker.

Render's persistent disk is attached to one service. Running both processes in
that service gives them the same SQLite database, identity files, peer store,
audit chain and heartbeat path without pretending that a disk is shared across
independent Render services. Readiness remains fail-closed if the worker cannot
start or its heartbeat expires.
"""
from __future__ import annotations

import os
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


def _log(event: str, **fields: object) -> None:
    safe = " ".join(f"{key}={str(value)[:160]}" for key, value in fields.items())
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


def _tor_command(port: str, state_dir: Path) -> list[str]:
    """Build Tor client and v3 onion service command using durable state."""
    tor_state = state_dir / "tor"
    hidden_service = tor_state / "hidden_service"
    tor_state.mkdir(parents=True, exist_ok=True, mode=0o700)
    hidden_service.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(tor_state, 0o700)
    os.chmod(hidden_service, 0o700)
    return [
        os.environ.get("IAO_TOR_BINARY", "tor"),
        "--RunAsDaemon", "0",
        "--DataDirectory", str(tor_state),
        "--SocksPort", "127.0.0.1:9050",
        "--SocksPolicy", "accept 127.0.0.1",
        "--SocksPolicy", "reject *",
        "--HiddenServiceDir", str(hidden_service),
        "--HiddenServiceVersion", "3",
        "--HiddenServicePort", f"80 127.0.0.1:{port}",
        "--Log", "notice stdout",
    ]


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

    host = os.environ.get("HOST", "0.0.0.0")
    port = str(int(os.environ.get("PORT", "8000")))
    api_command = [
        sys.executable, "-m", "uvicorn", "apps.api.main:app",
        "--host", host, "--port", port,
    ]
    tor: subprocess.Popen | None = None
    tor_enabled = os.environ.get("IAO_TOR_ENABLED", "false").lower() in {
        "1", "true", "yes", "on",
    }
    if tor_enabled:
        tor_state = Path(os.environ.get("IAO_STATE_DIR", "/var/lib/iao")).expanduser()
        try:
            tor = subprocess.Popen(_tor_command(port, tor_state), env=os.environ.copy())
        except (OSError, ValueError) as exc:
            _log("TOR_START_FAILED", error=type(exc).__name__)
            return 1
        _CHILDREN.append(tor)
        _log("TOR_STARTED", pid=tor.pid, socks="127.0.0.1:9050")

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

    backoff = 2.0
    max_backoff = max(5.0, float(os.environ.get("IAO_WORKER_RESTART_MAX_SECONDS", "60")))
    try:
        while not STOP.wait(2.0):
            if tor is not None and tor.poll() is not None:
                _log("TOR_EXITED", exit_code=tor.returncode)
                return 1
            api_exit = api.poll()
            if api_exit is not None:
                _log("API_EXITED", exit_code=api_exit)
                return int(api_exit or 0)
            if worker is not None and worker.poll() is not None:
                code = worker.returncode
                _log("TASK_WORKER_EXITED", exit_code=code, restart_after=backoff)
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
                _log("TASK_WORKER_RESTARTED", pid=worker.pid)
                backoff = min(max_backoff, backoff * 2.0)
            elif worker is not None and worker.poll() is None:
                backoff = 2.0
            elif worker is None and valid and worker_enabled:
                worker = subprocess.Popen(
                    [sys.executable, "-m", "omega.task_worker"],
                    env=os.environ.copy(),
                )
                _CHILDREN.append(worker)
                _log("TASK_WORKER_STARTED", pid=worker.pid)
    finally:
        for child in reversed(_CHILDREN):
            _terminate(child)
        _log("STOPPED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
