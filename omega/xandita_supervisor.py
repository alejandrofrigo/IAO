"""Cross-platform supervisor for two isolated Xandita-hosted IAOGPT runtimes.

The supervisor is itself intended to be launched by the host OS service manager.
It never shares runtime state or credentials and never grants federation consent.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable


@dataclass(frozen=True)
class RuntimeSpec:
    name: str
    state_dir: Path
    listen_port: int


def _private_directory(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink() or not path.is_dir():
        raise RuntimeError("XANDITA_SUPERVISOR_STATE_PATH_REFUSED")
    if os.name == "posix":
        os.chmod(path, 0o700)
        if path.stat().st_mode & 0o077:
            raise RuntimeError("XANDITA_SUPERVISOR_STATE_PERMISSIONS_INVALID")


def runtime_specs(environ: dict[str, str] | None = None) -> tuple[Path, tuple[RuntimeSpec, RuntimeSpec]]:
    """Resolve two non-overlapping runtime roots and transport listener ports."""
    env = os.environ if environ is None else environ
    root = Path(env.get(
        "IAO_XANDITA_SUPERVISOR_STATE_DIR",
        str(Path.home() / ".iao" / "xandita-supervisor"),
    )).expanduser()
    ports: list[int] = []
    for key, default in (
        ("IAO_XANDITA_RUNTIME1_PORT", 41000),
        ("IAO_XANDITA_RUNTIME2_PORT", 41002),
    ):
        raw = env.get(key, str(default))
        try:
            port = int(raw)
        except (TypeError, ValueError) as exc:
            raise ValueError("XANDITA_SUPERVISOR_PORT_INVALID") from exc
        if isinstance(raw, bool) or not 1024 <= port <= 65534:
            raise ValueError("XANDITA_SUPERVISOR_PORT_INVALID")
        ports.append(port)
    if ports[0] == ports[1] or set((ports[0], ports[0] + 1)) & set((ports[1], ports[1] + 1)):
        raise ValueError("XANDITA_SUPERVISOR_PORT_COLLISION")
    specs = (
        RuntimeSpec("runtime-1", root / "runtime-1", ports[0]),
        RuntimeSpec("runtime-2", root / "runtime-2", ports[1]),
    )
    if specs[0].state_dir == specs[1].state_dir:
        raise RuntimeError("XANDITA_SUPERVISOR_STATE_COLLISION")
    return root, specs


class XanditaRuntimeSupervisor:
    """Keep two separately persisted runtime processes alive with bounded backoff."""

    def __init__(
        self,
        *,
        environ: dict[str, str] | None = None,
        popen: Callable[..., Any] = subprocess.Popen,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
        poll_seconds: float = 2.0,
        max_backoff_seconds: float = 60.0,
    ) -> None:
        self.environ = dict(os.environ if environ is None else environ)
        self.root, self.specs = runtime_specs(self.environ)
        self.popen = popen
        self.clock = clock
        self.sleeper = sleeper
        self.poll_seconds = max(0.1, poll_seconds)
        self.max_backoff_seconds = max(1.0, max_backoff_seconds)
        self.children: dict[str, Any] = {}
        self.started_at: dict[str, float] = {}
        self.restart_count = {spec.name: 0 for spec in self.specs}
        self.next_start_at = {spec.name: 0.0 for spec in self.specs}
        self.last_exit_code: dict[str, int | None] = {spec.name: None for spec in self.specs}
        self.stopping = False
        _private_directory(self.root)
        for spec in self.specs:
            _private_directory(spec.state_dir)

    def _spawn(self, spec: RuntimeSpec) -> None:
        child_env = dict(self.environ)
        child_env["IAO_STATE_DIR"] = str(spec.state_dir)
        child_env["IAO_XANDITA_LISTEN_PORT"] = str(spec.listen_port)
        child_env["IAO_XANDITA_RUNTIME_SLOT"] = spec.name
        # A supervisor must never turn host configuration into implicit consent.
        child_env["IAO_LIBP2P_FEDERATION_CONSENT"] = "false"
        child_env["IAO_LIBP2P_AUTO_ADMIT_BASIC"] = "false"
        command = [sys.executable, "-m", "omega.xandita_runtime"]
        kwargs: dict[str, Any] = {
            "env": child_env,
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.DEVNULL,
            "stderr": subprocess.DEVNULL,
            "close_fds": True,
        }
        if os.name == "nt":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        else:
            kwargs["start_new_session"] = True
        self.children[spec.name] = self.popen(command, **kwargs)
        self.started_at[spec.name] = self.clock()
        self.next_start_at[spec.name] = 0.0

    def _record_exit(self, spec: RuntimeSpec, code: int) -> None:
        self.last_exit_code[spec.name] = code
        self.children.pop(spec.name, None)
        self.started_at.pop(spec.name, None)
        self.restart_count[spec.name] += 1
        exponent = min(self.restart_count[spec.name] - 1, 10)
        self.next_start_at[spec.name] = self.clock() + min(
            self.max_backoff_seconds, 2.0 ** exponent,
        )

    def _record_spawn_failure(self, spec: RuntimeSpec) -> None:
        self.last_exit_code[spec.name] = -1
        self.restart_count[spec.name] += 1
        exponent = min(self.restart_count[spec.name] - 1, 10)
        self.next_start_at[spec.name] = self.clock() + min(
            self.max_backoff_seconds, 2.0 ** exponent,
        )

    def snapshot(self) -> dict[str, Any]:
        now = self.clock()
        runtimes = []
        for spec in self.specs:
            child = self.children.get(spec.name)
            alive = child is not None and child.poll() is None
            runtimes.append({
                "runtime": spec.name,
                "process_id": child.pid if alive else None,
                "process_state": ("PROCESS_ALIVE" if alive else ("STOPPED" if self.stopping else "RESTART_PENDING")),
                "state_directory": str(spec.state_dir),
                "listen_port": spec.listen_port,
                "restart_count": self.restart_count[spec.name],
                "last_exit_code": self.last_exit_code[spec.name],
                "next_restart_in_seconds": max(
                    0.0, round(self.next_start_at[spec.name] - now, 3),
                ),
            })
        return {
            "schema": "IAOGPT_XANDITA_TWO_RUNTIME_SUPERVISOR_V1",
            "updated_at": int(time.time()),
            "supervisor_state": "STOPPING" if self.stopping else "RUNNING",
            "independence_contract": {
                "separate_processes": True,
                "separate_state_directories": True,
                "separate_transport_ports": True,
                "federation_consent_granted": False,
            },
            "runtimes": runtimes,
        }

    def write_status(self) -> None:
        target = self.root / "supervisor-status.json"
        temporary = target.with_suffix(".json.tmp")
        payload = json.dumps(self.snapshot(), sort_keys=True, separators=(",", ":"))
        with temporary.open("w", encoding="utf-8") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        if os.name == "posix":
            os.chmod(temporary, 0o600)
        os.replace(temporary, target)

    def step(self) -> None:
        now = self.clock()
        for spec in self.specs:
            child = self.children.get(spec.name)
            if child is not None:
                code = child.poll()
                if code is not None:
                    self._record_exit(spec, int(code))
            if spec.name not in self.children and now >= self.next_start_at[spec.name]:
                try:
                    self._spawn(spec)
                except OSError:
                    # One broken launch must not take down the other runtime.
                    self._record_spawn_failure(spec)
        self.write_status()

    def run_forever(self) -> None:
        try:
            while not self.stopping:
                self.step()
                self.sleeper(self.poll_seconds)
        finally:
            self.stop()

    def stop(self) -> None:
        self.stopping = True
        for child in list(self.children.values()):
            if child.poll() is None:
                child.terminate()
        deadline = self.clock() + 10.0
        for name, child in list(self.children.items()):
            while child.poll() is None and self.clock() < deadline:
                self.sleeper(0.1)
            if child.poll() is None:
                child.kill()
            self.last_exit_code[name] = child.poll()
        self.children.clear()
        self.write_status()


def main() -> None:
    supervisor = XanditaRuntimeSupervisor()
    previous_handlers: dict[int, Any] = {}

    def request_stop(signum: int, frame: Any) -> None:
        supervisor.stopping = True

    for signum in (signal.SIGINT, signal.SIGTERM):
        previous_handlers[signum] = signal.signal(signum, request_stop)
    try:
        supervisor.run_forever()
    finally:
        for signum, handler in previous_handlers.items():
            signal.signal(signum, handler)


if __name__ == "__main__":
    main()
