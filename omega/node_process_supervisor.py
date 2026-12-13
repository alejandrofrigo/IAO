"""Node-local process supervisor for reversible IAOGPT peer releases.

The command is immutable node configuration, never model or network supplied.
Each participating peer runs its own supervisor and owns its own process lifecycle.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from omega.release_activation import ActivationRejected, ReleaseActivationSupervisor
from omega.federation_identity import load_or_create_key


class NodeProcessSupervisor:
    def __init__(self, state_dir: str | Path, app_root: str | Path, *,
                 command: list[str], health_timeout: int = 120,
                 poll_seconds: int = 15):
        if (not isinstance(command, list) or not command or len(command) > 24
                or any(not isinstance(x, str) or not x or len(x) > 512
                       or "\x00" in x for x in command)):
            raise ValueError("NODE_PROCESS_COMMAND_INVALID")
        self.state = Path(state_dir).resolve()
        self.app_root = Path(app_root).resolve(strict=True)
        self.command = command
        self.health_timeout = max(15, min(int(health_timeout), 600))
        self.poll_seconds = max(5, min(int(poll_seconds), 120))
        self.identity_key = load_or_create_key(self.state / "federation-node-ed25519.key")
        self.activation = ReleaseActivationSupervisor(self.state, timeout_seconds=45)
        self.runtime = self.state / "federation" / "runtime"
        self.runtime.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.pid_file = self.state / "federation" / "node-process.json"
        self.stop_requested = False
        self.child: subprocess.Popen | None = None
        self.active_digest: str | None = None
        self.baseline_runtime = self.runtime / "baseline"

    def _candidate_releases(self) -> list[Path]:
        values = []
        for path in self.activation.releases.iterdir():
            if path.is_symlink() or not path.is_dir() or len(path.name) != 64:
                continue
            metadata = path / "promotion.json"
            if metadata.is_symlink() or not metadata.is_file():
                continue
            values.append(path)
        return sorted(values, key=lambda p: p.stat().st_mtime)

    def _prepare_runtime(self, release: Path) -> Path:
        import shutil
        target = self.runtime / release.name
        if target.exists():
            if target.is_symlink() or not target.is_dir():
                raise RuntimeError("RUNTIME_RELEASE_PATH_INVALID")
            shutil.rmtree(target)
        shutil.copytree(self.app_root, target, symlinks=False,
                        ignore=shutil.ignore_patterns(".git", ".venv", "__pycache__",
                                                      ".pytest_cache", ".state"))
        manifest = json.loads((release / "promotion.json").read_text())["manifest"]
        for item in manifest["files"]:
            relative = Path(item["path"])
            if relative.is_absolute() or ".." in relative.parts:
                raise RuntimeError("RUNTIME_MANIFEST_PATH_INVALID")
            source = release / relative
            destination = target / relative
            if source.is_symlink() or not source.is_file():
                raise RuntimeError("RUNTIME_RELEASE_FILE_MISSING")
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(source.read_bytes())
            os.chmod(destination, 0o500)
        return target

    def _health(self, started: float) -> bool:
        report = self.state / "federation" / "libp2p" / "federation-report.json"
        deadline = time.monotonic() + self.health_timeout
        while time.monotonic() < deadline and not self.stop_requested:
            if self.child is None or self.child.poll() is not None:
                return False
            try:
                if report.is_file() and not report.is_symlink():
                    data = json.loads(report.read_text(encoding="utf-8"))
                    age = time.time() - report.stat().st_mtime
                    if (data.get("schema") == "IAOGPT_LIBP2P_FEDERATION_V1"
                            and isinstance(data.get("peer_id"), str)
                            and data.get("peer_id")
                            and age <= 45
                            and report.stat().st_mtime >= started):
                        return True
            except (OSError, ValueError, TypeError):
                pass
            time.sleep(1)
        return False

    def _launch(self, runtime: Path) -> subprocess.Popen:
        active = self.activation.active.resolve(strict=True) if self.activation.active.is_symlink() else None
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join(
            ([str(active)] if active else []) + [str(runtime), env.get("PYTHONPATH", "")]
        ).rstrip(os.pathsep)
        env["IAO_STATE_DIR"] = str(self.state)
        env["IAO_ACTIVE_RELEASE"] = str(active)
        return subprocess.Popen(
            self.command, cwd=runtime, env=env,
            stdin=subprocess.DEVNULL, stdout=None, stderr=None,
            start_new_session=True, close_fds=True,
        )

    def _stop_child(self, child: subprocess.Popen | None) -> None:
        if child is None or child.poll() is not None:
            return
        try:
            os.killpg(child.pid, signal.SIGTERM)
            child.wait(timeout=20)
        except subprocess.TimeoutExpired:
            os.killpg(child.pid, signal.SIGKILL)
            child.wait(timeout=10)
        except ProcessLookupError:
            pass

    def _write_status(self, status: str, digest: str | None, detail: str = "") -> None:
        public_raw = self.identity_key.public_key().public_bytes_raw()
        body = {
            "schema": "IAOGPT_NODE_PROCESS_SUPERVISOR_V1",
            "node_id": hashlib.sha256(public_raw).hexdigest()[:16],
            "public_key": public_raw.hex(),
            "status": status, "release_digest": digest,
            "pid": self.child.pid if self.child and self.child.poll() is None else None,
            "updated_at": time.time(), "detail": detail[:500],
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        payload = {**body, "signature": self.identity_key.sign(
            b"IAOGPT_NODE_PROCESS_STATUS_V1\x00" + canonical
        ).hex()}
        temp = self.pid_file.with_suffix(".tmp")
        temp.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
        os.chmod(temp, 0o600)
        os.replace(temp, self.pid_file)

    def activate(self, release: Path) -> bool:
        # Verify signer and every file path/hash before copying anything into runtime.
        validator = getattr(self.activation, "_release", None)
        if callable(validator):
            validator(release)
        digest = release.name
        runtime = self._prepare_runtime(release)
        previous_digest = self.active_digest
        previous_child = self.child
        previous_runtime = (self.runtime / previous_digest) if previous_digest else self.baseline_runtime
        previous_pointer = os.readlink(self.activation.active) if self.activation.active.is_symlink() else None

        # Stop old process before binding the same P2P ports. If candidate fails,
        # restore pointer and restart the old immutable runtime.
        self._stop_child(previous_child)
        self.child = None
        result = self.activation.activate(
            release, health_command=[sys.executable, "-c", "import os,pathlib; p=pathlib.Path(os.environ['IAO_ACTIVE_RELEASE']); assert p.is_dir()"],
        )
        if result.get("status") != "HEALTHY_POINTER_SWITCH":
            if previous_runtime and previous_runtime.is_dir():
                self.child = self._launch(previous_runtime) if previous_digest else subprocess.Popen(
                    self.command, cwd=previous_runtime,
                    env={**os.environ, "PYTHONPATH": str(previous_runtime),
                         "IAO_STATE_DIR": str(self.state)},
                    stdin=subprocess.DEVNULL, start_new_session=True,
                )
                self.active_digest = previous_digest
            self._write_status("ROLLED_BACK", previous_digest, "candidate pointer validation failed")
            return False

        started = time.time()
        try:
            self.child = self._launch(runtime)
            if not self._health(started):
                raise RuntimeError("CANDIDATE_NODE_HEALTH_TIMEOUT")
        except Exception as exc:
            self._stop_child(self.child)
            self.child = None
            if previous_pointer:
                rollback = self.activation.active.with_name("active-release.rollback")
                rollback.unlink(missing_ok=True)
                os.symlink(previous_pointer, rollback)
                os.replace(rollback, self.activation.active)
            else:
                self.activation.active.unlink(missing_ok=True)
            if previous_runtime and previous_runtime.is_dir():
                self.child = self._launch(previous_runtime) if previous_digest else subprocess.Popen(
                    self.command, cwd=previous_runtime,
                    env={**os.environ, "PYTHONPATH": str(previous_runtime),
                         "IAO_STATE_DIR": str(self.state)},
                    stdin=subprocess.DEVNULL, start_new_session=True,
                )
                self.active_digest = previous_digest
                self._write_status("ROLLED_BACK", previous_digest, str(exc))
            else:
                self._write_status("FAILED_NO_PREVIOUS_PROCESS", digest, str(exc))
            return False

        self.active_digest = digest
        self._write_status("RUNNING", digest)
        return True

    def run(self) -> int:
        lock_path = self.state / "federation" / "node-process-supervisor.lock"
        lock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with lock_path.open("a+") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RuntimeError("NODE_PROCESS_SUPERVISOR_ALREADY_RUNNING")
            if not self.baseline_runtime.exists():
                import shutil
                shutil.copytree(self.app_root, self.baseline_runtime,
                                symlinks=False,
                                ignore=shutil.ignore_patterns(".git", ".venv",
                                                              "__pycache__", ".pytest_cache", ".state"))
            candidates = self._candidate_releases()
            # Recover the exact active release after supervisor restart before
            # considering a newer candidate. Never silently fall back to baseline
            # while the active pointer names a promoted release.
            if self.activation.active.is_symlink():
                active_release = self.activation._release(
                    self.activation.active.resolve(strict=True)
                )
                self.active_digest = active_release.name
                active_runtime = self._prepare_runtime(active_release)
                self.child = self._launch(active_runtime)
                if not self._health(time.time()):
                    self._stop_child(self.child)
                    self.child = None
                    self._write_status("ACTIVE_RELEASE_UNHEALTHY", self.active_digest)
                    raise RuntimeError("ACTIVE_RELEASE_RECOVERY_HEALTH_FAILED")
                self._write_status("RUNNING", self.active_digest)
            elif self.activation.active.exists():
                raise RuntimeError("ACTIVE_RELEASE_POINTER_NOT_SYMLINK")
            elif candidates:
                self.activate(candidates[-1])
            else:
                self.child = subprocess.Popen(
                    self.command, cwd=self.baseline_runtime,
                    env={**os.environ, "PYTHONPATH": str(self.baseline_runtime),
                         "IAO_STATE_DIR": str(self.state)},
                    stdin=subprocess.DEVNULL, start_new_session=True,
                )
                if not self._health(time.time()):
                    self._stop_child(self.child)
                    self.child = None
                    self._write_status("BASELINE_NODE_UNHEALTHY", None)
                else:
                    self._write_status("RUNNING_BASELINE", None)
            while not self.stop_requested:
                if self.child is None or self.child.poll() is not None:
                    self._write_status("PROCESS_EXITED", self.active_digest)
                    current = (self.runtime / self.active_digest) if self.active_digest else self.baseline_runtime
                    if current.is_dir():
                        self.child = self._launch(current) if self.active_digest else subprocess.Popen(
                            self.command, cwd=current,
                            env={**os.environ, "PYTHONPATH": str(current),
                                 "IAO_STATE_DIR": str(self.state)},
                            stdin=subprocess.DEVNULL, start_new_session=True,
                        )
                        if not self._health(time.time()):
                            self._stop_child(self.child)
                            self.child = None
                candidates = self._candidate_releases()
                if candidates and candidates[-1].name != self.active_digest and not self.stop_requested:
                    self.activate(candidates[-1])
                if self.child is not None and self.child.poll() is None:
                    self._write_status(
                        "RUNNING" if self.active_digest else "RUNNING_BASELINE",
                        self.active_digest,
                    )
                time.sleep(self.poll_seconds)
            self._stop_child(self.child)
            self.child = None
        return 0

    def stop(self, *_args: Any) -> None:
        self.stop_requested = True


def main() -> int:
    state = Path(os.environ.get("IAO_STATE_DIR", "/var/lib/iao"))
    app = Path(os.environ.get("IAO_APP_ROOT", "/app"))
    raw = os.environ.get("IAO_NODE_PROCESS_COMMAND",
                         '["python","tools/iao_libp2p_federation_node.py"]')
    command = json.loads(raw)
    supervisor = NodeProcessSupervisor(
        state, app, command=command,
        health_timeout=int(os.environ.get("IAO_NODE_HEALTH_TIMEOUT", "120")),
        poll_seconds=int(os.environ.get("IAO_NODE_SUPERVISOR_POLL", "15")),
    )
    signal.signal(signal.SIGTERM, supervisor.stop)
    signal.signal(signal.SIGINT, supervisor.stop)
    return supervisor.run()


if __name__ == "__main__":
    raise SystemExit(main())
