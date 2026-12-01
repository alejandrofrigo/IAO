"""Dedicated process for IAO's autonomous construction and proposal workers.

This process is independent of the public API/OIDC lifecycle. It performs only
read-only repository diagnostics and writes advisory proposals to the shared
cognitive queue. It never edits source code or deploys.
"""
from __future__ import annotations

import json
import os
import signal
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from omega.adapters.model import adapter_from_env
from omega.autonomous_core import AutonomousCore
from omega.cognitive_runtime import CognitiveQueue, CognitiveWorker
from omega.construction_runtime import ConstructionPlanner
from omega.store import Store


class ConstructionWorkerRuntime:
    def __init__(self) -> None:
        self.state_dir = Path(os.environ.get("IAO_STATE_DIR", "/var/lib/iao"))
        self.state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.status_path = self.state_dir / "autonomous-core" / "worker-status.json"
        self.stop_event = threading.Event()
        self._runtime_started = False
        self.store: Store | None = None
        self.core: AutonomousCore | None = None
        self.cognitive: CognitiveWorker | None = None
        self.planner: ConstructionPlanner | None = None
        self.model_provider = "not_configured"
        self.last_proposal: dict[str, Any] | None = None
        self.last_error: str | None = None
        self._last_status_write = 0.0
        self._started_epoch: float | None = None
        self._cycles_total = 0
        self._cycles_failed = 0
        self._proposals_total = 0

    @staticmethod
    def _atomic_status(path: Path, payload: dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        temporary = path.with_suffix(".tmp")
        flags = os.O_CREAT | os.O_TRUNC | os.O_WRONLY
        flags |= getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(temporary), flags, 0o600)
        try:
            data = memoryview(
                (json.dumps(payload, sort_keys=True, ensure_ascii=False) + "\n").encode()
            )
            while data:
                written = os.write(fd, data)
                if written <= 0:
                    raise OSError("SHORT_STATUS_WRITE")
                data = data[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temporary, path)
        os.chmod(path, 0o600)
        directory_fd = os.open(str(path.parent), os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)

    def snapshot(self) -> dict[str, Any]:
        now = datetime.now(timezone.utc).isoformat()
        queue_stats: dict[str, Any] = {}
        if self.store is not None:
            try:
                queue_stats = CognitiveQueue(self.store).stats()
            except Exception as exc:
                queue_stats = {"available": False, "error_type": type(exc).__name__}
        now_epoch = time.time()
        uptime_seconds = max(0.0, now_epoch - self._started_epoch) if self._started_epoch is not None else 0.0
        return {
            "schema": "iao-autonomous-worker/1",
            "updated_at": now,
            "heartbeat_epoch": now_epoch,
            "metrics": {
                "uptime_seconds": round(uptime_seconds, 3),
                "cycles_total": self._cycles_total,
                "cycles_failed": self._cycles_failed,
                "proposals_total": self._proposals_total,
            },
            "process_id": os.getpid(),
            "running": self._runtime_started and not self.stop_event.is_set(),
            "model_provider": self.model_provider,
            "cognitive_worker_enabled": self.cognitive is not None,
            "construction_planner_enabled": self.planner is not None,
            "last_proposal": self.last_proposal,
            "last_error": self.last_error,
            "queue": queue_stats,
            "authority": "PROPOSAL_ONLY",
            "source_code_writes": False,
            "tool_execution": False,
            "deployment": False,
        }

    def write_status(self, force: bool = False) -> None:
        now = time.monotonic()
        if not force and now - self._last_status_write < 5:
            return
        self._atomic_status(self.status_path, self.snapshot())
        self._last_status_write = now

    def _heartbeat(self, _timestamp: str | None = None) -> None:
        self.write_status()

    def run(self) -> int:
        audit_key = os.environ.get("AUDIT_HMAC_KEY", "").encode()
        if len(audit_key) < 32:
            self.last_error = "AUDIT_HMAC_KEY_NOT_CONFIGURED"
            self.write_status(force=True)
            return 78

        exit_code = 0
        try:
            self.store = Store(self.state_dir / "omega.db", audit_key=audit_key)
            self.core = AutonomousCore(self.state_dir / "autonomous-core")
            recovered = self.core.recover_interrupted_tasks()
            interval = max(10, min(3600, int(os.environ.get("IAO_AUTONOMY_INTERVAL_SECONDS", "30"))))
            if not self.core.start_worker(interval=interval):
                raise RuntimeError("AUTONOMOUS_CORE_WORKER_ALREADY_ACTIVE")
            self.store.audit(
                "construction-worker", "AUTONOMOUS_CORE_STARTED",
                "autonomous-core", recovered_tasks=len(recovered),
                interval_seconds=interval,
            )

            try:
                model = adapter_from_env(dict(os.environ))
            except Exception as exc:
                model = None
                self.last_error = type(exc).__name__

            queue = CognitiveQueue(self.store)
            # Planning remains deterministic and durable without model credentials.
            # Proposals stay queued; this process has no source-write or deploy authority.
            self.planner = ConstructionPlanner(self.core, queue)
            if model is not None:
                self.model_provider = getattr(model, "provider", "configured_adapter")
                try:
                    lease_seconds = int(os.environ.get("IAO_COGNITIVE_LEASE_SECONDS", "90"))
                except ValueError:
                    lease_seconds = 90
                lease_seconds = max(10, min(600, lease_seconds))
                self.cognitive = CognitiveWorker(
                    queue, model,
                    worker_id="construction-process-" + str(os.getpid()),
                    lease_seconds=lease_seconds,
                    heartbeat_callback=self._heartbeat,
                )
                self.store.audit(
                    "construction-worker", "COGNITIVE_PROPOSAL_WORKER_ENABLED",
                    "cognitive-queue", provider=self.model_provider,
                    authority="PROPOSAL_ONLY",
                )
            else:
                self.last_error = self.last_error or "MODEL_ADAPTER_UNAVAILABLE"
                self.store.audit(
                    "construction-worker", "COGNITIVE_PROPOSAL_WORKER_DISABLED",
                    "cognitive-queue", reason=self.last_error,
                )

            try:
                planner_interval = max(300, min(
                    86400, int(os.environ.get("IAO_CONSTRUCTION_PLANNER_INTERVAL_SECONDS", "86400"))
                ))
            except ValueError:
                planner_interval = 86400

            next_plan = 0.0
            self._runtime_started = True
            self._started_epoch = time.time()
            self.write_status(force=True)
            while not self.stop_event.is_set():
                try:
                    if self.planner is not None and time.monotonic() >= next_plan:
                        self.last_proposal = self.planner.run_once()
                        self._proposals_total += 1
                        self.store.audit(
                            "construction-worker", "CONSTRUCTION_PROPOSAL_QUEUED",
                            self.last_proposal["task_id"], authority="PROPOSAL_ONLY",
                        )
                        next_plan = time.monotonic() + planner_interval
                    if self.cognitive is not None:
                        self.cognitive.run_once()
                    self.last_error = None if self.cognitive is not None else "MODEL_ADAPTER_UNAVAILABLE"
                except Exception as exc:
                    self._cycles_failed += 1
                    self.last_error = type(exc).__name__
                    try:
                        self.store.audit(
                            "construction-worker", "AUTONOMOUS_WORKER_CYCLE_FAILED",
                            "construction-loop", error_type=self.last_error,
                        )
                    except Exception:
                        pass
                self._cycles_total += 1
                self.write_status()
                self.stop_event.wait(2.0)
        except Exception as exc:
            self.last_error = type(exc).__name__
            exit_code = 1
            if self.store is not None:
                try:
                    self.store.audit(
                        "construction-worker", "AUTONOMOUS_WORKER_STARTUP_OR_RUNTIME_FAILED",
                        "construction-loop", error_type=self.last_error,
                    )
                except Exception:
                    pass
        finally:
            self._runtime_started = False
            if self.core is not None:
                try:
                    stopped = self.core.stop_worker(timeout=10)
                    if not stopped and exit_code == 0:
                        self.last_error = "AUTONOMOUS_CORE_STOP_TIMEOUT"
                        exit_code = 1
                except Exception:
                    if exit_code == 0:
                        self.last_error = "AUTONOMOUS_CORE_STOP_FAILED"
                        exit_code = 1
            if self.store is not None:
                try:
                    self.store.audit(
                        "construction-worker", "AUTONOMOUS_WORKER_STOPPED",
                        "construction-loop",
                        decision="GRACEFUL" if exit_code == 0 else "FAILED",
                    )
                except Exception:
                    pass
                try:
                    self.store.close()
                except Exception:
                    if exit_code == 0:
                        self.last_error = "STORE_CLOSE_FAILED"
                        exit_code = 1
            try:
                self.write_status(force=True)
            except Exception:
                if exit_code == 0:
                    exit_code = 1
        return exit_code


def main() -> int:
    runtime = ConstructionWorkerRuntime()

    def request_stop(_signum: int, _frame: Any) -> None:
        runtime.stop_event.set()

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    return runtime.run()


if __name__ == "__main__":
    raise SystemExit(main())
