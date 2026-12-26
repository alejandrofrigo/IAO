"""IAOGPT autonomous kernel: recovery, supervision and bounded evolution.

This kernel is a lifecycle supervisor around the durable AutonomousCore.
It recovers interrupted work, restarts a stopped worker, persists lifecycle
evidence and exposes fail-closed change decisions. It does not invent peer
consent, bypass federated quorum, or execute arbitrary self-written code.
"""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any

from omega.autonomous_core import AutonomousCore
from omega.continuity import ContinuityJournal

KERNEL_PROTOCOL = "IAOGPT_AUTONOMOUS_KERNEL_V1"


class AutonomousKernelError(RuntimeError):
    pass


class AutonomousKernel:
    """Supervise the local autonomous core for the lifetime of the host runtime.

    The host runtime/outer process supervisor is responsible for restarting this
    kernel after a process or machine failure. The kernel handles worker failure
    and task recovery while its host process remains available.
    """

    def __init__(
        self,
        state_dir: str | Path,
        *,
        worker_interval: float = 30.0,
        watchdog_interval: float = 5.0,
        core_factory: Any = AutonomousCore,
        evolution_engine: Any = None,
        evolution_factory: Any = None,
        evolution_interval: int = 60,
    ) -> None:
        if isinstance(worker_interval, bool) or not 1 <= worker_interval <= 3600:
            raise AutonomousKernelError("INVALID_WORKER_INTERVAL")
        if isinstance(watchdog_interval, bool) or not 1 <= watchdog_interval <= 60:
            raise AutonomousKernelError("INVALID_WATCHDOG_INTERVAL")
        self.root = Path(state_dir)
        self.root.mkdir(parents=True, exist_ok=True)
        self.journal = ContinuityJournal(self.root / "kernel-continuity")
        if isinstance(evolution_interval, bool) or not 15 <= evolution_interval <= 3600:
            raise AutonomousKernelError("INVALID_EVOLUTION_INTERVAL")
        # Preserve the pre-existing AutonomousCore state layout in-place.
        self.core = core_factory(self.root)
        self.evolution_engine = evolution_engine
        self.evolution_factory = evolution_factory
        self.evolution_interval = int(evolution_interval)
        self.evolution_thread: threading.Thread | None = None
        self.worker_interval = float(worker_interval)
        self.watchdog_interval = float(watchdog_interval)
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None
        self.lock = threading.RLock()
        self.reactivation_count = 0
        self.started = False
        self.last_recovery: list[str] = []

    def _record(self, event: str, **details: Any) -> None:
        self.journal.append(event, {
            "protocol": KERNEL_PROTOCOL,
            "at_unix": time.time(),
            **details,
        })

    def start(self) -> dict[str, Any]:
        """Recover durable work and start one watchdog; safe to call repeatedly."""
        with self.lock:
            if self.thread is not None and self.thread.is_alive():
                return self.status()
            self.stop_event.clear()
            recovered = self.core.recover_interrupted_tasks()
            self.last_recovery = list(recovered)
            self._record("KERNEL_RECOVERY_COMPLETED",
                         recovered_task_ids=self.last_recovery)
            self.core.start_worker(interval=self.worker_interval)
            self._record("KERNEL_ACTIVATED",
                         worker_interval=self.worker_interval)
            self.thread = threading.Thread(
                target=self._watch,
                name="iaogpt-autonomous-kernel-watchdog",
                daemon=True,
            )
            self.thread.start()
            if self.evolution_engine is not None or self.evolution_factory is not None:
                self._start_evolution()
            self.started = True
            return self.status()

    def _start_evolution(self) -> bool:
        if self.evolution_engine is None and self.evolution_factory is not None:
            try:
                self.evolution_engine = self.evolution_factory()
                self._record("KERNEL_EVOLUTION_ENGINE_INITIALIZED")
            except Exception as exc:
                self._record("KERNEL_EVOLUTION_INITIALIZATION_BLOCKED",
                             error_type=type(exc).__name__,
                             reason=str(exc)[:240])
                return False
        if self.evolution_engine is None:
            return False
        if self.evolution_thread is not None and self.evolution_thread.is_alive():
            return False
        self.evolution_thread = threading.Thread(
            target=self.evolution_engine.run_forever,
            args=(self.stop_event,),
            kwargs={"interval_seconds": self.evolution_interval},
            name="iaogpt-autonomous-evolution",
            daemon=True,
        )
        self.evolution_thread.start()
        self._record("KERNEL_EVOLUTION_ACTIVATED",
                     interval_seconds=self.evolution_interval)
        return True

    def _watch(self) -> None:
        self._record("KERNEL_WATCHDOG_STARTED",
                     watchdog_interval=self.watchdog_interval)
        while not self.stop_event.wait(self.watchdog_interval):
            try:
                worker = self.core.worker
                if worker is None or not worker.is_alive():
                    recovered = self.core.recover_interrupted_tasks()
                    self.last_recovery = list(recovered)
                    restarted = self.core.start_worker(interval=self.worker_interval)
                    self.reactivation_count += 1
                    self._record(
                        "KERNEL_WORKER_AUTO_REACTIVATED",
                        reactivation_count=self.reactivation_count,
                        recovered_task_ids=self.last_recovery,
                        worker_start_requested=restarted,
                    )
                if (self.evolution_engine is not None or self.evolution_factory is not None) and (
                    self.evolution_thread is None or not self.evolution_thread.is_alive()
                ):
                    restarted_evolution = self._start_evolution()
                    self._record("KERNEL_EVOLUTION_AUTO_REACTIVATED",
                                 restart_requested=restarted_evolution)
            except Exception as exc:
                # Keep the watchdog alive. The failure is durable and the next
                # watchdog tick retries recovery rather than masking the error.
                self._record("KERNEL_WATCHDOG_RECOVERY_ERROR",
                             error_type=type(exc).__name__,
                             error=str(exc)[:240])
        self._record("KERNEL_WATCHDOG_STOPPED")

    def evaluate_change(
        self,
        event: dict[str, Any],
        comparison: dict[str, Any],
        *,
        repository: str,
        pr_number: str,
        expected_sha: str,
        base_ref: str,
    ) -> dict[str, Any]:
        """Issue an autonomous bounded-risk decision; high-risk fails closed."""
        from omega.autonomous_change_decision import evaluate

        decision = evaluate(
            event, comparison, repository=repository,
            pr_number=pr_number, expected_sha=expected_sha,
            base_ref=base_ref,
        )
        self._record("KERNEL_CHANGE_DECISION",
                     decision=decision["decision"],
                     risk_level=decision["risk_level"],
                     head_sha=decision["head_sha"],
                     reasons=decision["reasons"])
        return decision

    def status(self) -> dict[str, Any]:
        core_status = self.core.status()
        return {
            "protocol": KERNEL_PROTOCOL,
            "state": "ACTIVE" if self.thread is not None and self.thread.is_alive()
                     else ("STARTED" if self.started else "STOPPED"),
            "watchdog_running": bool(self.thread and self.thread.is_alive()),
            "worker_running": core_status["worker_running"],
            "evolution_running": bool(self.evolution_thread and self.evolution_thread.is_alive()),
            "evolution_enabled": self.evolution_engine is not None or self.evolution_factory is not None,
            "reactivation_count": self.reactivation_count,
            "recovered_task_ids": list(self.last_recovery),
            "core": core_status,
            "authority_boundary": {
                "routine_bounded_decisions": "AUTONOMOUS",
                "high_risk_changes": "FEDERATED_QUORUM_REQUIRED",
                "arbitrary_code_execution": False,
                "github_branch_protection_bypass": False,
                "peer_consent_fabrication": False,
            },
        }

    def stop(self, timeout: float = 10.0) -> bool:
        if isinstance(timeout, bool) or not 0 <= timeout <= 30:
            raise AutonomousKernelError("INVALID_STOP_TIMEOUT")
        self.stop_event.set()
        thread = self.thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=min(timeout, 5.0))
        evolution_thread = self.evolution_thread
        if evolution_thread is not None and evolution_thread is not threading.current_thread():
            evolution_thread.join(timeout=min(timeout, 5.0))
        worker_stopped = self.core.stop_worker(timeout=min(timeout, 5.0))
        stopped = (not (thread and thread.is_alive())
                   and not (evolution_thread and evolution_thread.is_alive())
                   and worker_stopped)
        self._record("KERNEL_DEACTIVATED", clean=stopped)
        self.started = False
        return stopped


def start_autonomous_kernel(state_dir: str | Path, *, service: Any = None) -> tuple[AutonomousKernel | None, list[str], str | None]:
    """Runtime integration point. Set IAO_AUTONOMOUS_CORE_ENABLED=false to disable."""
    if os.environ.get("IAO_AUTONOMOUS_CORE_ENABLED", "1").strip().lower() in {
        "0", "false", "no", "off"
    }:
        return None, [], None
    root = Path(os.environ.get(
        "IAO_AUTONOMOUS_CORE_STATE", str(Path(state_dir) / "iao-autonomous-core")
    ))
    evolution_enabled = os.environ.get("IAO_SELF_EVOLUTION_ENABLED", "true").strip().lower() not in {
        "0", "false", "no", "off"
    }
    evolution_factory = None
    if evolution_enabled and service is not None:
        def evolution_factory():
            from omega.self_evolution_runtime import build_engine
            return build_engine(
                root,
                service,
                Path(os.environ.get("IAO_TOR_STATE_DIR", str(Path(state_dir) / "tor"))),
            )
    kernel = AutonomousKernel(
        root,
        worker_interval=float(os.environ.get("IAO_AUTONOMOUS_CORE_INTERVAL", "30")),
        watchdog_interval=float(os.environ.get("IAO_AUTONOMOUS_KERNEL_WATCHDOG_INTERVAL", "5")),
        evolution_factory=evolution_factory,
        evolution_interval=max(15, min(int(os.environ.get("IAO_SELF_EVOLUTION_INTERVAL", "60")), 3600)),
    )
    result = kernel.start()
    return kernel, result["recovered_task_ids"], str(root)
