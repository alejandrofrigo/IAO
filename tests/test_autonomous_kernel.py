from __future__ import annotations

import threading
import time

from omega.autonomous_kernel import AutonomousKernel, KERNEL_PROTOCOL


class FakeCore:
    def __init__(self, state_dir):
        self.worker = None
        self.started = 0
        self.recovered = 0
        self.stopped = 0
        self.state_dir = state_dir

    def recover_interrupted_tasks(self):
        self.recovered += 1
        return ["task-recovered"] if self.recovered == 1 else []

    def start_worker(self, interval=30):
        if self.worker is not None and self.worker.is_alive():
            return False
        self.worker = threading.Thread(target=lambda: time.sleep(60), daemon=True)
        self.worker.start()
        self.started += 1
        return True

    def stop_worker(self, timeout=5):
        self.stopped += 1
        return True

    def status(self):
        return {"worker_running": bool(self.worker and self.worker.is_alive()),
                "version": "test", "policy": "test", "task_count": 0,
                "task_states": {}}


def test_kernel_starts_and_recovers_before_worker(tmp_path):
    kernel = AutonomousKernel(tmp_path, core_factory=FakeCore, watchdog_interval=1)
    status = kernel.start()
    assert status["protocol"] == KERNEL_PROTOCOL
    assert status["watchdog_running"] is True
    assert status["worker_running"] is True
    assert status["recovered_task_ids"] == ["task-recovered"]
    assert kernel.core.recovered == 1
    assert kernel.core.state_dir == tmp_path
    kernel.stop()


def test_kernel_watchdog_reactivates_dead_worker(tmp_path):
    kernel = AutonomousKernel(tmp_path, core_factory=FakeCore, watchdog_interval=1)
    kernel.start()
    kernel.core.worker.join(timeout=0.1)
    kernel.core.worker = None
    deadline = time.monotonic() + 3
    while kernel.reactivation_count == 0 and time.monotonic() < deadline:
        time.sleep(0.05)
    assert kernel.reactivation_count >= 1
    assert kernel.core.started >= 2
    kernel.stop()


def test_kernel_stop_is_idempotent_and_durable(tmp_path):
    kernel = AutonomousKernel(tmp_path, core_factory=FakeCore, watchdog_interval=1)
    kernel.start()
    assert kernel.stop() is True
    assert kernel.stop() is True
    assert kernel.journal.verify()["valid"] is True


class ReturningEvolutionEngine:
    def __init__(self):
        self.calls = 0

    def run_forever(self, stop_event, *, interval_seconds=60):
        self.calls += 1
        if self.calls == 1:
            return
        stop_event.wait(30)


def test_kernel_reactivates_evolution_loop_after_unexpected_exit(tmp_path):
    engine = ReturningEvolutionEngine()
    kernel = AutonomousKernel(
        tmp_path, core_factory=FakeCore, watchdog_interval=1,
        evolution_engine=engine, evolution_interval=15,
    )
    kernel.start()
    deadline = time.monotonic() + 4
    while engine.calls < 2 and time.monotonic() < deadline:
        time.sleep(0.05)
    assert engine.calls >= 2
    assert kernel.status()["evolution_enabled"] is True
    kernel.stop()


def test_kernel_rejects_unbounded_or_invalid_evolution_interval(tmp_path):
    import pytest
    from omega.autonomous_kernel import AutonomousKernelError

    with pytest.raises(AutonomousKernelError, match="INVALID_EVOLUTION_INTERVAL"):
        AutonomousKernel(tmp_path, core_factory=FakeCore, evolution_interval=1)


def test_kernel_retries_evolution_engine_initialization(tmp_path):
    import pytest
    attempts = {"count": 0}

    class FactoryEngine:
        def run_forever(self, stop_event, *, interval_seconds=60):
            stop_event.wait(30)

    def factory():
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise RuntimeError("temporary missing prerequisite")
        return FactoryEngine()

    kernel = AutonomousKernel(
        tmp_path, core_factory=FakeCore, watchdog_interval=1,
        evolution_factory=factory, evolution_interval=15,
    )
    kernel.start()
    deadline = time.monotonic() + 4
    while not kernel.status()["evolution_running"] and time.monotonic() < deadline:
        time.sleep(0.05)
    assert attempts["count"] >= 2
    assert kernel.status()["evolution_running"] is True
    assert kernel.journal.verify()["valid"] is True
    kernel.stop()
