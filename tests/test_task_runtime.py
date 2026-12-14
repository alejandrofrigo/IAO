from __future__ import annotations

import threading
import time

from omega.task_runtime import AdaptiveWorkerPool, DurableTaskQueue


def test_enqueue_is_idempotent_and_claims_are_unique(tmp_path):
    queue = DurableTaskQueue(tmp_path / "tasks.sqlite3")
    first, created = queue.enqueue("noop", {"value": 1}, "same-key")
    second, duplicate_created = queue.enqueue("noop", {"value": 2}, "same-key")
    assert created is True and duplicate_created is False and first == second
    assert queue.claim("worker-a").task_id == first
    assert queue.claim("worker-b") is None


def test_failure_dead_letters_after_attempt_limit(tmp_path):
    queue = DurableTaskQueue(tmp_path / "tasks.sqlite3", lease_seconds=15)
    task_id, _ = queue.enqueue("noop", {}, "retry-key", max_attempts=1)
    assert queue.claim("worker-a").task_id == task_id
    assert queue.fail(task_id, "worker-a", "transient")
    assert queue.counts()["failed"] == 1


def test_lease_expiry_recovers_running_task(tmp_path):
    queue = DurableTaskQueue(tmp_path / "tasks.sqlite3", lease_seconds=15)
    task_id, _ = queue.enqueue("noop", {}, "lease-key")
    assert queue.claim("worker-a") is not None
    with queue._connection() as db:
        db.execute("UPDATE tasks SET lease_until=? WHERE task_id=?",
                   (time.time() - 1, task_id))
    recovered = queue.claim("worker-b")
    assert recovered is not None and recovered.task_id == task_id
    assert recovered.attempts == 2


def test_adaptive_pool_executes_multiple_tasks_and_scales(tmp_path):
    queue = DurableTaskQueue(tmp_path / "tasks.sqlite3")
    gate, started, lock = threading.Event(), [], threading.Lock()

    def handler(payload):
        with lock:
            started.append(payload["n"])
        gate.wait(2)

    for number in range(6):
        queue.enqueue("test", {"n": number}, f"key-{number}")
    pool = AdaptiveWorkerPool(queue, {"test": handler}, initial_concurrency=2,
                              max_concurrency=4, scale_up_after=1)
    assert pool.run_once()["started"] == 2
    assert pool.concurrency == 3
    assert pool.run_once()["started"] == 1
    assert pool.concurrency == 4
    gate.set()
    pool._executor.shutdown(wait=True)
    assert len(started) == 3
    assert queue.counts()["succeeded"] == 3
