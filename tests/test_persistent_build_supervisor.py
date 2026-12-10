from __future__ import annotations

import time

from omega.persistent_build_supervisor import (
    BuildSupervisor,
    PersistentBuildQueue,
)


def test_durable_queue_deduplicates_and_recovers_expired(tmp_path) -> None:
    db = tmp_path / "build.sqlite3"
    queue = PersistentBuildQueue(db)
    first = queue.enqueue(
        kind="self_check",
        payload={"target": "repo"},
        authorization_digest="auth-digest",
        dedupe_key="same-build",
    )
    second = queue.enqueue(
        kind="self_check",
        payload={"target": "repo"},
        authorization_digest="auth-digest",
        dedupe_key="same-build",
    )
    assert first == second

    claimed = queue.claim("worker-a", lease_seconds=1)
    assert claimed is not None
    assert queue.status(first)["state"] == "RUNNING"
    time.sleep(1.1)
    assert queue.recover_expired() == 1
    assert queue.status(first)["state"] == "QUEUED"
    queue.close()


def test_supervisor_checkpoint_and_success(tmp_path) -> None:
    queue = PersistentBuildQueue(tmp_path / "build.sqlite3")
    seen = []

    def handler(task, checkpoint):
        checkpoint({"phase": "tests"})
        seen.append(task.task_id)
        return {"status": "ok"}

    task_id = queue.enqueue(
        kind="capability_scan",
        payload={"scope": "repo"},
        authorization_digest="auth-digest",
    )
    supervisor = BuildSupervisor(
        queue,
        {"capability_scan": handler},
        max_concurrency=1,
        lease_seconds=10,
        heartbeat_seconds=1,
        worker_id="worker-test",
    )
    assert supervisor.run_once() is True
    deadline = time.time() + 2
    while time.time() < deadline and queue.status(task_id)["state"] == "RUNNING":
        time.sleep(0.05)
    status = queue.status(task_id)
    assert status["state"] == "SUCCEEDED"
    assert status["checkpoint_json"] == '{"kind": "capability_scan", "phase": "tests"}'
    assert seen == [task_id]
    assert queue.metrics()["succeeded"] == 1
    queue.close()


def test_queue_requires_primary_authorization_when_configured(tmp_path) -> None:
    queue = PersistentBuildQueue(
        tmp_path / "build.sqlite3",
        authorization_verifier=lambda digest, kind, payload: digest == "approved",
    )
    try:
        queue.enqueue(kind="self_check", payload={}, authorization_digest="rejected")
    except ValueError as exc:
        assert str(exc) == "BUILD_AUTHORIZATION_NOT_AUTHORIZED"
    else:
        raise AssertionError("expected primary-device authorization rejection")
    task_id = queue.enqueue(kind="self_check", payload={}, authorization_digest="approved")
    assert queue.status(task_id)["state"] == "QUEUED"
    queue.close()


def test_supervisor_rejects_unbounded_concurrency(tmp_path) -> None:
    queue = PersistentBuildQueue(tmp_path / "build.sqlite3")
    try:
        BuildSupervisor(queue, {}, max_concurrency=5)
    except ValueError as exc:
        assert str(exc) == "BUILD_MAX_CONCURRENCY_INVALID"
    else:
        raise AssertionError("expected bounded concurrency rejection")
    queue.close()
