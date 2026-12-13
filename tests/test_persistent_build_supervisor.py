from __future__ import annotations

import time

from omega.persistent_build_supervisor import (
    BuildSupervisor,
    PersistentBuildQueue,
)


def test_durable_queue_deduplicates_and_recovers_expired(tmp_path) -> None:
    db = tmp_path / "build.sqlite3"
    queue = PersistentBuildQueue(db, authorization_verifier=lambda digest, kind, payload: digest == "auth-digest")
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
    queue = PersistentBuildQueue(tmp_path / "build.sqlite3", authorization_verifier=lambda digest, kind, payload: True)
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
    while time.time() < deadline and queue.status(task_id)["state"] not in {"SUCCEEDED", "FAILED", "CANCELLED"}:
        time.sleep(0.05)
    status = queue.status(task_id)
    assert status["state"] == "SUCCEEDED"
    assert status["checkpoint_json"] == '{"kind": "capability_scan", "phase": "tests"}'
    assert seen == [task_id]
    assert queue.metrics()["succeeded"] == 1
    queue.close()


def test_queue_requires_primary_authorization(tmp_path) -> None:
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
    queue = PersistentBuildQueue(tmp_path / "build.sqlite3", authorization_verifier=lambda digest, kind, payload: True)
    try:
        BuildSupervisor(queue, {}, max_concurrency=5)
    except ValueError as exc:
        assert str(exc) == "BUILD_MAX_CONCURRENCY_INVALID"
    else:
        raise AssertionError("expected bounded concurrency rejection")
    queue.close()



def test_claim_revalidates_persisted_authorization(tmp_path) -> None:
    authorized = {"value": True}
    queue = PersistentBuildQueue(
        tmp_path / "build.sqlite3",
        authorization_verifier=lambda digest, kind, payload: authorized["value"] and digest == "approved",
    )
    task_id = queue.enqueue(
        kind="self_check", payload={"target": "repo"}, authorization_digest="approved"
    )
    authorized["value"] = False
    assert queue.claim("worker-a") is None
    status = queue.status(task_id)
    assert status["state"] == "FAILED"
    assert status["error_code"] == "BUILD_AUTHORIZATION_NOT_AUTHORIZED"
    queue.close()


def test_default_placeholder_handlers_never_report_success(tmp_path) -> None:
    from omega.persistent_build_supervisor import default_handlers

    queue = PersistentBuildQueue(tmp_path / "build.sqlite3", authorization_verifier=lambda digest, kind, payload: True)
    task_id = queue.enqueue(
        kind="self_check", payload={"target": "repo"}, authorization_digest="auth-digest"
    )
    supervisor = BuildSupervisor(
        queue, default_handlers(), max_concurrency=1, worker_id="placeholder-test"
    )
    assert supervisor.run_once() is True
    deadline = time.time() + 2
    while time.time() < deadline and queue.status(task_id)["state"] == "RUNNING":
        time.sleep(0.05)
    status = queue.status(task_id)
    assert status["state"] == "FAILED"
    assert status["error_code"] == "RuntimeError"
    queue.close()



def test_graceful_shutdown_waits_for_inflight_task_before_queue_close(tmp_path) -> None:
    import threading

    queue = PersistentBuildQueue(tmp_path / "build.sqlite3", authorization_verifier=lambda digest, kind, payload: True)
    task_id = queue.enqueue(
        kind="self_check", payload={"target": "repo"}, authorization_digest="auth-digest"
    )
    started = threading.Event()
    release = threading.Event()

    def handler(task, checkpoint):
        started.set()
        assert release.wait(3)
        return {"status": "completed"}

    supervisor = BuildSupervisor(
        queue,
        {"self_check": handler},
        max_concurrency=1,
        heartbeat_seconds=1,
        worker_id="graceful-shutdown-test",
    )
    loop = threading.Thread(target=supervisor.run_forever, kwargs={"poll_seconds": 0.01})
    loop.start()
    assert started.wait(2)
    supervisor.stop()
    loop.join(timeout=0.05)
    assert loop.is_alive(), "shutdown must wait for in-flight work"
    release.set()
    loop.join(timeout=2)
    assert not loop.is_alive()
    assert queue.status(task_id)["state"] == "SUCCEEDED"
    queue.close()


def test_stopped_supervisor_does_not_claim_new_tasks(tmp_path) -> None:
    queue = PersistentBuildQueue(tmp_path / "build.sqlite3", authorization_verifier=lambda digest, kind, payload: True)
    task_id = queue.enqueue(
        kind="self_check", payload={}, authorization_digest="auth-digest"
    )
    supervisor = BuildSupervisor(queue, {}, worker_id="stopped-test")
    supervisor.stop()
    assert supervisor.run_once() is False
    assert queue.status(task_id)["state"] == "QUEUED"
    queue.close()


def test_queue_refuses_to_start_without_a_verifier(tmp_path) -> None:
    try:
        PersistentBuildQueue(tmp_path / "unverified.sqlite3", authorization_verifier=None)
    except RuntimeError as exc:
        assert str(exc) == "BUILD_AUTHORIZATION_VERIFIER_REQUIRED"
    else:
        raise AssertionError("queue must fail closed without cryptographic authority")
