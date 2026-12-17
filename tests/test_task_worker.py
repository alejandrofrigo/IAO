from __future__ import annotations

import time
import threading
from pathlib import Path
from datetime import datetime, timedelta, timezone

from omega.service import POLICY_VERSION
from omega.store import Store
from omega.task_worker import TaskWorker, _worker_state_dir


class TrackingStore(Store):
    def __init__(self, path, audit_key):
        super().__init__(path, audit_key)
        self.renewals = 0

    def renew_task_lease(self, task_id, worker_id, lease_seconds=30):
        self.renewals += 1
        return super().renew_task_lease(task_id, worker_id, lease_seconds)


class FakeSpec:
    name = "knowledge.search"
    version = "1.0.0"
    effect_class = "READ_ONLY"
    timeout_seconds = 5.0

    def validate_input(self, payload):
        return payload

    def run(self, payload):
        return {"tool": "knowledge.search", "items": []}

    def verify(self, payload, output):
        return {"tool": "knowledge.search", "items": []} == output


class FakeRegistry:
    def __init__(self):
        self.spec = FakeSpec()

    def get(self, name):
        return self.spec if name == self.spec.name else None

    def names(self):
        return {self.spec.name}


class FakeIdentityAuthority:
    def verify_primary_device_for_session_digest(
        self, owner, session_digest, device_id,
    ):
        assert owner == "operator:test"
        assert session_digest == "a" * 64
        assert device_id == "b" * 64


def queue_task(store, task_id="worker-heartbeat-task"):
    expires = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
    intent = {
        "policy_version": POLICY_VERSION,
        "allowed_capabilities": ["knowledge.search"],
        "authorized_scopes": ["knowledge.search"],
        "input": {"query": "IAO", "limit": 1},
        "expires_at": expires,
        "budget": {"timeout_seconds": 4},
        "operator_session_digest": "a" * 64,
        "operator_device_id": "b" * 64,
    }
    task, created = store.create_task(task_id, "operator:test", intent, None)
    assert created
    store.set_task_state(task["id"], "AUTHORIZED")
    assert store.queue_task(task["id"])


def test_worker_renews_lease_during_long_running_read_only_tool(tmp_path):
    store = TrackingStore(
        tmp_path / "worker.db",
        b"worker-heartbeat-audit-key-0123456789",
    )
    try:
        queue_task(store)

        def slow_executor(_run, _verify, _payload, _timeout):
            time.sleep(1.2)
            return {"tool": "knowledge.search", "items": []}, "PASS"

        worker = TaskWorker(
            store,
            FakeRegistry(),
            worker_id="worker-heartbeat",
            lease_seconds=1,
            poll_seconds=0.01,
            operator_identity_authority=FakeIdentityAuthority(),
            tool_executor=slow_executor,
        )

        assert worker.run_once()
        task = store.get_task("worker-heartbeat-task", "operator:test")
        assert task["state"] == "SUCCEEDED"
        assert store.renewals >= 2
        assert task["lease_owner"] is None
        assert any(
            event["event_type"] == "TASK_STATE"
            and event["details"].get("to") == "SUCCEEDED"
            for event in store.audit_events(None, 100)
        )
    finally:
        store.close()


def test_worker_does_not_publish_result_after_lease_is_lost(tmp_path):
    store = TrackingStore(
        tmp_path / "worker-lease-lost.db",
        b"worker-lease-lost-audit-key-0123456789",
    )
    try:
        queue_task(store)

        def lose_lease(_task_id, _worker_id, _lease_seconds=30):
            store.renewals += 1
            return False

        store.renew_task_lease = lose_lease

        def slow_executor(_run, _verify, _payload, _timeout):
            time.sleep(0.7)
            return {"tool": "knowledge.search", "items": []}, "PASS"

        worker = TaskWorker(
            store,
            FakeRegistry(),
            worker_id="worker-lease-lost",
            lease_seconds=1,
            poll_seconds=0.01,
            operator_identity_authority=FakeIdentityAuthority(),
            tool_executor=slow_executor,
        )

        assert worker.run_once()
        task = store.get_task("worker-heartbeat-task", "operator:test")
        assert task["state"] == "RUNNING"
        assert not any(
            event["event_type"] == "TASK_STATE"
            and event["details"].get("to") == "SUCCEEDED"
            for event in store.audit_events(None, 100)
        )
        assert any(
            event["event_type"] == "TASK_WORKER_LEASE_LOST"
            for event in store.audit_events(None, 100)
        )
    finally:
        store.close()


def test_worker_uses_api_state_volume_in_production(monkeypatch, tmp_path):
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path / "shared-state"))
    monkeypatch.setenv("OMEGA_STATE_DIR", str(tmp_path / "legacy-state"))
    assert _worker_state_dir(True) == tmp_path / "shared-state"


def test_worker_production_defaults_to_api_state_volume(monkeypatch):
    monkeypatch.delenv("IAO_STATE_DIR", raising=False)
    monkeypatch.delenv("OMEGA_STATE_DIR", raising=False)
    assert _worker_state_dir(True) == Path("/var/lib/iao")


def test_worker_keeps_development_state_default(monkeypatch):
    monkeypatch.delenv("IAO_STATE_DIR", raising=False)
    monkeypatch.delenv("OMEGA_STATE_DIR", raising=False)
    assert _worker_state_dir(False) == Path(".state")



def test_worker_scales_to_multiple_concurrent_tasks(tmp_path):
    store = Store(
        tmp_path / "worker-parallel.db",
        b"worker-parallel-audit-key-0123456789",
    )
    try:
        for index in range(6):
            queue_task(store, f"parallel-task-{index}")

        active = 0
        maximum_active = 0
        lock = threading.Lock()
        reached_parallelism = threading.Event()

        def parallel_executor(_run, _verify, _payload, _timeout):
            nonlocal active, maximum_active
            with lock:
                active += 1
                maximum_active = max(maximum_active, active)
                if active >= 2:
                    reached_parallelism.set()
            time.sleep(0.35)
            with lock:
                active -= 1
            return {"tool": "knowledge.search", "items": []}, "PASS"

        worker = TaskWorker(
            store,
            FakeRegistry(),
            worker_id="worker-parallel",
            lease_seconds=2,
            poll_seconds=0.01,
            operator_identity_authority=FakeIdentityAuthority(),
            tool_executor=parallel_executor,
            concurrency=1,
            max_concurrency=3,
            scale_up_after=1,
        )
        thread = threading.Thread(target=worker.run_forever)
        thread.start()
        assert reached_parallelism.wait(4)
        worker.stop()
        thread.join(timeout=5)
        assert not thread.is_alive()
        assert maximum_active >= 2
        assert worker.concurrency >= 2
    finally:
        store.close()


def test_worker_lease_heartbeat_interval_scales_for_short_and_long_leases(tmp_path):
    store = Store(
        tmp_path / "worker-heartbeat-interval.db",
        b"worker-heartbeat-interval-key-0123456789",
    )
    try:
        worker = TaskWorker(
            store,
            FakeRegistry(),
            lease_seconds=1,
            operator_identity_authority=FakeIdentityAuthority(),
        )
        from omega.task_worker import _lease_heartbeat_interval

        assert _lease_heartbeat_interval(1) == 0.25
        assert _lease_heartbeat_interval(60) == 5.0
        assert _lease_heartbeat_interval(0.1) == 0.1
    finally:
        store.close()
