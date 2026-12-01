import json
import os
import threading
import time

from omega.construction_worker import ConstructionWorkerRuntime


def test_worker_status_is_atomic_private_and_reports_proposal_only(tmp_path):
    runtime = ConstructionWorkerRuntime()
    runtime.state_dir = tmp_path
    runtime.status_path = tmp_path / "autonomous-core" / "worker-status.json"
    runtime.write_status(force=True)

    payload = json.loads(runtime.status_path.read_text(encoding="utf-8"))
    assert payload["schema"] == "iao-autonomous-worker/1"
    assert payload["authority"] == "PROPOSAL_ONLY"
    assert payload["source_code_writes"] is False
    assert payload["tool_execution"] is False
    assert payload["deployment"] is False
    assert os.stat(runtime.status_path).st_mode & 0o777 == 0o600


def test_worker_starts_read_only_core_without_model_and_stops_cleanly(tmp_path, monkeypatch):
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path))
    monkeypatch.setenv("AUDIT_HMAC_KEY", "a" * 64)
    monkeypatch.setenv("MODEL_ADAPTER", "disabled")
    monkeypatch.setenv("MODEL_PROVIDER", "disabled")
    monkeypatch.setenv("IAO_AUTONOMY_INTERVAL_SECONDS", "10")
    runtime = ConstructionWorkerRuntime()
    result = {}

    thread = threading.Thread(target=lambda: result.setdefault("code", runtime.run()))
    thread.start()
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if runtime.status_path.exists():
            payload = json.loads(runtime.status_path.read_text(encoding="utf-8"))
            if payload.get("last_proposal") is not None:
                break
        time.sleep(0.02)
    assert runtime.status_path.exists()
    payload = json.loads(runtime.status_path.read_text(encoding="utf-8"))
    assert payload["running"] is True
    assert payload["cognitive_worker_enabled"] is False
    assert payload["construction_planner_enabled"] is True
    assert payload["last_proposal"]["status"] == "COGNITIVE_PROPOSAL_QUEUED"
    assert payload["queue"]["states"]["QUEUED"] >= 1
    assert payload["last_error"] == "MODEL_ADAPTER_UNAVAILABLE"

    runtime.stop_event.set()
    thread.join(timeout=5)
    assert not thread.is_alive()
    assert result["code"] == 0
    assert runtime.store is not None


def test_worker_reports_stopped_when_required_audit_key_is_missing(tmp_path, monkeypatch):
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path))
    monkeypatch.delenv("AUDIT_HMAC_KEY", raising=False)
    runtime = ConstructionWorkerRuntime()

    assert runtime.run() == 78
    payload = json.loads(runtime.status_path.read_text(encoding="utf-8"))
    assert payload["running"] is False
    assert payload["last_error"] == "AUDIT_HMAC_KEY_NOT_CONFIGURED"


def test_worker_cleans_up_core_when_planner_initialization_fails(tmp_path, monkeypatch):
    import omega.construction_worker as worker_module

    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path))
    monkeypatch.setenv("AUDIT_HMAC_KEY", "b" * 64)
    monkeypatch.setenv("IAO_AUTONOMY_INTERVAL_SECONDS", "10")

    def fail_planner(*_args, **_kwargs):
        raise RuntimeError("planner initialization failed")

    monkeypatch.setattr(worker_module, "ConstructionPlanner", fail_planner)
    runtime = ConstructionWorkerRuntime()

    assert runtime.run() == 1
    payload = json.loads(runtime.status_path.read_text(encoding="utf-8"))
    assert payload["running"] is False
    assert payload["last_error"] == "RuntimeError"
    assert runtime.core is not None
    assert runtime.core.worker is None or not runtime.core.worker.is_alive()


def test_atomic_status_completes_short_writes_and_syncs_directory(tmp_path, monkeypatch):
    import omega.construction_worker as worker_module

    path = tmp_path / "status" / "worker-status.json"
    original_write = worker_module.os.write
    calls = []

    def short_write(fd, data):
        calls.append(len(data))
        return original_write(fd, data[:max(1, len(data) // 2)])

    monkeypatch.setattr(worker_module.os, "write", short_write)
    worker_module.ConstructionWorkerRuntime._atomic_status(
        path, {"running": False, "authority": "PROPOSAL_ONLY"}
    )

    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload == {"running": False, "authority": "PROPOSAL_ONLY"}
    assert len(calls) > 1
    assert os.stat(path).st_mode & 0o777 == 0o600


def test_worker_stops_core_if_startup_raises_after_thread_launch(tmp_path, monkeypatch):
    import omega.construction_worker as worker_module

    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path))
    monkeypatch.setenv("AUDIT_HMAC_KEY", "c" * 64)
    original_start = worker_module.AutonomousCore.start_worker

    def start_then_fail(core, interval=30):
        original_start(core, interval=interval)
        raise RuntimeError("post-launch startup failure")

    monkeypatch.setattr(worker_module.AutonomousCore, "start_worker", start_then_fail)
    runtime = ConstructionWorkerRuntime()

    assert runtime.run() == 1
    assert runtime.core is not None
    assert runtime.core.worker is not None
    assert not runtime.core.worker.is_alive()
    payload = json.loads(runtime.status_path.read_text(encoding="utf-8"))
    assert payload["running"] is False
    assert payload["last_error"] == "RuntimeError"


def test_worker_metrics_are_monotonic_and_exposed_in_heartbeat(tmp_path, monkeypatch):
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path))
    monkeypatch.setenv("AUDIT_HMAC_KEY", "d" * 64)
    monkeypatch.setenv("MODEL_ADAPTER", "disabled")
    monkeypatch.setenv("MODEL_PROVIDER", "disabled")
    monkeypatch.setenv("IAO_AUTONOMY_INTERVAL_SECONDS", "10")
    runtime = ConstructionWorkerRuntime()
    result = {}
    thread = threading.Thread(target=lambda: result.setdefault("code", runtime.run()))
    thread.start()
    deadline = time.monotonic() + 5
    previous = None
    while time.monotonic() < deadline:
        if runtime.status_path.exists():
            payload = json.loads(runtime.status_path.read_text(encoding="utf-8"))
            metrics = payload.get("metrics", {})
            if metrics.get("cycles_total", 0) >= 1 and metrics.get("proposals_total", 0) >= 1:
                previous = metrics
                break
        time.sleep(0.02)
    assert previous is not None
    runtime.stop_event.set()
    thread.join(timeout=5)
    assert result["code"] == 0
    final = json.loads(runtime.status_path.read_text(encoding="utf-8"))["metrics"]
    assert final["cycles_total"] >= previous["cycles_total"]
    assert final["proposals_total"] >= previous["proposals_total"]
    assert final["uptime_seconds"] >= 0
