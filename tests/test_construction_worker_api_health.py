import json
import time

from apps.api.main import _construction_worker_process_health


def test_api_reports_live_dedicated_worker_heartbeat(tmp_path, monkeypatch):
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path))
    path = tmp_path / "autonomous-core" / "worker-status.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({
        "schema": "iao-autonomous-worker/1",
        "heartbeat_epoch": time.time(),
        "running": True,
        "model_provider": "test-provider",
        "cognitive_worker_enabled": True,
        "construction_planner_enabled": True,
        "queue": {"queued": 1},
    }), encoding="utf-8")

    result = _construction_worker_process_health()
    assert result["status"] == "running"
    assert result["process_running"] is True
    assert result["authority"] == "PROPOSAL_ONLY"
    assert result["source_code_writes"] is False


def test_api_marks_stale_worker_heartbeat_as_not_running(tmp_path, monkeypatch):
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path))
    path = tmp_path / "autonomous-core" / "worker-status.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({
        "schema": "iao-autonomous-worker/1",
        "heartbeat_epoch": time.time() - 120,
        "running": True,
    }), encoding="utf-8")

    result = _construction_worker_process_health()
    assert result["status"] == "stale_or_stopped"
    assert result["process_running"] is False
