from __future__ import annotations

import json
import time

import omega.worker_heartbeat as worker_heartbeat
from omega.worker_health import read_health
from omega.worker_heartbeat import heartbeat_path, write_worker_heartbeat


def test_health_reports_live_task_worker_without_leaking_identity(tmp_path) -> None:
    write_worker_heartbeat(tmp_path, "worker-private-id")
    payload = read_health(tmp_path)
    assert payload["ok"] is True
    assert payload["code"] == "HEALTHY"
    assert "worker_id" not in payload
    assert "pid" not in payload


def test_health_fails_closed_when_heartbeat_is_missing(tmp_path) -> None:
    assert read_health(tmp_path) == {
        "ok": False, "code": "WORKER_HEARTBEAT_MISSING",
    }


def test_health_fails_closed_for_stale_heartbeat(tmp_path) -> None:
    write_worker_heartbeat(tmp_path, "worker-private-id")
    path = heartbeat_path(tmp_path)
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["heartbeat_at"] = time.time() - 120
    path.write_text(json.dumps(payload), encoding="utf-8")
    result = read_health(tmp_path, stale_after_seconds=45)
    assert result == {"ok": False, "code": "WORKER_HEARTBEAT_STALE"}


def test_health_fails_closed_when_worker_is_stopped(tmp_path) -> None:
    write_worker_heartbeat(tmp_path, "worker-private-id", status="STOPPED")
    assert read_health(tmp_path) == {
        "ok": False, "code": "WORKER_HEARTBEAT_STALE",
    }


def test_health_fails_closed_when_heartbeat_process_has_exited(tmp_path, monkeypatch) -> None:
    write_worker_heartbeat(tmp_path, "worker-private-id")
    monkeypatch.setattr(worker_heartbeat, "_pid_is_alive", lambda _pid: False)
    assert read_health(tmp_path) == {
        "ok": False, "code": "WORKER_HEARTBEAT_PROCESS_EXITED",
    }
