from __future__ import annotations

import json

from omega.worker_health import read_health
from omega.persistent_build_supervisor import PersistentBuildQueue


def test_health_reports_queue_and_recent_event(tmp_path) -> None:
    db = tmp_path / "build.sqlite3"
    queue = PersistentBuildQueue(db)
    queue.enqueue(kind="self_check", payload={"target": "repo"}, authorization_digest="auth")
    payload = read_health(db)
    assert payload["ok"] is True
    assert payload["code"] == "HEALTHY"
    assert payload["queue"]["queued"] == 1
    queue.close()


def test_health_fails_closed_for_missing_database(tmp_path) -> None:
    payload = read_health(tmp_path / "missing.sqlite3")
    assert payload == {"ok": False, "code": "QUEUE_DB_MISSING"}


def test_health_output_is_json_and_contains_no_secret_material(tmp_path, capsys) -> None:
    db = tmp_path / "build.sqlite3"
    queue = PersistentBuildQueue(db)
    queue.enqueue(kind="self_check", payload={"target": "repo"}, authorization_digest="super-secret-digest")
    queue.close()
    payload = read_health(db)
    print(json.dumps(payload, sort_keys=True))
    rendered = capsys.readouterr().out
    assert "super-secret-digest" not in rendered
