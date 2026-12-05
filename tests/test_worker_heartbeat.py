from __future__ import annotations

import json
import os

from omega.worker_heartbeat import (
    heartbeat_path,
    read_worker_heartbeat,
    write_worker_heartbeat,
)


def test_worker_heartbeat_is_atomic_private_and_fresh(tmp_path):
    write_worker_heartbeat(tmp_path, "worker-test")
    path = heartbeat_path(tmp_path)
    assert path.is_file()
    assert os.stat(path).st_mode & 0o777 == 0o600
    status = read_worker_heartbeat(tmp_path)
    assert status["running"] is True
    assert status["worker_id"] == "worker-test"


def test_worker_heartbeat_expires_and_stopped_worker_is_not_ready(tmp_path):
    write_worker_heartbeat(tmp_path, "worker-test")
    status = read_worker_heartbeat(tmp_path, now=10_000_000_000)
    assert status["running"] is False
    write_worker_heartbeat(tmp_path, "worker-test", status="STOPPED")
    assert read_worker_heartbeat(tmp_path)["running"] is False


def test_worker_heartbeat_refuses_symlink(tmp_path):
    target = tmp_path / "target.json"
    target.write_text(json.dumps({"schema": 1}))
    heartbeat_path(tmp_path).symlink_to(target)
    try:
        write_worker_heartbeat(tmp_path, "worker-test")
    except RuntimeError as exc:
        assert str(exc) == "WORKER_HEARTBEAT_SYMLINK_REFUSED"
    else:
        raise AssertionError("symlink heartbeat must be rejected")
