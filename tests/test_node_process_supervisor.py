from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path

from omega.node_process_supervisor import NodeProcessSupervisor


class FakeActivation:
    def __init__(self, state, *, timeout_seconds=45):
        self.releases = state / "releases"
        self.active = state / "federation" / "active-release"
        self.active.parent.mkdir(parents=True, exist_ok=True)
        self.releases.mkdir(parents=True, exist_ok=True)

    def activate(self, release, *, health_command, environment=None):
        temp = self.active.with_name("active-release.next")
        temp.unlink(missing_ok=True)
        temp.symlink_to(release)
        temp.replace(self.active)
        return {"status": "HEALTHY_POINTER_SWITCH"}


def _release(state: Path, source: Path) -> Path:
    content = b"VALUE = 'candidate'\n"
    relative = Path("omega/candidate.py")
    digest = hashlib.sha256(content).hexdigest()
    release = state / "releases" / ("a" * 64)
    target = release / relative
    target.parent.mkdir(parents=True)
    target.write_bytes(content)
    (release / "promotion.json").write_text(json.dumps({
        "manifest": {
            "manifest_digest": release.name,
            "files": [{"path": str(relative), "sha256": digest}],
        }
    }))
    return release


def test_supervisor_launches_candidate_and_waits_for_real_node_health(tmp_path, monkeypatch):
    state = tmp_path / "state"
    app = tmp_path / "app"
    app.mkdir()
    (app / "base.py").write_text("BASE = True\n")
    monkeypatch.setattr(
        "omega.node_process_supervisor.ReleaseActivationSupervisor", FakeActivation
    )
    release = _release(state, app)
    report = state / "federation" / "libp2p" / "federation-report.json"
    code = (
        "import json,pathlib,time,os; "
        f"p=pathlib.Path({str(report)!r}); p.parent.mkdir(parents=True,exist_ok=True); "
        "p.write_text(json.dumps({'schema':'IAOGPT_LIBP2P_FEDERATION_V1','peer_id':'peer-test'})); "
        "time.sleep(30)"
    )
    supervisor = NodeProcessSupervisor(
        state, app, command=[sys.executable, "-c", code],
        health_timeout=10, poll_seconds=5,
    )
    assert supervisor.activate(release) is True
    assert supervisor.child is not None and supervisor.child.poll() is None
    assert supervisor.active_digest == release.name
    status = json.loads(supervisor.pid_file.read_text())
    assert status["status"] == "RUNNING"
    supervisor._stop_child(supervisor.child)


def test_supervisor_rejects_candidate_that_never_becomes_healthy_and_rolls_back(tmp_path, monkeypatch):
    state = tmp_path / "state"
    app = tmp_path / "app"
    app.mkdir()
    (app / "base.py").write_text("BASE = True\n")
    monkeypatch.setattr(
        "omega.node_process_supervisor.ReleaseActivationSupervisor", FakeActivation
    )
    release = _release(state, app)
    baseline = state / "federation" / "runtime" / "baseline"
    baseline.mkdir(parents=True)
    (baseline / "base.py").write_text("BASE = True\n")
    code = "raise SystemExit(9)"
    supervisor = NodeProcessSupervisor(
        state, app, command=[sys.executable, "-c", code],
        health_timeout=1, poll_seconds=5,
    )
    supervisor.baseline_runtime = baseline
    assert supervisor.activate(release) is False
    assert supervisor.active_digest is None
    assert supervisor.child is not None
    assert supervisor.pid_file.exists()
    supervisor._stop_child(supervisor.child)
