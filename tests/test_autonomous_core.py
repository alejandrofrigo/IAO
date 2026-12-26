import tempfile
from pathlib import Path
from omega.autonomous_core import AutonomousCore

def test_execution_and_persistence():
    with tempfile.TemporaryDirectory() as tmp:
        core = AutonomousCore(tmp)
        task = core.submit("self_check")
        result = core.run_one()
        assert result["id"] == task["id"]
        assert result["status"] == "COMPLETED"
        assert AutonomousCore(tmp).status()["task_states"]["COMPLETED"] == 1

def test_unknown_task_rejected():
    with tempfile.TemporaryDirectory() as tmp:
        core = AutonomousCore(tmp)
        try:
            core.submit("arbitrary_shell")
        except Exception as exc:
            assert "NOT_ALLOWED" in str(exc)
        else:
            raise AssertionError("unapproved task accepted")

def test_audit_created():
    with tempfile.TemporaryDirectory() as tmp:
        core = AutonomousCore(tmp)
        core.submit("capability_scan")
        core.cycle()
        assert Path(tmp, "events.jsonl").exists()

def test_worker_startup_recovers_interrupted_tasks():
    import json

    with tempfile.TemporaryDirectory() as tmp:
        core = AutonomousCore(tmp)
        task = core.submit("self_check")
        data = json.loads(Path(tmp, "tasks.json").read_text("utf-8"))
        data["tasks"][0]["status"] = "RUNNING"
        Path(tmp, "tasks.json").write_text(json.dumps(data), encoding="utf-8")

        # A stopped worker still performs startup reconciliation before polling.
        core.stop_event.set()
        core.serve(interval=1)

        recovered = json.loads(Path(tmp, "tasks.json").read_text("utf-8"))
        assert recovered["tasks"][0]["id"] == task["id"]
        assert recovered["tasks"][0]["status"] == "QUEUED"
        events = Path(tmp, "events.jsonl").read_text("utf-8")
        assert "TASK_RECOVERED" in events
        assert "WORKER_STARTUP_RECOVERY_COMPLETED" in events


def test_stale_worker_cannot_overwrite_recovered_task(tmp_path):
    core = AutonomousCore(tmp_path)
    task = core.submit("self_check")

    def interrupted_execution(_task):
        # Simulate another recovery owner taking over while this worker is executing.
        core.recover_interrupted_tasks()
        return {"stale": True}

    core._execute = interrupted_execution
    result = core.run_one()

    assert result["id"] == task["id"]
    assert result["status"] == "QUEUED"
    assert result.get("result") is None
