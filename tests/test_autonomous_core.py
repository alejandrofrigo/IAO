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


def test_maintenance_scheduler_enqueues_deduplicated_periodic_work():
    from datetime import datetime, timedelta, timezone

    with tempfile.TemporaryDirectory() as tmp:
        core = AutonomousCore(tmp)
        now = datetime(2026, 11, 27, 12, 0, tzinfo=timezone.utc)
        first = core.schedule_maintenance(now)
        assert len(first) == 3
        assert core.schedule_maintenance(now + timedelta(minutes=1)) == []
        data = __import__("json").loads(core.tasks_path.read_text("utf-8"))
        assert {task["kind"] for task in data["tasks"]} == {
            "self_check", "capability_scan", "improvement_plan",
        }
        assert all(task["source"] == "IAO_MAINTENANCE_SCHEDULER" for task in data["tasks"])


def test_maintenance_scheduler_respects_independent_intervals():
    from datetime import datetime, timedelta, timezone
    import json

    with tempfile.TemporaryDirectory() as tmp:
        core = AutonomousCore(tmp)
        now = datetime(2026, 11, 27, 12, 0, tzinfo=timezone.utc)
        core.schedule_maintenance(now)
        with core.lock:
            data = json.loads(core.tasks_path.read_text("utf-8"))
            for task in data["tasks"]:
                task["status"] = "COMPLETED"
            core._save(data)
        due = core.schedule_maintenance(now + timedelta(hours=1, seconds=1))
        assert len(due) == 1
        data = json.loads(core.tasks_path.read_text("utf-8"))
        added = next(task for task in data["tasks"] if task["id"] == due[0])
        assert added["kind"] == "self_check"


def test_maintenance_scheduler_rejects_naive_clock():
    from datetime import datetime

    with tempfile.TemporaryDirectory() as tmp:
        core = AutonomousCore(tmp)
        try:
            core.schedule_maintenance(datetime(2026, 11, 27, 12, 0))
        except Exception as exc:
            assert "SCHEDULER_TIME" in str(exc)
        else:
            raise AssertionError("naive scheduler time accepted")


def test_maintenance_scheduler_bounds_terminal_task_history():
    import json
    from datetime import datetime, timezone

    with tempfile.TemporaryDirectory() as tmp:
        core = AutonomousCore(tmp)
        now = datetime(2026, 11, 27, 12, 0, tzinfo=timezone.utc)
        with core.lock:
            data = json.loads(core.tasks_path.read_text("utf-8"))
            for index in range(1005):
                data["tasks"].append({
                    "id": f"finished-{index}", "kind": "self_check",
                    "status": "COMPLETED", "updated_at": f"2026-01-{(index % 28) + 1:02d}",
                })
            data["tasks"].append({
                "id": "still-active", "kind": "capability_scan",
                "status": "RUNNING", "updated_at": now.isoformat(),
            })
            core._save(data)
        core.schedule_maintenance(now)
        data = json.loads(core.tasks_path.read_text("utf-8"))
        finished = [task for task in data["tasks"] if task.get("status") == "COMPLETED"]
        assert len(finished) == 1000
        assert any(task.get("id") == "still-active" for task in data["tasks"])


def test_improvement_plan_reports_repository_gaps_without_mutating_code():
    with tempfile.TemporaryDirectory() as tmp:
        core = AutonomousCore(tmp)
        before = Path("omega/autonomous_core.py").read_bytes()
        report = core._build_improvement_plan()
        after = Path("omega/autonomous_core.py").read_bytes()

        assert report["status"] == "READ_ONLY_REPOSITORY_SCAN"
        assert report["module_count"] > 0
        assert report["test_file_count"] > 0
        assert report["code_changes_applied"] is False
        assert report["candidate_code_executed"] is False
        assert "Heuristic filename mapping" in report["coverage_interpretation"]
        assert before == after


def test_autonomous_core_state_writes_handle_short_writes_and_sync_directory(
    tmp_path, monkeypatch,
):
    import json
    import os
    import stat

    core = AutonomousCore(tmp_path)
    original_write = os.write
    original_fsync = os.fsync
    synced_directory = []

    def short_write(fd, payload):
        return original_write(fd, payload[:5])

    def tracked_fsync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            synced_directory.append(True)
        return original_fsync(fd)

    monkeypatch.setattr(os, "write", short_write)
    monkeypatch.setattr(os, "fsync", tracked_fsync)

    core._save({"version": 1, "tasks": [{"id": "durable", "status": "QUEUED"}]})
    core._event("SHORT_WRITE_TEST", {"id": "durable"})
    from datetime import datetime, timezone
    scheduled = core.schedule_maintenance(
        datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)
    )

    saved = json.loads(core.tasks_path.read_text("utf-8"))
    records = [json.loads(line) for line in core.events_path.read_text("utf-8").splitlines()]
    scheduler = json.loads((tmp_path / "scheduler.json").read_text("utf-8"))
    assert saved["tasks"][0]["id"] == "durable"
    assert records[0]["event"] == "SHORT_WRITE_TEST"
    assert len(scheduled) == 3
    assert set(scheduler) == {"self_check", "capability_scan", "improvement_plan"}
    assert stat.S_IMODE(core.tasks_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(core.events_path.stat().st_mode) == 0o600
    assert stat.S_IMODE((tmp_path / "scheduler.json").stat().st_mode) == 0o600
    assert synced_directory
    assert not list(tmp_path.glob(".*.tmp"))


def test_autonomous_core_state_directory_symlink_is_rejected(tmp_path):
    import os
    import pytest

    real = tmp_path / "real-state"
    real.mkdir()
    link = tmp_path / "linked-state"
    try:
        os.symlink(real, link, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("directory symlinks are unavailable on this platform")

    with pytest.raises(OSError):
        AutonomousCore(link)


def test_autonomous_core_refuses_symlinked_state_files(tmp_path):
    import json
    import os
    import pytest
    from omega.autonomous_core import AutonomousCoreError

    root = tmp_path / "state"
    root.mkdir()
    external = tmp_path / "outside.json"
    external.write_text(json.dumps({"version": 1, "tasks": []}), "utf-8")
    tasks_link = root / "tasks.json"
    try:
        os.symlink(external, tasks_link)
    except (OSError, NotImplementedError):
        pytest.skip("file symlinks are unavailable on this platform")

    with pytest.raises(OSError):
        AutonomousCore(root)
    assert json.loads(external.read_text("utf-8")) == {"version": 1, "tasks": []}

    tasks_link.unlink()
    core = AutonomousCore(root)
    scheduler_target = tmp_path / "outside-scheduler.json"
    scheduler_target.write_text("{}", "utf-8")
    os.symlink(scheduler_target, root / "scheduler.json")

    with pytest.raises(AutonomousCoreError, match="INVALID_SCHEDULER_STATE"):
        core.schedule_maintenance()
    assert scheduler_target.read_text("utf-8") == "{}"


def _submit_tasks_from_process(state_dir, count, result_queue):
    try:
        core = AutonomousCore(state_dir)
        for index in range(count):
            core.submit("self_check", {"worker_item": index})
        result_queue.put(None)
    except Exception as exc:
        result_queue.put(type(exc).__name__ + ":" + str(exc))


def test_concurrent_process_submissions_preserve_every_task(tmp_path):
    import json
    import multiprocessing

    state_dir = tmp_path / "fresh-state"
    context = multiprocessing.get_context("spawn")
    result_queue = context.Queue()
    process_count = 4
    tasks_per_process = 15
    processes = [
        context.Process(
            target=_submit_tasks_from_process,
            args=(str(state_dir), tasks_per_process, result_queue),
        )
        for _ in range(process_count)
    ]
    for process in processes:
        process.start()
    for process in processes:
        process.join(timeout=20)
    assert all(not process.is_alive() for process in processes)
    assert all(process.exitcode == 0 for process in processes)
    outcomes = [result_queue.get(timeout=2) for _ in processes]
    assert outcomes == [None] * process_count
    core = AutonomousCore(state_dir)
    status = core.status()
    assert status["task_count"] == process_count * tasks_per_process
    assert status["task_states"] == {"QUEUED": process_count * tasks_per_process}
    audit_records = [
        json.loads(line)
        for line in (state_dir / "events.jsonl").read_text("utf-8").splitlines()
    ]
    assert len(audit_records) == process_count * tasks_per_process
    assert all(record["event"] == "TASK_SUBMITTED" for record in audit_records)


def test_live_worker_lease_blocks_second_worker_and_recovery(tmp_path):
    import json

    first = AutonomousCore(tmp_path)
    second = AutonomousCore(tmp_path)
    data = json.loads(first.tasks_path.read_text("utf-8"))
    data["tasks"].append({
        "id": "live-task", "kind": "self_check", "payload": {},
        "source": "test", "status": "RUNNING",
        "created_at": first._now(), "updated_at": first._now(), "result": None,
    })
    first._save(data)

    assert first._acquire_worker_lease() is True
    try:
        assert second.recover_interrupted_tasks() == []
        assert second.start_worker(interval=1) is False
        current = second._read_json(second.tasks_path.name)
        task = next(item for item in current["tasks"] if item["id"] == "live-task")
        assert task["status"] == "RUNNING"
    finally:
        first._release_worker_lease()


def test_worker_lease_is_released_after_graceful_stop(tmp_path):
    core = AutonomousCore(tmp_path)
    assert core.start_worker(interval=1) is True
    assert core.stop_worker(timeout=5) is True

    second = AutonomousCore(tmp_path)
    assert second._acquire_worker_lease() is True
    second._release_worker_lease()
