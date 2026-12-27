from datetime import datetime, timedelta, timezone

from omega.autonomous_core import AutonomousCore
from omega.autonomous_scheduler import schedule_due_tasks


def test_scheduler_creates_initial_read_only_tasks(tmp_path):
    core = AutonomousCore(state_dir=tmp_path)
    now = datetime(2026, 11, 1, 16, 0, tzinfo=timezone.utc)

    created = schedule_due_tasks(core, now)

    assert {item["kind"] for item in created} == {
        "self_check", "capability_scan", "improvement_plan"
    }
    assert len(created) == 3


def test_scheduler_does_not_duplicate_recent_tasks(tmp_path):
    core = AutonomousCore(state_dir=tmp_path)
    now = datetime(2026, 11, 1, 16, 0, tzinfo=timezone.utc)

    first = schedule_due_tasks(core, now)
    second = schedule_due_tasks(core, now + timedelta(minutes=5))

    assert len(first) == 3
    assert second == []


def test_scheduler_respects_individual_intervals(tmp_path):
    core = AutonomousCore(state_dir=tmp_path)
    now = datetime(2026, 11, 1, 16, 0, tzinfo=timezone.utc)

    first = schedule_due_tasks(core, now)
    assert [item["kind"] for item in first] == [
        "self_check", "capability_scan", "improvement_plan"
    ]

    # La prueba representa que las tareas iniciales ya terminaron.
    data = __import__("json").loads(
        core.tasks_path.read_text(encoding="utf-8")
    )
    for task in data["tasks"]:
        task["status"] = "COMPLETED"
    core._save(data)

    later = schedule_due_tasks(core, now + timedelta(hours=1))
    assert [item["kind"] for item in later] == ["self_check"]


def test_pending_tasks_are_not_duplicated(tmp_path):
    core = AutonomousCore(state_dir=tmp_path)
    now = datetime(2026, 11, 1, 16, 0, tzinfo=timezone.utc)

    core.submit("self_check", source="existing")
    created = schedule_due_tasks(core, now)

    assert "self_check" not in {item["kind"] for item in created}


def test_scheduler_rejects_naive_datetime(tmp_path):
    core = AutonomousCore(state_dir=tmp_path)
    now = datetime(2026, 11, 1, 16, 0)

    try:
        schedule_due_tasks(core, now)
    except ValueError as exc:
        assert str(exc) == "SCHEDULER_REQUIRES_TIMEZONE"
    else:
        raise AssertionError("Naive datetime unexpectedly accepted")


def test_scheduler_persists_the_supplied_aware_timestamp(tmp_path):
    core = AutonomousCore(state_dir=tmp_path)
    now = datetime(2026, 11, 1, 16, 0, tzinfo=timezone.utc)

    created = schedule_due_tasks(core, now)
    data = __import__("json").loads(core.tasks_path.read_text("utf-8"))

    for item in created:
        task = next(t for t in data["tasks"] if t["id"] == item["id"])
        assert task["created_at"] == now.isoformat()
        assert task["updated_at"] == now.isoformat()


def test_core_rejects_naive_created_at(tmp_path):
    core = AutonomousCore(state_dir=tmp_path)
    naive = datetime(2026, 11, 1, 16, 0)

    try:
        core.submit("self_check", created_at=naive)
    except Exception as exc:
        assert str(exc) == "INVALID_CREATED_AT"
    else:
        raise AssertionError("Naive created_at unexpectedly accepted")



def test_scheduler_intervals_are_configurable_and_validated():
    from omega.autonomous_scheduler import load_schedule_intervals

    values = load_schedule_intervals({
        "IAO_AUTONOMOUS_SELF_CHECK_INTERVAL_SECONDS": "120",
        "IAO_AUTONOMOUS_CAPABILITY_SCAN_INTERVAL_SECONDS": "600",
        "IAO_AUTONOMOUS_IMPROVEMENT_PLAN_INTERVAL_SECONDS": "1800",
    })
    assert values == {
        "self_check": 120,
        "capability_scan": 600,
        "improvement_plan": 1800,
    }


def test_scheduler_rejects_unsafe_or_invalid_interval_overrides():
    from omega.autonomous_scheduler import load_schedule_intervals

    import pytest

    with pytest.raises(ValueError, match="INVALID_SCHEDULE_INTERVAL"):
        load_schedule_intervals({
            "IAO_AUTONOMOUS_SELF_CHECK_INTERVAL_SECONDS": "1",
        })
    with pytest.raises(ValueError, match="INVALID_SCHEDULE_INTERVAL"):
        load_schedule_intervals({
            "IAO_AUTONOMOUS_CAPABILITY_SCAN_INTERVAL_SECONDS": "not-an-int",
        })


def test_peer_research_schedule_requires_explicit_opt_in_and_hourly_floor():
    from omega.autonomous_scheduler import load_schedule_intervals
    env = {
        "IAO_OPENAI_AUTONOMOUS_PEER_RESEARCH": "true",
        "OPENAI_ENABLE_WEB_SEARCH": "true",
        "OPENAI_API_KEY": "test-key",
        "IAO_OPENAI_PEER_RESEARCH_INTERVAL_SECONDS": "3600",
    }
    assert load_schedule_intervals(env)["peer_discovery_research"] == 3600
    env["IAO_OPENAI_AUTONOMOUS_PEER_RESEARCH"] = "false"
    assert "peer_discovery_research" not in load_schedule_intervals(env)


def test_peer_research_schedule_rejects_high_frequency_calls():
    from omega.autonomous_scheduler import load_schedule_intervals
    env = {
        "IAO_OPENAI_AUTONOMOUS_PEER_RESEARCH": "true",
        "OPENAI_ENABLE_WEB_SEARCH": "true",
        "OPENAI_API_KEY": "test-key",
        "IAO_OPENAI_PEER_RESEARCH_INTERVAL_SECONDS": "300",
    }
    try:
        load_schedule_intervals(env)
    except ValueError as exc:
        assert "INVALID_SCHEDULE_INTERVAL" in str(exc)
    else:
        raise AssertionError("research interval below one hour accepted")
