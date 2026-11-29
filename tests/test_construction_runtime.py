from datetime import datetime, timezone

import pytest

from omega.construction_runtime import ConstructionPlanner, OWNER


class FakeCore:
    def __init__(self):
        self.calls = 0

    def _build_improvement_plan(self):
        self.calls += 1
        return {
            "status": "READ_ONLY_REPOSITORY_SCAN",
            "module_count": 12,
            "test_file_count": 9,
            "unpaired_module_count": 3,
            "recommendations": ["Add regression tests"],
            "code_changes_applied": False,
        }


class FakeQueue:
    def __init__(self):
        self.rows = {}
        self.calls = 0

    def submit(self, owner, objective, context=None, *, idempotency_key=None):
        self.calls += 1
        assert owner == OWNER
        assert context[0]["trust"] == "untrusted"
        if idempotency_key in self.rows:
            return self.rows[idempotency_key]
        task_id = "task-" + str(len(self.rows) + 1)
        self.rows[idempotency_key] = task_id
        return task_id


def test_planner_queues_one_idempotent_proposal_per_utc_day():
    core, queue = FakeCore(), FakeQueue()
    planner = ConstructionPlanner(core, queue)
    now = datetime(2026, 11, 29, 12, tzinfo=timezone.utc)

    first = planner.run_once(now)
    again = planner.run_once(now)

    assert first["status"] == "COGNITIVE_PROPOSAL_QUEUED"
    assert first["task_id"] == again["task_id"]
    assert first["authority"] == "PROPOSAL_ONLY"
    assert queue.calls == 2
    assert len(queue.rows) == 1
    assert core.calls == 2


def test_planner_uses_same_idempotency_key_across_timezone_offsets():
    planner = ConstructionPlanner(FakeCore(), FakeQueue())
    utc = datetime(2026, 11, 29, 23, 30, tzinfo=timezone.utc)
    offset = datetime.fromisoformat("2026-11-30T00:30:00+01:00")
    assert planner._date_key(utc) == planner._date_key(offset)


def test_planner_rejects_naive_datetime():
    planner = ConstructionPlanner(FakeCore(), FakeQueue())
    with pytest.raises(ValueError, match="AWARE_DATETIME_REQUIRED"):
        planner.run_once(datetime(2026, 11, 29, 12))


def test_planner_rejects_invalid_report():
    class InvalidCore:
        def _build_improvement_plan(self):
            return ["not", "an", "object"]

    planner = ConstructionPlanner(InvalidCore(), FakeQueue())
    with pytest.raises(ValueError, match="INVALID_AUTONOMOUS_IMPROVEMENT_REPORT"):
        planner.run_once(datetime(2026, 11, 29, 12, tzinfo=timezone.utc))
