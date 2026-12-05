from __future__ import annotations

import pytest

from omega.store import Store
from omega.task_planner import (
    PlanRejected,
    compile_plan,
    ready_steps,
)


def make_plan():
    return compile_plan(
        "Investigar el estado de los proveedores",
        [
            {
                "id": "inspect",
                "capability": "knowledge.search",
                "input": {"query": "estado proveedores"},
                "depends_on": [],
            },
            {
                "id": "summarize",
                "capability": "chat.generate",
                "input": {"instruction": "Resume solo la evidencia obtenida"},
                "depends_on": ["inspect"],
            },
        ],
        allowed_capabilities={"knowledge.search", "chat.generate"},
        max_model_calls=1,
        timeout_seconds=90,
    )


def test_planner_orders_dependencies_and_rejects_cycles_or_ungranted_tools():
    plan = make_plan()
    assert [step["id"] for step in plan["steps"]] == ["inspect", "summarize"]
    assert ready_steps(plan) == ["inspect"]

    with pytest.raises(PlanRejected, match="PLAN_DEPENDENCY_CYCLE"):
        compile_plan(
            "Cyclic",
            [
                {"id": "alpha", "capability": "knowledge.search", "depends_on": ["beta"]},
                {"id": "beta", "capability": "knowledge.search", "depends_on": ["alpha"]},
            ],
            allowed_capabilities={"knowledge.search"},
        )

    with pytest.raises(PlanRejected, match="PLAN_CAPABILITY_NOT_AUTHORIZED"):
        compile_plan(
            "Unauthorized",
            [{"id": "write", "capability": "filesystem.write", "input": {}, "depends_on": []}],
            allowed_capabilities={"filesystem.write"},
        )


def test_plan_state_machine_enforces_dependencies_and_persists_owner_scoped(tmp_path):
    db_path = tmp_path / "plans.db"
    store = Store(db_path, audit_key=b"task-plan-audit-key-at-least-32-bytes")
    try:
        plan = make_plan()
        assert store.create_plan("plan-1", "operator:test", plan)
        assert not store.create_plan("plan-1", "operator:test", plan)
        assert store.get_plan("plan-1", "guest:other") is None
        loaded = store.get_plan("plan-1", "operator:test")
        assert loaded == plan

        with pytest.raises(PlanRejected, match="PLAN_DEPENDENCIES_NOT_SATISFIED"):
            store.update_plan_step(
                "plan-1", "operator:test", "summarize", "READY", plan["digest"]
            )

        ready = store.update_plan_step(
            "plan-1", "operator:test", "inspect", "READY", plan["digest"]
        )
        running = store.update_plan_step(
            "plan-1", "operator:test", "inspect", "RUNNING", ready["digest"]
        )
        done = store.update_plan_step(
            "plan-1", "operator:test", "inspect", "SUCCEEDED", running["digest"]
        )
        assert ready_steps(done) == ["summarize"]

        next_ready = store.update_plan_step(
            "plan-1", "operator:test", "summarize", "READY", done["digest"]
        )
        assert next_ready["state"] == "PLANNED"
        with pytest.raises(RuntimeError, match="PLAN_CONCURRENT_UPDATE"):
            store.update_plan_step(
                "plan-1", "operator:test", "summarize", "RUNNING", done["digest"]
            )
    finally:
        store.close()

    reopened = Store(db_path, audit_key=b"task-plan-audit-key-at-least-32-bytes")
    try:
        persisted = reopened.get_plan("plan-1", "operator:test")
        assert persisted is not None
        assert persisted["steps"][0]["state"] == "SUCCEEDED"
        assert persisted["steps"][1]["state"] == "READY"
    finally:
        reopened.close()
