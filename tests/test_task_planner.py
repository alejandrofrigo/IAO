from __future__ import annotations

import pytest

from omega.service import POLICY_VERSION
from omega.store import Store
from omega.task_planner import (
    PlanRejected,
    compile_plan,
    evaluate_plan_progress,
    ready_steps,
    propose_plan,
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



def test_authorized_plan_dispatches_child_tasks_and_unblocks_dependencies(tmp_path):
    store = Store(
        tmp_path / "dispatch.db",
        audit_key=b"task-plan-audit-key-at-least-32-bytes",
    )
    try:
        expires = (
            __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
            + __import__("datetime").timedelta(minutes=5)
        ).isoformat()
        parent_intent = {
            "allowed_capabilities": ["chat.generate"],
            "authorized_scopes": ["knowledge.search"],
            "operator_session_digest": "a" * 64,
            "operator_device_id": "b" * 64,
            "policy_version": POLICY_VERSION,
            "expires_at": expires,
        }
        store.create_task("parent-task", "operator:test", parent_intent, None)
        store.set_task_state("parent-task", "AUTHORIZED")
        plan = compile_plan(
            "Buscar y contrastar dos fuentes",
            [
                {
                    "id": "lookup",
                    "capability": "knowledge.search",
                    "input": {"query": "IAOGPT"},
                    "depends_on": [],
                },
                {
                    "id": "second_lookup",
                    "capability": "knowledge.search",
                    "input": {"query": "IAOGPT federation"},
                    "depends_on": ["lookup"],
                },
            ],
            allowed_capabilities={"knowledge.search"},
        )
        assert store.attach_plan_to_authorized_task(
            "plan-dispatch", "operator:test", "parent-task", plan
        )
        # Startup reconciliation is safe to repeat and does not duplicate a queued step.
        assert store.reconcile_ready_plans() == {
            "plans_checked": 1, "tasks_scheduled": 0
        }
        first = store.claim_next_task("worker-plan", lease_seconds=30)
        assert first is not None
        assert first["owner"] == "operator:test"
        first_intent = __import__("json").loads(first["intent_json"])
        assert first_intent["plan_id"] == "plan-dispatch"
        assert first_intent["plan_step_id"] == "lookup"
        assert first_intent["operator_session_digest"] == "a" * 64
        assert store.update_claimed_task(
            first["id"], "worker-plan", "SUCCEEDED",
            {"verification": "PASS"}, release=True,
        )
        second_ids = store.complete_plan_child(
            first["id"], "operator:test", True
        )
        assert len(second_ids) == 1
        second = store.claim_next_task("worker-plan", lease_seconds=30)
        assert second is not None
        second_intent = __import__("json").loads(second["intent_json"])
        assert second_intent["plan_step_id"] == "second_lookup"
        assert store.update_claimed_task(
            second["id"], "worker-plan", "FAILED",
            {"error": "simulated"}, release=True,
        )
        assert store.complete_plan_child(
            second["id"], "operator:test", False
        ) == []
        persisted = store.get_plan("plan-dispatch", "operator:test")
        assert persisted["state"] == "FAILED"
        assert [step["state"] for step in persisted["steps"]] == [
            "SUCCEEDED", "FAILED"
        ]
        assert store.audit_status()["valid"] is True
    finally:
        store.close()


def test_interrupted_plan_child_blocks_dependents_after_restart(tmp_path):
    path = tmp_path / "recovery-plan.db"
    key = b"task-plan-audit-key-at-least-32-bytes"
    store = Store(path, audit_key=key)
    expires = (
        __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
        + __import__("datetime").timedelta(minutes=5)
    ).isoformat()
    parent_intent = {
        "allowed_capabilities": ["chat.generate"],
        "authorized_scopes": ["knowledge.search"],
        "operator_session_digest": "c" * 64,
        "operator_device_id": "d" * 64,
        "policy_version": "IAO_TASK_POLICY_V1",
        "expires_at": expires,
    }
    try:
        store.create_task("parent-recovery", "operator:test", parent_intent, None)
        store.set_task_state("parent-recovery", "AUTHORIZED")
        plan = compile_plan(
            "Recover safely",
            [
                {"id": "step_a", "capability": "knowledge.search",
                 "input": {"query": "one"}, "depends_on": []},
                {"id": "step_b", "capability": "knowledge.search",
                 "input": {"query": "two"}, "depends_on": ["step_a"]},
            ],
            allowed_capabilities={"knowledge.search"},
        )
        store.attach_plan_to_authorized_task(
            "plan-recovery", "operator:test", "parent-recovery", plan
        )
        child = store.claim_next_task("worker-crash", lease_seconds=1)
        assert child is not None
    finally:
        store.close()

    reopened = Store(path, audit_key=key)
    try:
        from datetime import datetime, timedelta, timezone
        recovered = reopened.recover_interrupted_tasks(
            now=(datetime.now(timezone.utc) + timedelta(seconds=5)).isoformat()
        )
        assert any(item["id"] == child["id"] for item in recovered)
        plan_after = reopened.get_plan("plan-recovery", "operator:test")
        assert plan_after["steps"][0]["state"] == "FAILED"
        assert plan_after["steps"][1]["state"] == "BLOCKED"
        assert reopened.claim_next_task("worker-after-restart") is None
        assert reopened.audit_status()["valid"] is True
    finally:
        reopened.close()



class PlannerModel:
    def __init__(self, reply):
        self.reply = reply
        self.calls = 0

    def chat_with_metadata(self, messages):
        self.calls += 1
        assert messages[0]["role"] == "system"
        assert "allowlist" in messages[0]["content"]
        return {
            "reply": self.reply,
            "model_identity": {
                "provider_id": "openai",
                "configured_model": "gpt-test",
                "identity_status": "upstream_model_reported",
            },
        }


def test_gpt_proposal_is_strictly_parsed_and_recompiled():
    model = PlannerModel(
        '{"steps":[{"id":"lookup","capability":"knowledge.search",'
        '"input":{"query":"IAOGPT"},"depends_on":[]}]}'
    )
    plan, identity = propose_plan(
        "Investiga IAOGPT",
        model,
        allowed_capabilities={"knowledge.search"},
        max_model_calls=1,
        timeout_seconds=30,
    )
    assert plan["steps"][0]["id"] == "lookup"
    assert identity["provider_id"] == "openai"
    assert model.calls == 1


def test_gpt_proposal_rejects_markdown_extra_keys_and_unauthorized_capabilities():
    model = PlannerModel('{"steps":[],"permissions":["filesystem.write"]}')
    with pytest.raises(PlanRejected, match="PLAN_MODEL_OUTPUT_SCHEMA_INVALID"):
        propose_plan(
            "Plan", model,
            allowed_capabilities={"knowledge.search"},
        )
    model = PlannerModel(
        '{"steps":[{"id":"write","capability":"filesystem.write",'
        '"input":{},"depends_on":[]}]}'
    )
    with pytest.raises(PlanRejected, match="PLAN_CAPABILITY_NOT_AUTHORIZED"):
        propose_plan(
            "Plan", model,
            allowed_capabilities={"knowledge.search"},
        )
    model = PlannerModel("```json\\n{\"steps\":[]}\\n```")
    with pytest.raises(PlanRejected, match="PLAN_MODEL_OUTPUT_NOT_JSON"):
        propose_plan("Plan", model, allowed_capabilities={"knowledge.search"})



def test_plan_evaluator_preserves_completed_steps_and_proposes_bounded_revision():
    original = compile_plan(
        "Complete a verified research task",
        [
            {"id": "gather", "capability": "knowledge.search",
             "input": {"query": "IAOGPT"}, "depends_on": []},
            {"id": "verify", "capability": "knowledge.search",
             "input": {"query": "verify IAOGPT"}, "depends_on": ["gather"]},
        ],
        allowed_capabilities={"knowledge.search"},
        max_model_calls=2,
        timeout_seconds=90,
    )
    # Represent a terminal partial plan: one completed step and one failed step.
    from omega.task_planner import plan_digest
    terminal = {
        **original,
        "state": "FAILED",
        "steps": [
            {**original["steps"][0], "state": "SUCCEEDED"},
            {**original["steps"][1], "state": "FAILED"},
        ],
    }
    terminal["digest"] = plan_digest(terminal)
    model = PlannerModel(
        '{"decision":"replan","steps":[{"id":"new_verify",'
        '"capability":"knowledge.search","input":{"query":"independent verification"},'
        '"depends_on":[]}]}'
    )
    result = evaluate_plan_progress(
        terminal,
        {"gather": "Two sources found; sensitive values redacted"},
        model,
        allowed_capabilities={"knowledge.search"},
        remaining_model_calls=2,
        replans_remaining=1,
    )
    assert result["decision"] == "replan"
    assert result["completed_step_ids"] == ["gather"]
    assert [step["id"] for step in result["revision"]["steps"]] == ["new_verify"]
    assert model.calls == 1


def test_plan_evaluator_rejects_replayed_steps_and_capability_escalation():
    original = compile_plan(
        "Bounded task",
        [{"id": "done", "capability": "knowledge.search",
          "input": {"query": "safe"}, "depends_on": []}],
        allowed_capabilities={"knowledge.search"},
    )
    from omega.task_planner import plan_digest
    terminal = {**original, "state": "FAILED",
                "steps": [{**original["steps"][0], "state": "SUCCEEDED"}]}
    terminal["digest"] = plan_digest(terminal)

    replay = PlannerModel(
        '{"decision":"replan","steps":[{"id":"done","capability":"knowledge.search",'
        '"input":{},"depends_on":[]}]}'
    )
    with pytest.raises(PlanRejected, match="PLAN_REPLAN_REPEATS_EXISTING_STEP"):
        evaluate_plan_progress(
            terminal, {}, replay,
            allowed_capabilities={"knowledge.search"},
            remaining_model_calls=2, replans_remaining=1,
        )

    escalation = PlannerModel(
        '{"decision":"replan","steps":[{"id":"new_write",'
        '"capability":"filesystem.write","input":{},"depends_on":[]}]}'
    )
    with pytest.raises(PlanRejected, match="PLAN_CAPABILITY_NOT_AUTHORIZED"):
        evaluate_plan_progress(
            terminal, {}, escalation,
            allowed_capabilities={"knowledge.search"},
            remaining_model_calls=2, replans_remaining=1,
        )


def test_plan_evaluator_stops_when_replan_budget_is_exhausted():
    original = compile_plan(
        "Stop safely",
        [{"id": "done", "capability": "knowledge.search",
          "input": {}, "depends_on": []}],
        allowed_capabilities={"knowledge.search"},
    )
    from omega.task_planner import plan_digest
    terminal = {**original, "state": "FAILED",
                "steps": [{**original["steps"][0], "state": "SUCCEEDED"}]}
    terminal["digest"] = plan_digest(terminal)
    result = evaluate_plan_progress(
        terminal, {}, PlannerModel("{}"),
        allowed_capabilities={"knowledge.search"},
        remaining_model_calls=2, replans_remaining=0,
    )
    assert result["decision"] == "stop"
    assert result["revision"] is None
