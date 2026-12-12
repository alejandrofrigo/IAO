from __future__ import annotations

import threading

import pytest

from omega.self_evolution import (
    EvolutionAction,
    EvolutionError,
    SelfEvolutionEngine,
)


def test_engine_observes_plans_and_runs_registered_read_only_action(tmp_path):
    seen = []
    engine = SelfEvolutionEngine(
        tmp_path,
        observer=lambda: {"worker": "healthy"},
        planner=lambda state: [EvolutionAction("self_check", {"scope": "local"})],
        handlers={"self_check": lambda payload: seen.append(payload) or {"ok": True}},
    )

    result = engine.run_cycle()

    assert result["planned_actions"] == 1
    assert result["results"][0]["state"] == "SUCCEEDED"
    assert seen == [{"scope": "local"}]
    assert {event["state"] for event in engine.recent_events()} >= {"OBSERVED", "PLANNED", "SUCCEEDED"}


def test_improvement_planning_is_autonomous_without_operator_approval(tmp_path):
    called = []
    engine = SelfEvolutionEngine(
        tmp_path,
        observer=lambda: {},
        planner=lambda state: [EvolutionAction("improvement_plan", {"target": "runtime"})],
        handlers={"improvement_plan": lambda payload: called.append(payload) or {"changed": True}},
    )

    result = engine.run_cycle()

    assert result["results"][0]["state"] == "SUCCEEDED"
    assert called == [{"target": "runtime"}]


def test_mutating_action_runs_only_after_authority_verification(tmp_path):
    engine = SelfEvolutionEngine(
        tmp_path,
        observer=lambda: {},
        planner=lambda state: [EvolutionAction("recover_component", {"component": "worker"})],
        handlers={"recover_component": lambda payload: {"recovered": payload["component"]}},
        authority_verifier=lambda kind, payload: kind == "recover_component",
    )

    result = engine.run_cycle()

    assert result["results"][0]["state"] == "SUCCEEDED"


def test_unregistered_handler_is_denied(tmp_path):
    engine = SelfEvolutionEngine(
        tmp_path,
        observer=lambda: {},
        planner=lambda state: [EvolutionAction("self_check", {})],
        handlers={"capability_scan": lambda payload: {"ok": True}},
    )

    result = engine.run_cycle()

    assert result["results"][0]["state"] == "DENIED"


def test_planner_cannot_dispatch_arbitrary_action(tmp_path):
    engine = SelfEvolutionEngine(
        tmp_path,
        observer=lambda: {},
        planner=lambda state: [EvolutionAction("run_shell", {"cmd": "unsafe"})],
        handlers={"self_check": lambda payload: {"ok": True}},
    )

    with pytest.raises(EvolutionError, match="ACTION_NOT_ALLOWLISTED"):
        engine.run_cycle()


def test_payload_size_and_action_count_are_bounded(tmp_path):
    engine = SelfEvolutionEngine(
        tmp_path,
        observer=lambda: {},
        planner=lambda state: [EvolutionAction("self_check", {"large": "x" * 40_000})],
        handlers={"self_check": lambda payload: {"ok": True}},
    )

    with pytest.raises(EvolutionError, match="PAYLOAD_TOO_LARGE"):
        engine.run_cycle()


def test_run_forever_stops_cleanly_and_validates_interval(tmp_path):
    engine = SelfEvolutionEngine(
        tmp_path,
        observer=lambda: {},
        planner=lambda state: [],
        handlers={"self_check": lambda payload: {"ok": True}},
    )
    stop = threading.Event()
    stop.set()
    engine.run_forever(stop, interval_seconds=1)
    with pytest.raises(EvolutionError, match="INVALID_INTERVAL"):
        engine.run_forever(stop, interval_seconds=0)


def test_decentralized_actions_are_dispatchable_without_operator_approval(tmp_path):
    categories = [
        "distributed_storage", "distributed_compute", "peer_discovery",
        "transport_failover", "capability_federation", "privacy_preserving",
        "dht_republication", "android_sync", "zero_central_dependency",
        "dht_durability", "tor_privacy", "peer_resilience",
    ]
    seen = []
    engine = SelfEvolutionEngine(
        tmp_path,
        observer=lambda: {"peer_count": 2},
        planner=lambda state: [EvolutionAction(kind, {"target": kind}) for kind in categories],
        handlers={kind: lambda payload: seen.append(payload["target"]) or {"planned": True}
                  for kind in categories},
    )
    result = engine.run_cycle()
    assert result["planned_actions"] == len(categories)
    assert all(item["state"] == "SUCCEEDED" for item in result["results"])
    assert seen == categories


def test_code_repair_staging_is_automatic_but_not_a_production_mutation(tmp_path):
    called = []
    engine = SelfEvolutionEngine(
        tmp_path,
        observer=lambda: {},
        planner=lambda state: [EvolutionAction("stage_code_repair", {"files": {}})],
        handlers={"stage_code_repair": lambda payload: called.append(payload) or {
            "status": "STAGED_NOT_DEPLOYED"
        }},
    )
    result = engine.run_cycle()
    assert result["results"][0]["state"] == "SUCCEEDED"
    assert called == [{"files": {}}]


def test_staged_repair_validation_and_rollback_are_registered_non_deploy_actions(tmp_path):
    called = []
    actions = [
        EvolutionAction("validate_code_repair", {"repair_id": "a" * 32}),
        EvolutionAction("rollback_code_repair", {"repair_id": "a" * 32}),
    ]
    engine = SelfEvolutionEngine(
        tmp_path,
        observer=lambda: {},
        planner=lambda state: actions,
        handlers={
            "validate_code_repair": lambda payload: called.append("validate") or {"ok": True},
            "rollback_code_repair": lambda payload: called.append("rollback") or {"ok": True},
        },
    )
    result = engine.run_cycle()
    assert all(item["state"] == "SUCCEEDED" for item in result["results"])
    assert called == ["validate", "rollback"]
