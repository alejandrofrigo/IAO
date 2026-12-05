from __future__ import annotations

import pytest
import time

from omega.gpt_participation import GPTParticipationBridge, presentation_digest


def enroll_evaluated(bridge, invitation):
    """Test participant reviews the published manifest before opting in."""
    import json
    with bridge._db() as db:
        row = db.execute(
            "SELECT capabilities_json FROM gpt_node_invitation WHERE invitation_id=?",
            (invitation["invitation_id"],),
        ).fetchone()
    bridge.evaluate_invitation(
        invitation["invitation_token"], decision="accept",
        rationale="Reviewed IAOGPT presentation and protocol limits",
        accepted_capabilities=json.loads(row["capabilities_json"]),
        limitations_acknowledged=True,
        presented_sha256=presentation_digest(),
    )
    return bridge.accept_invitation(invitation["invitation_token"])


def test_gpt_action_must_accept_invitation_before_node_activation(tmp_path):
    bridge = GPTParticipationBridge(tmp_path / "bridge.sqlite3")
    invite = bridge.create_invitation("Independent GPT", ["reasoning.respond"])
    assert bridge.inventory() == []
    node = enroll_evaluated(bridge, invite)
    assert node["name"] == "Independent GPT"
    assert node["capabilities"] == ["reasoning.respond"]
    with pytest.raises(ValueError, match="INVALID_EXPIRED_OR_USED"):
        bridge.accept_invitation(invite["invitation_token"])
    task = bridge.dispatch(node["node_id"], "reasoning.respond", "Compare approaches",
                           requested_by="operator:" + "a" * 32)
    claimed = bridge.claim(node["credential"])
    assert claimed["task"]["task_id"] == task["task_id"]
    bridge.submit_result(node["credential"], task["task_id"], "Approach B is safer.")
    assert bridge.get_task(task["task_id"])["answer"] == "Approach B is safer."


def test_invitation_capabilities_and_expiry_are_enforced(tmp_path):
    bridge = GPTParticipationBridge(tmp_path / "bridge.sqlite3")
    invite = bridge.create_invitation("Summarizer", ["knowledge.summarize"])
    node = bridge.accept_invitation(invite["invitation_token"])
    with pytest.raises(ValueError, match="CAPABILITY"):
        bridge.dispatch(node["node_id"], "reasoning.respond", "Do reasoning",
                        requested_by="operator:" + "b" * 32)
    expired = bridge.create_invitation("Expired", ["reasoning.respond"])
    with bridge._db() as db:
        db.execute("UPDATE gpt_node_invitation SET expires_at=0 WHERE invitation_id=?",
                   (expired["invitation_id"],))
    with pytest.raises(ValueError, match="INVALID_EXPIRED_OR_USED"):
        bridge.accept_invitation(expired["invitation_token"])


def test_gpt_node_revocation_invalidates_credential_and_pending_task(tmp_path):
    bridge = GPTParticipationBridge(tmp_path / "bridge.sqlite3")
    invite = bridge.create_invitation("Revocable GPT", ["reasoning.respond"])
    node = bridge.accept_invitation(invite["invitation_token"])
    task = bridge.dispatch(node["node_id"], "reasoning.respond", "Answer",
                           requested_by="operator:" + "c" * 32)
    bridge.revoke(node["node_id"])
    with pytest.raises(ValueError, match="INVALID_OR_REVOKED"):
        bridge.claim(node["credential"])
    assert bridge.get_task(task["task_id"])["state"] == "REVOKED"


def test_gpt_node_cannot_submit_another_nodes_task(tmp_path):
    bridge = GPTParticipationBridge(tmp_path / "bridge.sqlite3")
    invite_a = bridge.create_invitation("A", ["reasoning.respond"])
    invite_b = bridge.create_invitation("B", ["reasoning.respond"])
    a = enroll_evaluated(bridge, invite_a)
    b = enroll_evaluated(bridge, invite_b)
    task = bridge.dispatch(a["node_id"], "reasoning.respond", "Private task",
                           requested_by="operator:" + "d" * 32)
    with pytest.raises(ValueError, match="NOT_FOUND"):
        bridge.submit_result(b["credential"], task["task_id"], "stolen result")


def test_multi_gpt_round_dispatches_to_distinct_opted_in_nodes_and_collects_answers(tmp_path):
    bridge = GPTParticipationBridge(tmp_path / "bridge.sqlite3")
    nodes = []
    for name in ("GPT Alpha", "GPT Beta", "GPT Gamma"):
        invitation = bridge.create_invitation(name, ["reasoning.respond"])
        nodes.append(bridge.accept_invitation(invitation["invitation_token"]))
    round_info = bridge.dispatch_round("reasoning.respond", "Independently assess this design",
                                       requested_by="operator:" + "e" * 32,
                                       min_responses=2, max_nodes=3)
    assert round_info["dispatched_nodes"] == 3
    assert len({item["node_id"] for item in round_info["tasks"]}) == 3
    for node in nodes[:2]:
        claimed = bridge.claim(node["credential"])
        assert claimed["status"] == "claimed"
        bridge.submit_result(node["credential"], claimed["task"]["task_id"], node["name"] + " assessment")
    collected = bridge.get_round(round_info["round_id"])
    assert collected["state"] == "SUCCEEDED"
    assert collected["response_count"] == 2
    assert {item["answer"] for item in collected["results"] if item["answer"]} == {
        "GPT Alpha assessment", "GPT Beta assessment"
    }


def test_multi_gpt_round_requires_consented_minimum_and_survives_reopen(tmp_path):
    database = tmp_path / "bridge.sqlite3"
    bridge = GPTParticipationBridge(database)
    invite = bridge.create_invitation("Only one", ["reasoning.respond"])
    bridge.accept_invitation(invite["invitation_token"])
    with pytest.raises(ValueError, match="INSUFFICIENT_OPTED_IN"):
        bridge.dispatch_round("reasoning.respond", "Need consensus",
                              requested_by="operator:" + "f" * 32, min_responses=2)
    second = bridge.create_invitation("Second", ["reasoning.respond"])
    enroll_evaluated(bridge, second)
    created = bridge.dispatch_round("reasoning.respond", "Durable round",
                                    requested_by="operator:" + "f" * 32,
                                    min_responses=2, max_nodes=2)
    reopened = GPTParticipationBridge(database)
    assert reopened.get_round(created["round_id"])["state"] == "COLLECTING"
    assert reopened.get_round(created["round_id"])["dispatched_nodes"] == 2

def test_expired_round_rejects_late_node_answer_and_marks_task_expired(tmp_path):
    database = tmp_path / "bridge.sqlite3"
    bridge = GPTParticipationBridge(database)
    invite = bridge.create_invitation("GPT deadline", ["reasoning.respond"])
    node = bridge.accept_invitation(invite["invitation_token"])
    created = bridge.dispatch_round(
        "reasoning.respond", "Answer before deadline",
        requested_by="operator:" + "a" * 32, min_responses=1, max_nodes=1,
    )
    claimed = bridge.claim(node["credential"])
    assert claimed["status"] == "claimed"
    with bridge._db() as db:
        db.execute(
            "UPDATE gpt_node_round SET expires_at=? WHERE round_id=?",
            (time.time() - 1, created["round_id"]),
        )
    with pytest.raises(ValueError, match="GPT_ROUND_EXPIRED"):
        bridge.submit_result(node["credential"], claimed["task"]["task_id"], "Late answer")
    result = bridge.get_round(created["round_id"])
    assert result["state"] == "EXPIRED"
    assert result["results"][0]["state"] == "EXPIRED"


def test_node_cannot_claim_already_expired_round_task(tmp_path):
    database = tmp_path / "bridge.sqlite3"
    bridge = GPTParticipationBridge(database)
    invite = bridge.create_invitation("GPT expired queue", ["reasoning.respond"])
    node = bridge.accept_invitation(invite["invitation_token"])
    created = bridge.dispatch_round(
        "reasoning.respond", "This round expires",
        requested_by="operator:" + "b" * 32, min_responses=1, max_nodes=1,
    )
    with bridge._db() as db:
        db.execute(
            "UPDATE gpt_node_round SET expires_at=? WHERE round_id=?",
            (time.time() - 1, created["round_id"]),
        )
    assert bridge.claim(node["credential"])["status"] == "idle"
    result = bridge.get_round(created["round_id"])
    assert result["state"] == "EXPIRED"
    assert result["results"][0]["state"] == "EXPIRED"


def test_round_synthesis_uses_only_local_coordinator_provider(tmp_path, monkeypatch):
    from omega import llm_router

    monkeypatch.setattr(llm_router, "providers", lambda: [
        {"id": "peer-one", "model": "remote", "transport": "federation-pinned-https"},
        {"id": "local-one", "model": "coordinator-model", "url": "https://coordinator.invalid"},
    ])
    monkeypatch.setattr(llm_router, "_request", lambda provider, messages, timeout: (
        "Synthesis from actual node evidence", "coordinator-model-v1"
    ))
    monkeypatch.setattr(llm_router, "health", lambda: {})
    monkeypatch.setattr(llm_router, "_write_json", lambda path, data: None)
    monkeypatch.setattr(llm_router, "STATE", tmp_path / "health.json")
    result = llm_router.synthesize([{"role": "user", "content": "compare"}])
    assert result["reply"] == "Synthesis from actual node evidence"
    assert result["model_identity"]["provider_id"] == "local-one"
    assert result["model_identity"]["identity_status"] == "local_coordinator_synthesis"


def test_round_synthesis_fails_closed_without_local_provider(monkeypatch):
    from omega import llm_router

    monkeypatch.setattr(llm_router, "providers", lambda: [
        {"id": "peer-one", "model": "remote", "transport": "federation-pinned-https"},
    ])
    with pytest.raises(RuntimeError, match="IAO_NO_LOCAL_SYNTHESIS_PROVIDER"):
        llm_router.synthesize([{"role": "user", "content": "compare"}])
