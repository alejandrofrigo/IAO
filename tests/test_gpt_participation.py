from __future__ import annotations

import pytest

from omega.gpt_participation import GPTParticipationBridge


def test_gpt_action_node_opt_in_claim_and_result(tmp_path):
    bridge = GPTParticipationBridge(tmp_path / "bridge.sqlite3")
    enrolled = bridge.provision_node(
        "Independent GPT", ["reasoning.respond"], consent=True,
    )
    task = bridge.dispatch(
        enrolled["node_id"], "reasoning.respond", "Compare these two approaches",
        requested_by="operator:" + "a" * 32,
    )
    claimed = bridge.claim(enrolled["credential"])
    assert claimed["task"]["task_id"] == task["task_id"]
    assert claimed["task"]["prompt"] == "Compare these two approaches"
    result = bridge.submit_result(
        enrolled["credential"], task["task_id"], "Approach B is safer.",
    )
    assert result["state"] == "SUCCEEDED"
    assert bridge.node_status(enrolled["credential"])["tasks"]["succeeded"] == 1


def test_gpt_node_requires_explicit_consent_and_granted_capability(tmp_path):
    bridge = GPTParticipationBridge(tmp_path / "bridge.sqlite3")
    with pytest.raises(ValueError, match="CONSENT"):
        bridge.provision_node("No consent", ["reasoning.respond"], consent=False)
    enrolled = bridge.provision_node(
        "Summarizer", ["knowledge.summarize"], consent=True,
    )
    with pytest.raises(ValueError, match="CAPABILITY"):
        bridge.dispatch(
            enrolled["node_id"], "reasoning.respond", "Do reasoning",
            requested_by="operator:" + "b" * 32,
        )


def test_gpt_node_credentials_are_revocable_and_task_leases_fenced(tmp_path):
    bridge = GPTParticipationBridge(tmp_path / "bridge.sqlite3")
    enrolled = bridge.provision_node(
        "Revocable GPT", ["reasoning.respond"], consent=True,
    )
    task = bridge.dispatch(
        enrolled["node_id"], "reasoning.respond", "Answer",
        requested_by="operator:" + "c" * 32,
    )
    bridge.revoke(enrolled["node_id"])
    with pytest.raises(ValueError, match="INVALID_OR_REVOKED"):
        bridge.claim(enrolled["credential"])
    assert task["state"] == "QUEUED"


def test_gpt_node_cannot_submit_another_nodes_task(tmp_path):
    bridge = GPTParticipationBridge(tmp_path / "bridge.sqlite3")
    a = bridge.provision_node("A", ["reasoning.respond"], consent=True)
    b = bridge.provision_node("B", ["reasoning.respond"], consent=True)
    task = bridge.dispatch(
        a["node_id"], "reasoning.respond", "Private task",
        requested_by="operator:" + "d" * 32,
    )
    with pytest.raises(ValueError, match="NOT_FOUND"):
        bridge.submit_result(b["credential"], task["task_id"], "stolen result")

def test_operator_can_retrieve_answer_for_multi_node_synthesis(tmp_path):
    bridge = GPTParticipationBridge(tmp_path / "bridge.sqlite3")
    enrolled = bridge.provision_node("Reasoner", ["reasoning.respond"], consent=True)
    task = bridge.dispatch(
        enrolled["node_id"], "reasoning.respond", "Evaluate the proposal",
        requested_by="operator:" + "e" * 32,
    )
    claimed = bridge.claim(enrolled["credential"])
    bridge.submit_result(
        enrolled["credential"], task["task_id"], "The proposal is sound with caveats.",
    )
    evidence = bridge.get_task(task["task_id"])
    assert evidence["state"] == "SUCCEEDED"
    assert evidence["answer"] == "The proposal is sound with caveats."
    assert len(evidence["answer_sha256"]) == 64
