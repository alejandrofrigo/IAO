from __future__ import annotations

import pytest

from omega.gpt_participation import GPTParticipationBridge


def test_gpt_action_must_accept_invitation_before_node_activation(tmp_path):
    bridge = GPTParticipationBridge(tmp_path / "bridge.sqlite3")
    invite = bridge.create_invitation("Independent GPT", ["reasoning.respond"])
    assert bridge.inventory() == []
    node = bridge.accept_invitation(invite["invitation_token"])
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
    a = bridge.accept_invitation(invite_a["invitation_token"])
    b = bridge.accept_invitation(invite_b["invitation_token"])
    task = bridge.dispatch(a["node_id"], "reasoning.respond", "Private task",
                           requested_by="operator:" + "d" * 32)
    with pytest.raises(ValueError, match="NOT_FOUND"):
        bridge.submit_result(b["credential"], task["task_id"], "stolen result")
