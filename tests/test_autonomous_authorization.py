from pathlib import Path

import pytest

from omega.autonomous_authorization import AutonomousAuthorizationPolicy


def test_observation_and_quarantine_actions_are_automatically_authorized(tmp_path):
    source = tmp_path / "repo"
    state = tmp_path / "var" / "iao"
    source.mkdir()
    policy = AutonomousAuthorizationPolicy(source, state, quorum=2)
    assert policy.authorize("self_check", {}).mode == "AUTOMATIC_LOCAL"
    decision = policy.authorize("stage_code_repair", {"files": {"omega/tools/a.py": {}}})
    assert decision.allowed
    assert decision.mode == "AUTOMATIC_BOUNDED"


def test_peer_promotion_is_auto_dispatched_but_requires_independent_quorum(tmp_path):
    source = tmp_path / "repo"
    state = tmp_path / "var" / "iao"
    source.mkdir()
    policy = AutonomousAuthorizationPolicy(source, state, quorum=3)
    decision = policy.authorize("peer_promotion_check", {"repair_id": "a" * 32})
    assert decision.allowed
    assert decision.mode == "AUTOMATIC_PEER_QUORUM"
    assert decision.reason.endswith(":3")


def test_model_cannot_self_authorize_live_activation(tmp_path):
    source = tmp_path / "repo"
    state = tmp_path / "var" / "iao"
    source.mkdir()
    policy = AutonomousAuthorizationPolicy(source, state)
    decision = policy.authorize("activate_release", {"release": "latest"})
    assert not decision.allowed
    assert decision.reason == "LIVE_ACTIVATION_SUPERVISOR_NOT_QUALIFIED"


def test_quarantine_inside_active_source_is_rejected(tmp_path):
    source = tmp_path / "repo"
    source.mkdir()
    state = tmp_path / "var" / "iao"
    with pytest.raises(ValueError, match="WORKSPACE_MUST_BE_OUTSIDE_SOURCE_TREE"):
        AutonomousAuthorizationPolicy(
            source, state, repair_workspace=source / ".state" / "repair-workspace"
        )


def test_state_root_inside_active_source_is_rejected(tmp_path):
    source = tmp_path / "repo"
    source.mkdir()
    with pytest.raises(ValueError, match="STATE_MUST_BE_OUTSIDE_SOURCE_TREE"):
        AutonomousAuthorizationPolicy(source, source / ".state")
