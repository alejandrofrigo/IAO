from __future__ import annotations

import pytest
from omega.peer_protocol_bridge import create_bridge_plan
from omega.peer_protocol_bridge_runtime import PeerProtocolBridgeRuntime


class AdmittedLedger:
    def __init__(self):
        self.calls = []

    def require_admitted(self, peer_id, capability, *, expected_public_key):
        self.calls.append((peer_id, capability, expected_public_key))
        if peer_id != "peer-remote" or capability != "federation.message":
            raise ValueError("PEER_NOT_ADMITTED")


def make_plan():
    return create_bridge_plan(
        peer_protocol="jsonrpc2",
        peer_message_type="federation.publish",
        iaogpt_capability="federation.message",
        field_map={"topic": "channel", "body": "content"},
        required_peer_fields=["topic", "body"],
        allowed_peer_fields=["topic", "body"],
    )


def make_message():
    return {
        "jsonrpc": "2.0",
        "method": "federation.publish",
        "params": {"topic": "research", "body": "hello"},
        "id": "request-1",
    }


def test_bridge_plan_is_staged_disabled_until_explicit_activation(tmp_path):
    runtime = PeerProtocolBridgeRuntime(tmp_path / "bridge.sqlite3")
    key = "01" * 32
    staged = runtime.stage_plan("peer-remote", key, make_plan())
    assert staged["status"] == "STAGED_DISABLED"
    with pytest.raises(ValueError, match="PEER_BRIDGE_ACTIVE_PLAN_AMBIGUOUS_OR_MISSING"):
        runtime.dispatch("peer-remote", bytes.fromhex(key), make_message(),
                         ledger=AdmittedLedger())


def test_bridge_dispatch_persists_idempotent_inbox_after_admission(tmp_path):
    runtime = PeerProtocolBridgeRuntime(tmp_path / "bridge.sqlite3")
    key = "02" * 32
    plan = make_plan()
    runtime.stage_plan("peer-remote", key, plan)
    runtime.activate_plan("peer-remote", plan["plan_digest"], expected_public_key=key)
    ledger = AdmittedLedger()

    first = runtime.dispatch("peer-remote", bytes.fromhex(key), make_message(),
                             ledger=ledger)
    second = runtime.dispatch("peer-remote", bytes.fromhex(key), make_message(),
                              ledger=ledger)

    assert first["status"] == "BRIDGED_MESSAGE_EXECUTED"
    assert first["result"]["persisted"] is True
    assert first["result"]["message_id"] == second["result"]["message_id"]
    assert runtime.inbox_count("peer-remote") == 1
    assert len(ledger.calls) == 2


def test_bridge_plan_is_bound_to_authenticated_peer_key(tmp_path):
    runtime = PeerProtocolBridgeRuntime(tmp_path / "bridge.sqlite3")
    key = "03" * 32
    plan = make_plan()
    runtime.stage_plan("peer-remote", key, plan)
    with pytest.raises(ValueError, match="PEER_BRIDGE_PEER_KEY_MISMATCH"):
        runtime.activate_plan("peer-remote", plan["plan_digest"],
                              expected_public_key="04" * 32)


def test_bridge_rejects_unadmitted_capability_before_inbox_write(tmp_path):
    runtime = PeerProtocolBridgeRuntime(tmp_path / "bridge.sqlite3")
    key = "05" * 32
    plan = make_plan()
    runtime.stage_plan("peer-remote", key, plan)
    runtime.activate_plan("peer-remote", plan["plan_digest"], expected_public_key=key)

    class DeniedLedger:
        def require_admitted(self, *args, **kwargs):
            raise ValueError("PEER_NOT_ADMITTED")

    with pytest.raises(ValueError, match="PEER_NOT_ADMITTED"):
        runtime.dispatch("peer-remote", bytes.fromhex(key), make_message(),
                         ledger=DeniedLedger())
    assert runtime.inbox_count("peer-remote") == 0



def test_remote_plan_auto_accept_requires_local_opt_in(tmp_path):
    runtime = PeerProtocolBridgeRuntime(tmp_path / "bridge.sqlite3")
    key = "06" * 32
    plan = make_plan()

    staged = runtime.accept_remote_plan(
        "peer-remote", key, plan, auto_accept=False,
    )
    assert staged["status"] == "STAGED_DISABLED"
    with pytest.raises(ValueError, match="PEER_BRIDGE_ACTIVE_PLAN_AMBIGUOUS_OR_MISSING"):
        runtime._active_plan("peer-remote", key)

    accepted = runtime.accept_remote_plan(
        "peer-remote", key, plan, auto_accept=True,
    )
    assert accepted["status"] == "AUTO_ACCEPTED_LOCAL_POLICY"
    assert accepted["enabled"] is True
    assert runtime._active_plan("peer-remote", key)["plan_digest"] == plan["plan_digest"]


def test_remote_plan_rejects_capability_outside_local_bridge_handler(tmp_path):
    runtime = PeerProtocolBridgeRuntime(tmp_path / "bridge.sqlite3")
    key = "07" * 32
    plan = make_plan()
    plan["iaogpt_capability"] = "shell.exec"

    import hashlib
    import json
    body = {name: value for name, value in plan.items() if name != "plan_digest"}
    plan["plan_digest"] = hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                   allow_nan=False).encode("utf-8")
    ).hexdigest()

    with pytest.raises(ValueError, match="PEER_BRIDGE_CAPABILITY_NOT_SUPPORTED"):
        runtime.accept_remote_plan("peer-remote", key, plan, auto_accept=True)
    assert runtime.inbox_count() == 0


def test_authenticated_wire_profiles_are_persisted_without_granting_membership(tmp_path):
    runtime = PeerProtocolBridgeRuntime(tmp_path / "bridge.sqlite3")
    key = bytes.fromhex("08" * 32)
    result = runtime.record_authenticated_wire_profile(
        "peer-remote",
        key,
        b'{"jsonrpc":"2.0","method":"federation.publish","params":{}}',
        content_type="application/json",
        negotiated_protocols=["/example/rpc/1.0.0"],
    )
    assert result["status"] == "WIRE_PROFILE_RECORDED"
    assert result["profile"]["wire_format"] == "jsonrpc2"
    assert result["membership_granted"] is False
    assert result["capabilities_granted"] == []
    stored = runtime.peer_wire_profiles("peer-remote")
    assert len(stored) == 1
    assert stored[0]["profile_sha256"] == result["profile_sha256"]


def test_wire_profile_storage_rejects_unbound_peer_identity(tmp_path):
    runtime = PeerProtocolBridgeRuntime(tmp_path / "bridge.sqlite3")
    with pytest.raises(ValueError, match="PEER_BRIDGE_IDENTITY_INVALID"):
        runtime.record_authenticated_wire_profile(
            "peer-remote", b"short", b"{}",
        )
