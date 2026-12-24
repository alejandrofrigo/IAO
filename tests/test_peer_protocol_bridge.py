from __future__ import annotations

import pytest

from omega.peer_protocol_bridge import (
    create_bridge_plan, dispatch_bridged_peer_message, translate_peer_message,
)


def plan(**overrides):
    args = {
        "peer_protocol": "jsonrpc2",
        "peer_message_type": "federation.publish",
        "iaogpt_capability": "federation.message",
        "field_map": {"topic": "channel", "body": "content"},
        "required_peer_fields": ["topic", "body"],
        "allowed_peer_fields": ["topic", "body"],
    }
    args.update(overrides)
    return create_bridge_plan(**args)


def rpc(params, **extra):
    return {"jsonrpc": "2.0", "method": "federation.publish",
            "params": params, "id": "request-1", **extra}


def test_translates_actual_jsonrpc2_request_without_peer_installing_iaogpt():
    result = translate_peer_message(plan(), rpc({
        "topic": "research", "body": "hello",
    }))
    assert result["type"] == "sovereign.application.message"
    assert result["capability"] == "federation.message"
    assert result["payload"] == {"channel": "research", "content": "hello"}


def test_rejects_unmapped_or_unapproved_fields():
    with pytest.raises(ValueError, match="PEER_BRIDGE_UNKNOWN_FIELDS"):
        translate_peer_message(plan(), rpc({
            "topic": "research", "body": "hello", "shell": "true",
        }))


def test_rejects_missing_required_fields():
    with pytest.raises(ValueError, match="PEER_BRIDGE_REQUIRED_FIELDS_MISSING"):
        translate_peer_message(plan(), rpc({"topic": "research"}))


def test_rejects_non_jsonrpc2_version():
    with pytest.raises(ValueError, match="PEER_BRIDGE_JSONRPC_INVALID"):
        translate_peer_message(plan(), {
            "jsonrpc": "1.0", "method": "federation.publish",
            "params": {"topic": "research", "body": "hello"},
        })


def test_rejects_wrong_jsonrpc2_method():
    with pytest.raises(ValueError, match="PEER_BRIDGE_MESSAGE_TYPE_MISMATCH"):
        translate_peer_message(plan(), {
            "jsonrpc": "2.0", "method": "system.exec",
            "params": {"topic": "research", "body": "hello"},
        })


def test_rejects_unexpected_jsonrpc2_top_level_fields():
    with pytest.raises(ValueError, match="PEER_BRIDGE_JSONRPC_INVALID"):
        translate_peer_message(plan(), {
            **rpc({"topic": "research", "body": "hello"}),
            "protocol": "jsonrpc2",
        })


def test_rejects_invalid_jsonrpc2_id():
    with pytest.raises(ValueError, match="PEER_BRIDGE_JSONRPC_ID_INVALID"):
        translate_peer_message(plan(), {
            "jsonrpc": "2.0", "method": "federation.publish",
            "params": {"topic": "research", "body": "hello"},
            "id": ["invalid"],
        })


def test_rejects_unsupported_wire_protocol():
    with pytest.raises(ValueError, match="PEER_BRIDGE_PROTOCOL_UNSUPPORTED"):
        plan(peer_protocol="unknown-wire-protocol")


def test_detects_tampered_bridge_plan():
    bridge = plan()
    bridge["field_map"]["body"] = "shell.command"
    with pytest.raises(ValueError, match="PEER_BRIDGE_PLAN_TAMPERED"):
        translate_peer_message(bridge, rpc({
            "topic": "research", "body": "hello",
        }))


def test_rejects_field_target_collisions():
    bridge = plan(field_map={"topic": "content", "body": "content"})
    with pytest.raises(ValueError, match="PEER_BRIDGE_TARGET_FIELD_COLLISION"):
        translate_peer_message(bridge, rpc({
            "topic": "research", "body": "hello",
        }))


class AdmittedLedger:
    def __init__(self):
        self.calls = []

    def require_admitted(self, peer_id, capability, *, expected_public_key):
        self.calls.append((peer_id, capability, expected_public_key))


def test_dispatch_executes_only_registered_local_handler_after_admission():
    ledger = AdmittedLedger()
    calls = []
    result = dispatch_bridged_peer_message(
        plan(), rpc({"topic": "research", "body": "hello"}),
        peer_id="peer-remote", peer_public_key=b"\\x01" * 32,
        ledger=ledger,
        local_handlers={
            "federation.message":
                lambda payload: calls.append(payload) or {"stored": True},
        },
    )
    assert result["status"] == "BRIDGED_MESSAGE_EXECUTED"
    assert ledger.calls == [(
        "peer-remote", "federation.message", (b"\\x01" * 32).hex(),
    )]
    assert calls == [{"channel": "research", "content": "hello"}]
    assert result["remote_code_executed"] is False


def test_dispatch_refuses_unadmitted_peer():
    class DeniedLedger:
        def require_admitted(self, *args, **kwargs):
            raise ValueError("PEER_NOT_ADMITTED")

    with pytest.raises(ValueError, match="PEER_NOT_ADMITTED"):
        dispatch_bridged_peer_message(
            plan(), rpc({"topic": "research", "body": "hello"}),
            peer_id="peer-remote", peer_public_key=b"\\x02" * 32,
            ledger=DeniedLedger(),
            local_handlers={"federation.message": lambda payload: payload},
        )


def test_dispatch_refuses_unimplemented_local_capability():
    with pytest.raises(ValueError, match="PEER_BRIDGE_LOCAL_HANDLER_UNAVAILABLE"):
        dispatch_bridged_peer_message(
            plan(), rpc({"topic": "research", "body": "hello"}),
            peer_id="peer-remote", peer_public_key=b"\\x03" * 32,
            ledger=AdmittedLedger(), local_handlers={},
        )
