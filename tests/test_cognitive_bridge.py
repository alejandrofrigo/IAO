from types import SimpleNamespace

import pytest

from omega.cognitive_bridge import CognitiveBridge, CognitiveBridgeError, NODE_ID


class FakeStore:
    def __init__(self):
        self.audits = []

    def ping(self):
        return True

    def audit_status(self):
        return {"valid": True, "event_count": 3}

    def get_task(self, task_id, owner):
        if task_id == "11111111-1111-4111-8111-111111111111" and owner == "operator:alice":
            return {
                "id": task_id, "state": "SUCCEEDED", "created_at": "2026-01-01T00:00:00+00:00",
                "updated_at": "2026-01-01T00:01:00+00:00", "result_json": '{"ok":true}',
            }
        return None

    def memory_list(self, owner, now):
        return [{"id": "m1", "value": "approved"}]

    def audit(self, *args, **kwargs):
        self.audits.append((args, kwargs))


@pytest.fixture
def bridge():
    return CognitiveBridge(FakeStore(), clock=lambda: 1767225600)


def principal(subject="operator:alice", scopes=("cognitive.read", "memory.read")):
    return SimpleNamespace(subject=subject, scopes=frozenset(scopes))


def test_descriptor_is_session_bound_and_read_only(bridge):
    result = bridge.descriptor(principal())
    assert result["node_id"] == NODE_ID
    assert result["availability"] == "SESSION_BOUND"
    assert result["authority"] == "READ_ONLY"


def test_guest_cannot_discover_cognitive_tools(bridge):
    with pytest.raises(CognitiveBridgeError, match="CAPABILITY_NOT_GRANTED"):
        bridge.tools(principal("guest:123", ()))


def test_task_read_is_owner_scoped(bridge):
    result = bridge.call(
        principal(), "iao.task.get",
        {"task_id": "11111111-1111-4111-8111-111111111111"},
    )
    assert result["state"] == "SUCCEEDED"
    with pytest.raises(CognitiveBridgeError) as error:
        bridge.call(
            principal("operator:bob"), "iao.task.get",
            {"task_id": "11111111-1111-4111-8111-111111111111"},
        )
    assert error.value.code == "NOT_FOUND"


def test_memory_read_requires_separate_scope(bridge):
    with pytest.raises(CognitiveBridgeError, match="CAPABILITY_NOT_GRANTED"):
        bridge.call(principal(scopes=("cognitive.read",)), "iao.memory.list", {})
    assert bridge.call(principal(), "iao.memory.list", {})["memories"]


def test_bridge_rejects_unknown_tools_and_extra_arguments(bridge):
    with pytest.raises(CognitiveBridgeError, match="TOOL_NOT_FOUND"):
        bridge.call(principal(), "iao.shell", {})
    with pytest.raises(CognitiveBridgeError, match="INVALID_TOOL_ARGUMENTS"):
        bridge.call(principal(), "iao.status", {"command": "id"})


def test_bridge_audits_success_without_logging_arguments(bridge):
    bridge.call(principal(), "iao.status", {})
    args, details = bridge.store.audits[-1]
    assert args[1] == "COGNITIVE_TOOL_READ"
    assert details["tool"] == "iao.status"
    assert "arguments" not in details
