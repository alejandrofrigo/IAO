"""Contract and adversarial tests for the IAO cognitive protocol."""
import copy

import pytest

from omega.cognitive_protocol import (
    PROTOCOL_VERSION,
    ProtocolError,
    document_digest,
    validate_event,
    validate_execution_receipt,
    validate_proposal,
    validate_task_packet,
)


def provenance(origin="chatgpt_bridge", trust="untrusted"):
    return {"origin": origin, "trust": trust, "actor_id": "chat-session-1"}


def task_packet():
    return {
        "protocol": PROTOCOL_VERSION,
        "task_id": "task-001",
        "correlation_id": "corr-001",
        "created_at": "2026-11-28T10:00:00Z",
        "objective": "Evaluate the worker recovery path",
        "context": [{"source": "health-check", "status": "degraded"}],
        "constraints": ["Do not mutate production state"],
        "acceptance": ["Worker restart is observable", "Audit evidence is retained"],
        "allowed_tools": ["status.read", "audit.read"],
        "provenance": provenance(),
    }


def test_task_packet_is_normalized_and_bounded():
    result = validate_task_packet(task_packet())
    assert result["task_id"] == "task-001"
    assert result["provenance"]["trust"] == "untrusted"
    assert result["allowed_tools"] == ["status.read", "audit.read"]


def test_task_packet_rejects_missing_acceptance_criteria():
    packet = task_packet()
    packet["acceptance"] = []
    with pytest.raises(ProtocolError, match="INVALID_ACCEPTANCE_CRITERIA"):
        validate_task_packet(packet)


def test_task_packet_rejects_timezone_free_timestamps():
    packet = task_packet()
    packet["created_at"] = "2026-11-28T10:00:00"
    with pytest.raises(ProtocolError, match="TIMEZONE"):
        validate_task_packet(packet)


def test_task_packet_rejects_unknown_provenance_and_unbounded_context():
    packet = task_packet()
    packet["provenance"]["origin"] = "root"
    with pytest.raises(ProtocolError, match="PROVENANCE"):
        validate_task_packet(packet)
    packet = task_packet()
    packet["context"] = [{}] * 65
    with pytest.raises(ProtocolError, match="INVALID_CONTEXT"):
        validate_task_packet(packet)


def test_proposal_is_explicitly_non_authoritative():
    proposal = validate_proposal({
        "protocol": PROTOCOL_VERSION,
        "proposal_id": "proposal-1",
        "task_id": "task-001",
        "correlation_id": "corr-001",
        "created_at": "2026-11-28T10:00:00+00:00",
        "engine": "chatgpt",
        "summary": "Inspect worker liveness before restarting it",
        "assumptions": ["The worker is expected to be supervised"],
        "steps": ["Read status", "Compare heartbeat", "Report result"],
        "uncertainties": ["Host availability is not verified"],
        "expected_evidence": ["Worker PID", "Heartbeat timestamp"],
        "provenance": provenance(),
    })
    assert proposal["authority"] == "proposal_only"


def test_proposal_rejects_empty_steps():
    proposal = {
        "protocol": PROTOCOL_VERSION,
        "proposal_id": "proposal-1",
        "task_id": "task-001",
        "correlation_id": "corr-001",
        "created_at": "2026-11-28T10:00:00Z",
        "engine": "iao",
        "summary": "No operation",
        "steps": [],
        "provenance": provenance("iao", "validated"),
    }
    with pytest.raises(ProtocolError, match="INVALID_PROPOSAL_STEPS"):
        validate_proposal(proposal)


def test_event_rejects_boolean_sequence_and_unknown_event():
    event = {
        "protocol": PROTOCOL_VERSION,
        "event_id": "event-1",
        "correlation_id": "corr-001",
        "sequence": True,
        "occurred_at": "2026-11-28T10:00:00Z",
        "event_type": "task.published",
        "provenance": provenance("iao", "system_evidence"),
        "payload": {"task_id": "task-001"},
    }
    with pytest.raises(ProtocolError, match="INVALID_EVENT_SEQUENCE"):
        validate_event(event)
    event["sequence"] = 1
    event["event_type"] = "admin.grant"
    with pytest.raises(ProtocolError, match="UNKNOWN_EVENT_TYPE"):
        validate_event(event)


def test_execution_receipt_is_evidence_not_authority():
    receipt = validate_execution_receipt({
        "protocol": PROTOCOL_VERSION,
        "receipt_id": "receipt-1",
        "task_id": "task-001",
        "correlation_id": "corr-001",
        "occurred_at": "2026-11-28T10:00:00Z",
        "executor_id": "iao-sandbox",
        "outcome": "succeeded",
        "evidence": [{"kind": "test", "result": "passed"}],
        "provenance": provenance("tool", "system_evidence"),
    })
    assert receipt["outcome"] == "succeeded"
    assert "authority" not in receipt


def test_canonical_digest_is_order_independent_and_changes_with_content():
    first = {"b": 2, "a": {"y": 1, "x": 0}}
    reordered = {"a": {"x": 0, "y": 1}, "b": 2}
    changed = {"a": {"x": 9, "y": 1}, "b": 2}
    assert document_digest(first) == document_digest(reordered)
    assert document_digest(first) != document_digest(changed)


def test_protocol_documents_reject_nan_and_oversized_payloads():
    packet = task_packet()
    packet["context"] = [{"value": float("nan")}]
    with pytest.raises(ProtocolError, match="NON_FINITE"):
        validate_task_packet(packet)
    packet = task_packet()
    packet["objective"] = "x" * 16_385
    with pytest.raises(ProtocolError, match="INVALID_OBJECTIVE"):
        validate_task_packet(packet)


def test_validation_does_not_mutate_caller_document():
    packet = task_packet()
    original = copy.deepcopy(packet)
    validate_task_packet(packet)
    assert packet == original


def test_unhashable_enum_values_are_rejected_as_protocol_errors():
    event = {
        "protocol": PROTOCOL_VERSION,
        "event_id": "event-1",
        "correlation_id": "corr-001",
        "sequence": 1,
        "occurred_at": "2026-11-28T10:00:00Z",
        "event_type": [],
        "provenance": provenance("iao", "system_evidence"),
        "payload": {},
    }
    with pytest.raises(ProtocolError, match="UNKNOWN_EVENT_TYPE"):
        validate_event(event)
    packet = task_packet()
    packet["provenance"]["origin"] = []
    with pytest.raises(ProtocolError, match="PROVENANCE"):
        validate_task_packet(packet)


def test_receipt_rejects_unrecognized_outcome_without_exception_leak():
    receipt = {
        "protocol": PROTOCOL_VERSION,
        "receipt_id": "receipt-1",
        "task_id": "task-001",
        "correlation_id": "corr-001",
        "occurred_at": "2026-11-28T10:00:00Z",
        "executor_id": "iao-sandbox",
        "outcome": [],
        "evidence": [],
        "provenance": provenance("tool", "system_evidence"),
    }
    with pytest.raises(ProtocolError, match="INVALID_EXECUTION_OUTCOME"):
        validate_execution_receipt(receipt)
