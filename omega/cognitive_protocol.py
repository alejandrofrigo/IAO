"""Versioned, bounded contracts for the IAO bidirectional cognitive protocol.

The protocol transports proposals and evidence, never authority. Callers must
still authenticate the peer and pass every requested operation through IAO's
policy and device-approval gates.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from typing import Any

PROTOCOL_VERSION = "iao-cognitive/1"
MAX_DOCUMENT_BYTES = 256 * 1024
MAX_TEXT = 16_384
MAX_CONTEXT_ITEMS = 64
MAX_TAGS = 32
MAX_NESTING = 12

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_ORIGINS = {"iao", "chatgpt_bridge", "model_provider", "tool", "operator"}
_TRUST = {"untrusted", "validated", "operator_approved", "system_evidence"}
_EVENT_TYPES = {
    "task.published", "proposal.submitted", "proposal.criticized",
    "approval.granted", "approval.denied", "execution.started",
    "execution.completed", "execution.failed", "checkpoint.committed",
}


class ProtocolError(ValueError):
    """Raised when a cognitive-protocol document violates its contract."""


def _identifier(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise ProtocolError(f"INVALID_{field.upper()}")
    return value


def _text(value: Any, field: str, *, optional: bool = False) -> str:
    if optional and value is None:
        return ""
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_TEXT:
        raise ProtocolError(f"INVALID_{field.upper()}")
    return value


def _timestamp(value: Any) -> str:
    if not isinstance(value, str):
        raise ProtocolError("INVALID_TIMESTAMP")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ProtocolError("INVALID_TIMESTAMP") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ProtocolError("TIMESTAMP_MUST_INCLUDE_TIMEZONE")
    return value


def _bounded_json(value: Any, depth: int = 0) -> Any:
    if depth > MAX_NESTING:
        raise ProtocolError("DOCUMENT_NESTING_TOO_DEEP")
    if value is None or isinstance(value, (str, bool, int)):
        if isinstance(value, str) and len(value) > MAX_TEXT:
            raise ProtocolError("DOCUMENT_STRING_TOO_LARGE")
        return value
    if isinstance(value, float):
        if not (value == value and abs(value) != float("inf")):
            raise ProtocolError("NON_FINITE_NUMBER")
        return value
    if isinstance(value, list):
        if len(value) > MAX_CONTEXT_ITEMS:
            raise ProtocolError("DOCUMENT_LIST_TOO_LARGE")
        return [_bounded_json(item, depth + 1) for item in value]
    if isinstance(value, dict):
        if len(value) > MAX_CONTEXT_ITEMS:
            raise ProtocolError("DOCUMENT_OBJECT_TOO_LARGE")
        if not all(isinstance(key, str) and len(key) <= 128 for key in value):
            raise ProtocolError("INVALID_DOCUMENT_KEY")
        return {key: _bounded_json(item, depth + 1) for key, item in value.items()}
    raise ProtocolError("UNSUPPORTED_DOCUMENT_VALUE")


def canonical_bytes(document: dict[str, Any]) -> bytes:
    """Return deterministic UTF-8 bytes after enforcing the transport size cap."""
    try:
        encoded = json.dumps(
            document, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ProtocolError("DOCUMENT_NOT_CANONICAL_JSON") from exc
    if len(encoded) > MAX_DOCUMENT_BYTES:
        raise ProtocolError("DOCUMENT_TOO_LARGE")
    return encoded


def document_digest(document: dict[str, Any]) -> str:
    """SHA-256 digest for correlation/integrity; authentication is provided separately."""
    return hashlib.sha256(canonical_bytes(document)).hexdigest()


def validate_provenance(value: Any) -> dict[str, str]:
    if not isinstance(value, dict):
        raise ProtocolError("INVALID_PROVENANCE")
    origin = value.get("origin")
    trust = value.get("trust")
    if not isinstance(origin, str) or not isinstance(trust, str) or origin not in _ORIGINS or trust not in _TRUST:
        raise ProtocolError("INVALID_PROVENANCE_CLASSIFICATION")
    return {
        "origin": origin,
        "trust": trust,
        "actor_id": _identifier(value.get("actor_id"), "actor_id"),
    }


def validate_task_packet(value: Any) -> dict[str, Any]:
    """Validate a bounded objective packet published into the shared substrate."""
    if not isinstance(value, dict) or value.get("protocol") != PROTOCOL_VERSION:
        raise ProtocolError("UNSUPPORTED_PROTOCOL")
    context = value.get("context", [])
    constraints = value.get("constraints", [])
    acceptance = value.get("acceptance", [])
    if not isinstance(context, list) or len(context) > MAX_CONTEXT_ITEMS:
        raise ProtocolError("INVALID_CONTEXT")
    if not isinstance(constraints, list) or len(constraints) > MAX_CONTEXT_ITEMS:
        raise ProtocolError("INVALID_CONSTRAINTS")
    if not isinstance(acceptance, list) or not 1 <= len(acceptance) <= MAX_CONTEXT_ITEMS:
        raise ProtocolError("INVALID_ACCEPTANCE_CRITERIA")
    allowed_tools = value.get("allowed_tools", [])
    if not isinstance(allowed_tools, list) or len(allowed_tools) > MAX_CONTEXT_ITEMS:
        raise ProtocolError("INVALID_ALLOWED_TOOLS")
    packet = {
        "protocol": PROTOCOL_VERSION,
        "task_id": _identifier(value.get("task_id"), "task_id"),
        "correlation_id": _identifier(value.get("correlation_id"), "correlation_id"),
        "created_at": _timestamp(value.get("created_at")),
        "objective": _text(value.get("objective"), "objective"),
        "context": _bounded_json(context),
        "constraints": [_text(item, "constraint") for item in constraints],
        "acceptance": [_text(item, "acceptance") for item in acceptance],
        "allowed_tools": [_identifier(item, "tool") for item in allowed_tools],
        "provenance": validate_provenance(value.get("provenance")),
    }
    canonical_bytes(packet)
    return packet


def validate_proposal(value: Any) -> dict[str, Any]:
    """Validate a model/agent proposal. A proposal is always non-authoritative."""
    if not isinstance(value, dict) or value.get("protocol") != PROTOCOL_VERSION:
        raise ProtocolError("UNSUPPORTED_PROTOCOL")
    assumptions = value.get("assumptions", [])
    steps = value.get("steps")
    if not isinstance(assumptions, list) or len(assumptions) > MAX_CONTEXT_ITEMS:
        raise ProtocolError("INVALID_ASSUMPTIONS")
    if not isinstance(steps, list) or not 1 <= len(steps) <= MAX_CONTEXT_ITEMS:
        raise ProtocolError("INVALID_PROPOSAL_STEPS")
    result = {
        "protocol": PROTOCOL_VERSION,
        "proposal_id": _identifier(value.get("proposal_id"), "proposal_id"),
        "task_id": _identifier(value.get("task_id"), "task_id"),
        "correlation_id": _identifier(value.get("correlation_id"), "correlation_id"),
        "created_at": _timestamp(value.get("created_at")),
        "engine": _identifier(value.get("engine"), "engine"),
        "summary": _text(value.get("summary"), "summary"),
        "assumptions": [_text(item, "assumption") for item in assumptions],
        "steps": [_text(item, "step") for item in steps],
        "uncertainties": _bounded_json(value.get("uncertainties", [])),
        "expected_evidence": _bounded_json(value.get("expected_evidence", [])),
        "provenance": validate_provenance(value.get("provenance")),
        "authority": "proposal_only",
    }
    canonical_bytes(result)
    return result


def validate_event(value: Any) -> dict[str, Any]:
    """Validate an event envelope; this does not verify its signature."""
    if not isinstance(value, dict) or value.get("protocol") != PROTOCOL_VERSION:
        raise ProtocolError("UNSUPPORTED_PROTOCOL")
    event_type = value.get("event_type")
    if not isinstance(event_type, str) or event_type not in _EVENT_TYPES:
        raise ProtocolError("UNKNOWN_EVENT_TYPE")
    payload = _bounded_json(value.get("payload"))
    if not isinstance(payload, dict):
        raise ProtocolError("INVALID_EVENT_PAYLOAD")
    event = {
        "protocol": PROTOCOL_VERSION,
        "event_id": _identifier(value.get("event_id"), "event_id"),
        "correlation_id": _identifier(value.get("correlation_id"), "correlation_id"),
        "sequence": value.get("sequence"),
        "occurred_at": _timestamp(value.get("occurred_at")),
        "event_type": event_type,
        "provenance": validate_provenance(value.get("provenance")),
        "payload": payload,
    }
    if isinstance(event["sequence"], bool) or not isinstance(event["sequence"], int) or event["sequence"] < 0:
        raise ProtocolError("INVALID_EVENT_SEQUENCE")
    canonical_bytes(event)
    return event


def validate_execution_receipt(value: Any) -> dict[str, Any]:
    """Validate an executor receipt; callers must independently verify its evidence."""
    if not isinstance(value, dict) or value.get("protocol") != PROTOCOL_VERSION:
        raise ProtocolError("UNSUPPORTED_PROTOCOL")
    outcome = value.get("outcome")
    if not isinstance(outcome, str) or outcome not in {"succeeded", "failed", "blocked"}:
        raise ProtocolError("INVALID_EXECUTION_OUTCOME")
    evidence = _bounded_json(value.get("evidence", []))
    if not isinstance(evidence, list) or len(evidence) > MAX_CONTEXT_ITEMS:
        raise ProtocolError("INVALID_EXECUTION_EVIDENCE")
    receipt = {
        "protocol": PROTOCOL_VERSION,
        "receipt_id": _identifier(value.get("receipt_id"), "receipt_id"),
        "task_id": _identifier(value.get("task_id"), "task_id"),
        "correlation_id": _identifier(value.get("correlation_id"), "correlation_id"),
        "occurred_at": _timestamp(value.get("occurred_at")),
        "executor_id": _identifier(value.get("executor_id"), "executor_id"),
        "outcome": outcome,
        "evidence": evidence,
        "provenance": validate_provenance(value.get("provenance")),
    }
    canonical_bytes(receipt)
    return receipt
