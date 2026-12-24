"""Translate allowlisted peer wire formats into IAOGPT application envelopes.

This bridge executes locally in IAOGPT. It never requires the remote peer to
install IAOGPT and never executes code supplied by that peer.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

MAX_MESSAGE_BYTES = 256 * 1024
MAX_FIELDS = 128
_NAME = re.compile(r"^[a-z][a-z0-9_.-]{1,95}$")
_FORMATS = {"iao.json.v1", "jsonrpc2", "http.json.v1"}


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def create_bridge_plan(
    *,
    peer_protocol: str,
    peer_message_type: str,
    iaogpt_capability: str,
    field_map: dict[str, str],
    required_peer_fields: list[str] | None = None,
    allowed_peer_fields: list[str] | None = None,
) -> dict[str, Any]:
    """Build a bounded declarative mapping from a known peer message to IAO."""
    if not isinstance(peer_protocol, str) or peer_protocol not in _FORMATS:
        raise ValueError("PEER_BRIDGE_PROTOCOL_UNSUPPORTED")
    for value, error in (
        (peer_message_type, "PEER_BRIDGE_MESSAGE_TYPE_INVALID"),
        (iaogpt_capability, "PEER_BRIDGE_CAPABILITY_INVALID"),
    ):
        if not isinstance(value, str) or not _NAME.fullmatch(value):
            raise ValueError(error)
    if not isinstance(field_map, dict) or not 1 <= len(field_map) <= MAX_FIELDS:
        raise ValueError("PEER_BRIDGE_FIELD_MAP_INVALID")
    normalized = {}
    for source, target in field_map.items():
        if (not isinstance(source, str) or not _NAME.fullmatch(source)
                or not isinstance(target, str) or not _NAME.fullmatch(target)):
            raise ValueError("PEER_BRIDGE_FIELD_MAP_INVALID")
        normalized[source] = target
    required = required_peer_fields or []
    allowed = allowed_peer_fields if allowed_peer_fields is not None else list(field_map)
    for fields in (required, allowed):
        if (not isinstance(fields, list) or len(fields) > MAX_FIELDS
                or any(not isinstance(item, str) or not _NAME.fullmatch(item)
                       for item in fields)):
            raise ValueError("PEER_BRIDGE_FIELD_POLICY_INVALID")
    if not set(required).issubset(normalized):
        raise ValueError("PEER_BRIDGE_REQUIRED_FIELD_UNMAPPED")
    if not set(normalized).issubset(allowed):
        raise ValueError("PEER_BRIDGE_MAPPING_EXCEEDS_ALLOWLIST")
    plan = {
        "schema": "IAOGPT_PEER_BRIDGE_PLAN_V1",
        "peer_protocol": peer_protocol,
        "peer_message_type": peer_message_type,
        "iaogpt_capability": iaogpt_capability,
        "field_map": dict(sorted(normalized.items())),
        "required_peer_fields": sorted(set(required)),
        "allowed_peer_fields": sorted(set(allowed)),
    }
    plan["plan_digest"] = hashlib.sha256(_canonical(plan)).hexdigest()
    return plan


def translate_peer_message(plan: Any, message: Any) -> dict[str, Any]:
    """Translate a peer JSON message into an IAOGPT envelope using a fixed map."""
    if not isinstance(plan, dict) or plan.get("schema") != "IAOGPT_PEER_BRIDGE_PLAN_V1":
        raise ValueError("PEER_BRIDGE_PLAN_INVALID")
    body = {key: value for key, value in plan.items() if key != "plan_digest"}
    if hashlib.sha256(_canonical(body)).hexdigest() != plan.get("plan_digest"):
        raise ValueError("PEER_BRIDGE_PLAN_TAMPERED")
    if not isinstance(message, dict):
        raise ValueError("PEER_BRIDGE_MESSAGE_INVALID")
    try:
        if len(_canonical(message)) > MAX_MESSAGE_BYTES:
            raise ValueError("PEER_BRIDGE_MESSAGE_INVALID")
    except (TypeError, ValueError) as exc:
        if str(exc) == "PEER_BRIDGE_MESSAGE_INVALID":
            raise
        raise ValueError("PEER_BRIDGE_MESSAGE_INVALID") from exc

    if plan["peer_protocol"] == "jsonrpc2":
        # Parse the actual JSON-RPC 2.0 wire shape, not an IAOGPT-like
        # {protocol,type,payload} wrapper mislabeled as JSON-RPC.
        if (set(message) - {"jsonrpc", "method", "params", "id"}
                or message.get("jsonrpc") != "2.0"):
            raise ValueError("PEER_BRIDGE_JSONRPC_INVALID")
        if message.get("method") != plan["peer_message_type"]:
            raise ValueError("PEER_BRIDGE_MESSAGE_TYPE_MISMATCH")
        request_id = message.get("id")
        if ("id" in message and request_id is not None
                and (isinstance(request_id, bool)
                     or not isinstance(request_id, (str, int, float)))):
            raise ValueError("PEER_BRIDGE_JSONRPC_ID_INVALID")
        payload = message.get("params")
    else:
        if message.get("protocol") != plan["peer_protocol"]:
            raise ValueError("PEER_BRIDGE_PROTOCOL_MISMATCH")
        if message.get("type") != plan["peer_message_type"]:
            raise ValueError("PEER_BRIDGE_MESSAGE_TYPE_MISMATCH")
        payload = message.get("payload")
    if not isinstance(payload, dict) or len(payload) > MAX_FIELDS:
        raise ValueError("PEER_BRIDGE_PAYLOAD_INVALID")
    allowed = set(plan["allowed_peer_fields"])
    required = set(plan["required_peer_fields"])
    mapping = plan["field_map"]
    if set(payload) - allowed:
        raise ValueError("PEER_BRIDGE_UNKNOWN_FIELDS")
    if not required.issubset(payload):
        raise ValueError("PEER_BRIDGE_REQUIRED_FIELDS_MISSING")
    translated = {}
    for source, value in payload.items():
        if source not in mapping:
            raise ValueError("PEER_BRIDGE_FIELD_UNMAPPED")
        target = mapping[source]
        if target in translated:
            raise ValueError("PEER_BRIDGE_TARGET_FIELD_COLLISION")
        translated[target] = value
    return {
        "type": "sovereign.application.message",
        "capability": plan["iaogpt_capability"],
        "payload": translated,
        "bridge_plan_digest": plan["plan_digest"],
        "source_protocol": plan["peer_protocol"],
        "source_message_type": plan["peer_message_type"],
    }



def dispatch_bridged_peer_message(
    plan: Any,
    message: Any,
    *,
    peer_id: str,
    peer_public_key: bytes,
    ledger: Any,
    local_handlers: dict[str, Any],
) -> dict[str, Any]:
    """Run a translated message only through an admitted peer and local handler."""
    translated = translate_peer_message(plan, message)
    capability = translated["capability"]
    ledger.require_admitted(
        peer_id, capability, expected_public_key=peer_public_key.hex(),
    )
    handler = local_handlers.get(capability) if isinstance(local_handlers, dict) else None
    if not callable(handler):
        raise ValueError("PEER_BRIDGE_LOCAL_HANDLER_UNAVAILABLE")
    result = handler(translated["payload"])
    return {
        "status": "BRIDGED_MESSAGE_EXECUTED",
        "peer_id": peer_id,
        "capability": capability,
        "bridge_plan_digest": translated["bridge_plan_digest"],
        "result": result,
        "remote_code_executed": False,
    }
