"""Safe wire-protocol fingerprinting for adaptive peer interoperability.

This module identifies observable wire formats/protocols, not the programming
language used to implement a remote node. It never executes peer-supplied code,
guesses field semantics, or grants federation membership/capabilities.
"""
from __future__ import annotations

import json
import re
from typing import Any

MAX_PROBE_BYTES = 64 * 1024
_HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
_HTTP_LINE = re.compile(rb"^([A-Z]+) ([^\\s]{1,2048}) HTTP/1\\.[01]$")
_CONTENT_TYPE = re.compile(r"^[^;\\s]+/[^;\\s]+")
_SAFE_PROTOCOL = re.compile(r"^[A-Za-z0-9._/+:-]{1,128}$")


def _json_kind(value: Any) -> str:
    if isinstance(value, dict):
        if value.get("jsonrpc") == "2.0" and isinstance(value.get("method"), str):
            return "jsonrpc2"
        if value.get("protocol") == "iao.json.v1" and isinstance(value.get("type"), str):
            return "iao.json.v1"
        return "application-json"
    if isinstance(value, list):
        return "application-json"
    return "application-json"


def detect_peer_wire_profile(
    probe: bytes,
    *,
    content_type: str | None = None,
    alpn_protocol: str | None = None,
    negotiated_protocols: list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Fingerprint a bounded sample using transport facts and wire syntax.

    Negotiated protocol IDs/ALPN are observations from the transport stack.
    A textual banner or payload can only produce a format hint, never identity.
    """
    if not isinstance(probe, bytes) or len(probe) > MAX_PROBE_BYTES:
        raise ValueError("PEER_PROFILE_PROBE_INVALID")
    if content_type is not None and (
        not isinstance(content_type, str) or len(content_type) > 256
    ):
        raise ValueError("PEER_PROFILE_CONTENT_TYPE_INVALID")
    if alpn_protocol is not None and (
        not isinstance(alpn_protocol, str) or not _SAFE_PROTOCOL.fullmatch(alpn_protocol)
    ):
        raise ValueError("PEER_PROFILE_ALPN_INVALID")
    if negotiated_protocols is None:
        negotiated_protocols = []
    if (not isinstance(negotiated_protocols, (list, tuple))
            or len(negotiated_protocols) > 64
            or any(not isinstance(x, str) or not _SAFE_PROTOCOL.fullmatch(x)
                   for x in negotiated_protocols)):
        raise ValueError("PEER_PROFILE_PROTOCOL_LIST_INVALID")

    protocols = sorted(set(negotiated_protocols))
    transport = "unknown"
    if alpn_protocol:
        transport = "tls-alpn"
    elif protocols:
        transport = "libp2p-multistream"

    detected = []
    if alpn_protocol:
        detected.append({"kind": "alpn", "value": alpn_protocol, "confidence": "negotiated"})
    detected.extend(
        {"kind": "negotiated_protocol", "value": item, "confidence": "negotiated"}
        for item in protocols
    )

    media_type = None
    if content_type:
        media_type = content_type.split(";", 1)[0].strip().lower()
        if not _CONTENT_TYPE.match(media_type):
            raise ValueError("PEER_PROFILE_CONTENT_TYPE_INVALID")

    http_match = _HTTP_LINE.match(probe.split(b"\\r\\n", 1)[0]) if probe else None
    http_message = None
    if http_match and http_match.group(1).decode("ascii") in _HTTP_METHODS:
        http_message = {
            "method": http_match.group(1).decode("ascii"),
            "target": http_match.group(2).decode("ascii", errors="replace"),
        }
        transport = "http"
        detected.append({"kind": "wire_protocol", "value": "http/1.x", "confidence": "syntax"})
        if media_type:
            detected.append({"kind": "media_type", "value": media_type, "confidence": "header"})

    format_id = None
    json_value = None
    if media_type in {"application/json", "application/json-rpc"} or (
        probe.lstrip().startswith((b"{", b"["))
    ):
        try:
            candidate = json.loads(probe.decode("utf-8"))
            json_value = candidate
            format_id = _json_kind(candidate)
        except (UnicodeDecodeError, json.JSONDecodeError):
            if media_type in {"application/json", "application/json-rpc"}:
                format_id = "invalid-json"
    elif media_type in {"application/xml", "text/xml"} or probe.lstrip().startswith(b"<"):
        format_id = "xml"
    elif media_type in {"application/cbor"}:
        format_id = "cbor"
    elif media_type in {"application/protobuf", "application/x-protobuf"}:
        format_id = "protobuf"
    elif media_type and media_type.startswith("text/"):
        format_id = "text"
    elif probe:
        try:
            probe.decode("utf-8")
            format_id = "utf8-text"
        except UnicodeDecodeError:
            format_id = "opaque-binary"

    if format_id:
        detected.append({"kind": "wire_format", "value": format_id,
                         "confidence": "header" if media_type else "syntax"})
    if http_message and media_type in {"application/json", "application/json-rpc"}:
        transport = "http"
    return {
        "schema": "IAOGPT_PEER_WIRE_PROFILE_V1",
        "transport": transport,
        "alpn": alpn_protocol,
        "negotiated_protocols": protocols,
        "media_type": media_type,
        "wire_format": format_id,
        "http": http_message,
        "jsonrpc_method": (
            json_value.get("method")
            if isinstance(json_value, dict) and format_id == "jsonrpc2" else None
        ),
        "observations": detected,
        "programming_language": {
            "value": None,
            "status": "NOT_INFERABLE_FROM_WIRE_PROTOCOL",
        },
        "membership_granted": False,
        "capabilities_granted": [],
        "remote_code_executed": False,
    }


def build_adaptive_bridge_plan(
    profile: dict[str, Any],
    *,
    peer_message_type: str,
    iaogpt_capability: str,
    field_map: dict[str, str],
    required_peer_fields: list[str] | None = None,
    allowed_peer_fields: list[str] | None = None,
) -> dict[str, Any]:
    """Create a bridge only for a recognized supported format and explicit map."""
    if not isinstance(profile, dict) or profile.get("schema") != "IAOGPT_PEER_WIRE_PROFILE_V1":
        raise ValueError("PEER_PROFILE_INVALID")
    wire_format = profile.get("wire_format")
    if wire_format not in {"jsonrpc2", "iao.json.v1"}:
        raise ValueError("PEER_PROFILE_NO_SUPPORTED_ADAPTER")
    from omega.peer_protocol_bridge import create_bridge_plan

    return create_bridge_plan(
        peer_protocol=wire_format,
        peer_message_type=peer_message_type,
        iaogpt_capability=iaogpt_capability,
        field_map=field_map,
        required_peer_fields=required_peer_fields,
        allowed_peer_fields=allowed_peer_fields,
    )
