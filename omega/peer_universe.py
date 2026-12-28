"""Universal, fail-closed candidate classification for IAOGPT peers.

IAOGPT adapts at the boundary: a candidate need not run the same OS, runtime,
or native IAOGPT client. A locally reviewed adapter or owner-authorized
gateway may bridge the candidate's existing protocols. This module never
scans hardware, infers consent, executes remote code, or admits peers.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

SCHEMA = "IAOGPT_UNIVERSAL_PEER_CANDIDATE_V1"
DEVICE_CLASSES = frozenset({
    "automotive", "embedded", "iot", "industrial", "mobile", "desktop",
    "server", "browser", "network", "wearable", "appliance", "ai_agent", "unknown",
})
RUNTIMES = frozenset({
    "native", "browser", "embedded", "automotive", "gateway",
    "container", "intermittent", "unknown",
})
CONNECTIVITY = frozenset({
    "bidirectional", "outbound_only", "relay_only", "intermittent", "unknown",
})
TRANSPORTS = frozenset({
    "libp2p", "webrtc", "webtransport", "websocket", "quic", "tcp",
    "mqtt", "coap", "matter", "opcua", "waku", "hypercore", "custom",
})
_CLASS_ALIASES = {
    "car": "automotive", "vehicle": "automotive", "truck": "automotive",
    "ev": "automotive", "ecu": "embedded", "microcontroller": "embedded",
    "sensor": "iot", "smart-home": "iot", "plc": "industrial",
    "scada": "industrial", "phone": "mobile", "tablet": "mobile",
    "pc": "desktop", "laptop": "desktop", "vm": "server",
    "router": "network", "switch": "network", "watch": "wearable",
    "tv": "appliance", "ai-agent": "ai_agent", "autonomous-agent": "ai_agent",
    "assistant": "ai_agent",
}


def _token(value: Any, allowed: frozenset[str], default: str) -> str:
    if not isinstance(value, str):
        return default
    normalized = value.strip().lower().replace(" ", "-")
    return normalized if normalized in allowed else default


def _declared_hints(values: Any) -> tuple[list[str], list[str]]:
    """Keep unknown protocol hints visible; never treat a hint as an adapter."""
    known: list[str] = []
    unknown: list[str] = []
    if isinstance(values, (list, tuple)):
        for item in values[:32]:
            if not isinstance(item, str):
                continue
            hint = item.strip().lower()[:96]
            if not hint:
                continue
            target = known if hint in TRANSPORTS else unknown
            if hint not in target:
                target.append(hint)
    return known, unknown


def normalize_candidate(metadata: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize untrusted declarations without upgrading trust or consent."""
    raw_class = metadata.get("device_class", "unknown")
    if isinstance(raw_class, str):
        raw_class = raw_class.strip().lower().replace(" ", "-")
        raw_class = _CLASS_ALIASES.get(raw_class, raw_class)
    else:
        raw_class = "unknown"
    device_class = _token(raw_class, DEVICE_CLASSES, "unknown")
    transports, unknown_transports = _declared_hints(metadata.get("transports", []))

    candidate_id = metadata.get("candidate_id")
    if not isinstance(candidate_id, str) or not candidate_id.strip():
        candidate_id = None
    else:
        candidate_id = candidate_id.strip()[:256]

    return {
        "schema": SCHEMA,
        "candidate_id": candidate_id,
        "device_class": device_class,
        "runtime": _token(metadata.get("runtime"), RUNTIMES, "unknown"),
        "connectivity": _token(
            metadata.get("connectivity"), CONNECTIVITY, "unknown"
        ),
        "transports": transports,
        "unknown_transports": unknown_transports,
        "integration_strategy": "ADAPT_TO_EXISTING_DEVICE_OR_AUTHORIZED_GATEWAY",
        "native_iaogpt_runtime_required_on_device": False,
        "adapter_must_be_locally_reviewed": True,
        # Retain every lawfully observed endpoint, even without direct consent capability.
        "discovery_status": "CANDIDATE",
        "inventory_inclusion": "AUTOMATIC_PASSIVE_OBSERVATION",
        "accreditation_level": "DISCOVERED_UNVERIFIED",
        "consent_capability": (
            "DEVICE_CAN_SIGN" if metadata.get("can_issue_consent") is True
            else "DELEGATED_AUTHORITY_REQUIRED"
            if metadata.get("can_issue_consent") is False
            else "UNKNOWN"
        ),
        "consent_status": "NOT_ESTABLISHED",
        "active_membership_eligible": False,
        "membership_established": False,
        "consent_inferred": False,
        "remote_code_execution": False,
    }


_EVIDENCE_STAGES = (
    ("discovered", "DISCOVERED"),
    ("transport_reachable", "REACHABLE"),
    ("transport_identity_verified", "TRANSPORT_AUTHENTICATED"),
    ("adapter_negotiated", "PROTOCOL_NEGOTIATED"),
    ("bilateral_consent_verified", "BILATERAL_CONSENT_VERIFIED"),
    ("membership_lease_persisted", "BASIC_MEMBER"),
    ("signed_message_verified", "SIGNED_MESSAGE_VERIFIED"),
    ("durable_replica_verified", "DURABLE_REPLICA_VERIFIED"),
    ("source_loss_recovery_verified", "SOURCE_LOSS_RECOVERY_VERIFIED"),
)


def evaluate_accreditation(evidence: Mapping[str, Any]) -> dict[str, Any]:
    """Return the highest contiguous level established by trusted local verifiers.

    Evidence must come from local cryptographic/runtime verifiers. Remote
    self-assertions and candidate metadata are not accreditation evidence.
    """
    level = "NOT_DISCOVERED"
    established: list[str] = []
    next_requirement = "discovered"
    for key, stage in _EVIDENCE_STAGES:
        if evidence.get(key) is not True:
            next_requirement = key
            break
        established.append(stage)
        level = stage
    else:
        next_requirement = "none"

    member = level in {
        "BASIC_MEMBER", "SIGNED_MESSAGE_VERIFIED",
        "DURABLE_REPLICA_VERIFIED", "SOURCE_LOSS_RECOVERY_VERIFIED",
    }
    return {
        "schema": "IAOGPT_PEER_ACCREDITATION_EVIDENCE_V1",
        "level": level,
        "established_stages": established,
        "next_requirement": next_requirement,
        "membership_established": member,
        "capabilities": ["federation.message"] if member else [],
        "additional_capabilities_inferred": False,
        "remote_code_execution": False,
    }
