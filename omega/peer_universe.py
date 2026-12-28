"""Universal, fail-closed candidate classification for IAOGPT peers.

This module classifies declared device/runtime metadata and evaluates evidence
levels. It does not scan hardware, probe arbitrary addresses, infer consent,
execute remote code, or admit peers from discovery alone.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

SCHEMA = "IAOGPT_UNIVERSAL_PEER_CANDIDATE_V1"

DEVICE_CLASSES = frozenset({
    "automotive", "embedded", "iot", "industrial", "mobile", "desktop",
    "server", "browser", "network", "wearable", "appliance", "unknown",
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
    "tv": "appliance",
}


def _token(value: Any, allowed: frozenset[str], default: str) -> str:
    if not isinstance(value, str):
        return default
    normalized = value.strip().lower().replace(" ", "-")
    return normalized if normalized in allowed else default


def normalize_candidate(metadata: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize untrusted, declared metadata without upgrading trust status."""
    raw_class = metadata.get("device_class", "unknown")
    if isinstance(raw_class, str):
        raw_class = raw_class.strip().lower().replace(" ", "-")
        raw_class = _CLASS_ALIASES.get(raw_class, raw_class)
    else:
        raw_class = "unknown"
    device_class = _token(raw_class, DEVICE_CLASSES, "unknown")

    raw_transports = metadata.get("transports", [])
    transports: list[str] = []
    if isinstance(raw_transports, (list, tuple)):
        for item in raw_transports[:16]:
            transport = _token(item, TRANSPORTS, "")
            if transport and transport not in transports:
                transports.append(transport)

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
        "discovery_status": "CANDIDATE",
        "accreditation_level": "DISCOVERED",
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

    The caller must populate evidence only from local cryptographic and runtime
    verifiers. Remote self-assertions and candidate metadata are not evidence.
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
