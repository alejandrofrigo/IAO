"""Evidence-based, progressive accreditation for external federation peers.

Accreditation records what was actually verified. Discovery, transport identity,
protocol interoperability, bilateral membership, messaging, replication and
recovery are distinct levels. This policy evaluator consumes verifier-produced
facts; it does not itself verify signatures or network activity.
"""
from __future__ import annotations

from typing import Any

LEVELS = (
    "UNSEEN",
    "DISCOVERED",
    "REACHABLE",
    "TRANSPORT_AUTHENTICATED",
    "PROTOCOL_NEGOTIATED",
    "BASIC_MEMBER",
    "SIGNED_MESSAGE_VERIFIED",
    "DURABLE_REPLICA_VERIFIED",
    "SOURCE_LOSS_RECOVERY_VERIFIED",
)

_CHECKS = {
    "discovered": "DISCOVERED",
    "reachable": "REACHABLE",
    "transport_authenticated": "TRANSPORT_AUTHENTICATED",
    "identity_key_binding_verified": "TRANSPORT_AUTHENTICATED",
    "protocol_negotiated": "PROTOCOL_NEGOTIATED",
    "bilateral_consent_signed": "BASIC_MEMBER",
    "nonce_challenge_verified": "BASIC_MEMBER",
    "membership_lease_persisted": "BASIC_MEMBER",
    "signed_application_message_verified": "SIGNED_MESSAGE_VERIFIED",
    "durable_replica_receipt_verified": "DURABLE_REPLICA_VERIFIED",
    "source_loss_recovery_verified": "SOURCE_LOSS_RECOVERY_VERIFIED",
}


def evaluate_peer_accreditation(
    evidence: Any,
    *,
    locally_allowed_capabilities: tuple[str, ...] | list[str] = (),
) -> dict[str, Any]:
    """Return the highest contiguous level supported by verified evidence.

    Capability grants are a separate three-way intersection: remote signed
    offer, local signed offer, and local allowlist. No level implies a grant.
    """
    if not isinstance(evidence, dict):
        raise ValueError("PEER_ACCREDITATION_EVIDENCE_INVALID")
    for key in _CHECKS:
        if key in evidence and not isinstance(evidence[key], bool):
            raise ValueError("PEER_ACCREDITATION_FLAG_INVALID")
    level_index = 0
    achieved = []
    missing = []
    for key, level in _CHECKS.items():
        required_index = LEVELS.index(level)
        if evidence.get(key) is True:
            achieved.append(key)
        else:
            missing.append(key)
        if evidence.get(key) is not True:
            # A later fact cannot leapfrog a missing prerequisite.
            break
        level_index = max(level_index, required_index)

    # Multiple checks can map to one level; all checks for that level are
    # prerequisites. Compute each level explicitly to avoid order ambiguity.
    requirements = {
        "DISCOVERED": ("discovered",),
        "REACHABLE": ("discovered", "reachable"),
        "TRANSPORT_AUTHENTICATED": (
            "discovered", "reachable", "transport_authenticated",
            "identity_key_binding_verified",
        ),
        "PROTOCOL_NEGOTIATED": (
            "discovered", "reachable", "transport_authenticated",
            "identity_key_binding_verified", "protocol_negotiated",
        ),
        "BASIC_MEMBER": (
            "discovered", "reachable", "transport_authenticated",
            "identity_key_binding_verified", "protocol_negotiated",
            "bilateral_consent_signed", "nonce_challenge_verified",
            "membership_lease_persisted",
        ),
        "SIGNED_MESSAGE_VERIFIED": (
            "discovered", "reachable", "transport_authenticated",
            "identity_key_binding_verified", "protocol_negotiated",
            "bilateral_consent_signed", "nonce_challenge_verified",
            "membership_lease_persisted", "signed_application_message_verified",
        ),
        "DURABLE_REPLICA_VERIFIED": (
            "discovered", "reachable", "transport_authenticated",
            "identity_key_binding_verified", "protocol_negotiated",
            "bilateral_consent_signed", "nonce_challenge_verified",
            "membership_lease_persisted", "signed_application_message_verified",
            "durable_replica_receipt_verified",
        ),
        "SOURCE_LOSS_RECOVERY_VERIFIED": tuple(_CHECKS),
    }
    level = "UNSEEN"
    for candidate in LEVELS[1:]:
        if all(evidence.get(key) is True for key in requirements[candidate]):
            level = candidate
        else:
            break

    allowed = set(locally_allowed_capabilities)
    remote = evidence.get("remote_signed_capabilities", [])
    local = evidence.get("local_signed_capabilities", [])
    if not isinstance(remote, list) or not isinstance(local, list):
        raise ValueError("PEER_ACCREDITATION_CAPABILITIES_INVALID")
    if any(not isinstance(x, str) or not x or len(x) > 128 for x in remote + local):
        raise ValueError("PEER_ACCREDITATION_CAPABILITIES_INVALID")
    grants = sorted(set(remote) & set(local) & allowed) if level in LEVELS[5:] else []
    return {
        "schema": "IAOGPT_PEER_ACCREDITATION_V1",
        "level": level,
        "level_index": LEVELS.index(level),
        "member": level in LEVELS[5:],
        "verified_facts": sorted(key for key in _CHECKS if evidence.get(key) is True),
        "next_requirements": [
            key for key, required_level in _CHECKS.items()
            if LEVELS.index(required_level) == min(LEVELS.index(level) + 1, len(LEVELS) - 1)
            and evidence.get(key) is not True
        ],
        "granted_capabilities": grants,
        "capabilities_are_separate_from_membership": True,
        "remote_code_executed": False,
    }
