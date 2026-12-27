"""Evidence-based, progressive accreditation for external federation peers.

Accreditation records independently verified facts. Discovery, reachability,
transport identity, optional protocol interoperability, bilateral membership,
messaging, replication and recovery are distinct facts. Protocol negotiation is
an optional interoperability facet, not a prerequisite for BASIC membership.
This evaluator consumes verifier-produced facts; it does not verify them.
"""
from __future__ import annotations

from typing import Any

LEVELS = (
    "UNSEEN",
    "DISCOVERED",
    "REACHABLE",
    "TRANSPORT_AUTHENTICATED",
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
    "bilateral_consent_signed": "BASIC_MEMBER",
    "nonce_challenge_verified": "BASIC_MEMBER",
    "membership_lease_persisted": "BASIC_MEMBER",
    "signed_application_message_verified": "SIGNED_MESSAGE_VERIFIED",
    "durable_replica_receipt_verified": "DURABLE_REPLICA_VERIFIED",
    "source_loss_recovery_verified": "SOURCE_LOSS_RECOVERY_VERIFIED",
}

_REQUIREMENTS = {
    "DISCOVERED": ("discovered",),
    "REACHABLE": ("discovered", "reachable"),
    "TRANSPORT_AUTHENTICATED": (
        "discovered", "reachable", "transport_authenticated",
        "identity_key_binding_verified",
    ),
    "BASIC_MEMBER": (
        "discovered", "reachable", "transport_authenticated",
        "identity_key_binding_verified", "bilateral_consent_signed",
        "nonce_challenge_verified", "membership_lease_persisted",
    ),
    "SIGNED_MESSAGE_VERIFIED": (
        "discovered", "reachable", "transport_authenticated",
        "identity_key_binding_verified", "bilateral_consent_signed",
        "nonce_challenge_verified", "membership_lease_persisted",
        "signed_application_message_verified",
    ),
    "DURABLE_REPLICA_VERIFIED": (
        "discovered", "reachable", "transport_authenticated",
        "identity_key_binding_verified", "bilateral_consent_signed",
        "nonce_challenge_verified", "membership_lease_persisted",
        "signed_application_message_verified",
        "durable_replica_receipt_verified",
    ),
    "SOURCE_LOSS_RECOVERY_VERIFIED": (
        "discovered", "reachable", "transport_authenticated",
        "identity_key_binding_verified", "bilateral_consent_signed",
        "nonce_challenge_verified", "membership_lease_persisted",
        "signed_application_message_verified",
        "durable_replica_receipt_verified", "source_loss_recovery_verified",
    ),
}


def evaluate_peer_accreditation(
    evidence: Any,
    *,
    locally_allowed_capabilities: tuple[str, ...] | list[str] = (),
) -> dict[str, Any]:
    """Return the highest contiguous membership level and independent facets.

    BASIC membership requires authenticated identity, signed bilateral
    consent, a nonce challenge and a persisted lease. Protocol negotiation is
    reported separately: peers can be members before optional format/capability
    negotiation succeeds. Capability grants require a three-way intersection.
    """
    if not isinstance(evidence, dict):
        raise ValueError("PEER_ACCREDITATION_EVIDENCE_INVALID")
    for key in (*_CHECKS, "protocol_negotiated"):
        if key in evidence and not isinstance(evidence[key], bool):
            raise ValueError("PEER_ACCREDITATION_FLAG_INVALID")

    level = "UNSEEN"
    for candidate in LEVELS[1:]:
        if all(evidence.get(key) is True for key in _REQUIREMENTS[candidate]):
            level = candidate
        else:
            break

    if (not isinstance(locally_allowed_capabilities, (list, tuple))
            or any(not isinstance(x, str) or not x or len(x) > 128
                   for x in locally_allowed_capabilities)):
        raise ValueError("PEER_ACCREDITATION_CAPABILITIES_INVALID")
    allowed = set(locally_allowed_capabilities)
    remote = evidence.get("remote_signed_capabilities", [])
    local = evidence.get("local_signed_capabilities", [])
    if not isinstance(remote, list) or not isinstance(local, list):
        raise ValueError("PEER_ACCREDITATION_CAPABILITIES_INVALID")
    if any(not isinstance(x, str) or not x or len(x) > 128 for x in remote + local):
        raise ValueError("PEER_ACCREDITATION_CAPABILITIES_INVALID")
    member = level in LEVELS[4:]
    grants = sorted(set(remote) & set(local) & allowed) if member else []

    next_requirements = [
        key for key, required_level in _CHECKS.items()
        if LEVELS.index(required_level) == min(
            LEVELS.index(level) + 1, len(LEVELS) - 1
        ) and evidence.get(key) is not True
    ]
    if level == "TRANSPORT_AUTHENTICATED":
        next_requirements = [
            key for key in (
                "bilateral_consent_signed", "nonce_challenge_verified",
                "membership_lease_persisted",
            ) if evidence.get(key) is not True
        ]

    return {
        "schema": "IAOGPT_PEER_ACCREDITATION_V1",
        "level": level,
        "level_index": LEVELS.index(level),
        "member": member,
        "protocol_negotiated": evidence.get("protocol_negotiated") is True,
        "protocol_negotiation_required_for_basic_membership": False,
        "verified_facts": sorted(
            key for key in (*_CHECKS, "protocol_negotiated")
            if evidence.get(key) is True
        ),
        "next_requirements": next_requirements,
        "granted_capabilities": grants,
        "capabilities_are_separate_from_membership": True,
        "remote_code_executed": False,
    }
