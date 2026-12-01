"""Operator-gated federation candidate verification.

Discovery and a signed challenge prove key possession; they do not enroll a
peer. The caller must review the returned contract and explicitly call
Node.enroll(...), preserving the local authorization boundary.
"""
from __future__ import annotations

import base64
import math
import secrets
from typing import Any

from omega.federation import Node, verify_identity_challenge
from omega.federation_transport import FederationTransportError, validate_message_endpoint


def build_enrollment_challenge(local_node: Node, peer_id: str) -> dict[str, Any]:
    """Create a fresh challenge addressed to a candidate node."""
    if (
        not isinstance(peer_id, str)
        or len(peer_id) != 16
        or any(char not in "0123456789abcdef" for char in peer_id)
        or peer_id == local_node.node_id
    ):
        raise ValueError("INVALID_CANDIDATE_NODE_ID")
    issued_at = float(local_node.clock())
    if not math.isfinite(issued_at):
        raise ValueError("INVALID_LOCAL_CLOCK")
    nonce = secrets.token_hex(32)
    return {
        "request": {
            "v": 1,
            "from": local_node.node_id,
            "to": peer_id,
            "nonce": nonce,
            "ts": issued_at,
        },
        "nonce": nonce,
        "request_ts": issued_at,
    }


def verify_enrollment_candidate(
    local_node: Node,
    publication: dict[str, Any],
    challenge: dict[str, Any],
    response: dict[str, Any],
) -> dict[str, Any]:
    """Return a verified-but-untrusted peer contract; never enroll automatically."""
    def fail(code: str) -> dict[str, Any]:
        return {"ok": False, "error": code}

    if not isinstance(publication, dict) or not Node.verify_publication(publication):
        return fail("INVALID_SIGNED_PUBLICATION")
    if publication.get("consent") is not True:
        return fail("PEER_CONSENT_REQUIRED")

    try:
        now = float(local_node.clock())
    except (TypeError, ValueError, OverflowError):
        return fail("INVALID_LOCAL_CLOCK")
    if not math.isfinite(now):
        return fail("INVALID_LOCAL_CLOCK")
    issued_at = publication.get("issued_at")
    lease_expires_at = publication.get("lease_expires_at")
    if (
        isinstance(issued_at, bool)
        or not isinstance(issued_at, (int, float))
        or not math.isfinite(float(issued_at))
        or isinstance(lease_expires_at, bool)
        or not isinstance(lease_expires_at, (int, float))
        or not math.isfinite(float(lease_expires_at))
        or float(issued_at) > now + local_node.skew
        or float(lease_expires_at) <= now
        or float(lease_expires_at) <= float(issued_at)
        or float(lease_expires_at) - now > 30 * 24 * 60 * 60
    ):
        return fail("PUBLICATION_TIME_INVALID")

    endpoint = publication.get("endpoint")
    try:
        validate_message_endpoint(endpoint)
    except (FederationTransportError, TypeError):
        return fail("PUBLICATION_ENDPOINT_INVALID")

    capabilities = publication.get("capabilities")
    if (
        not isinstance(capabilities, list)
        or not capabilities
        or any(not isinstance(item, str) or not item for item in capabilities)
        or len(capabilities) != len(set(capabilities))
        or not set(capabilities) <= local_node.served
    ):
        return fail("PUBLICATION_CAPABILITIES_INVALID")

    if not isinstance(challenge, dict):
        return fail("INVALID_CHALLENGE_CONTEXT")
    nonce = challenge.get("nonce")
    request_ts = challenge.get("request_ts")
    if (
        not isinstance(nonce, str)
        or len(nonce) != 64
        or any(char not in "0123456789abcdef" for char in nonce)
        or isinstance(request_ts, bool)
        or not isinstance(request_ts, (int, float))
        or not math.isfinite(float(request_ts))
    ):
        return fail("INVALID_CHALLENGE_CONTEXT")

    identity = {
        "protocol": "iao-federation",
        "version": 1,
        "node_id": publication["node_id"],
        "public_key": publication["public_key"],
    }
    proof = verify_identity_challenge(
        identity,
        response,
        requester_id=local_node.node_id,
        nonce=nonce,
        request_ts=float(request_ts),
        now=now,
        skew=local_node.skew,
    )
    if not proof.get("ok"):
        return fail(str(proof.get("error", "CHALLENGE_VERIFICATION_FAILED")))

    contract = {
        "peer_id": publication["node_id"],
        "pubkey": base64.b64encode(bytes.fromhex(publication["public_key"])).decode("ascii"),
        "capabilities": sorted(capabilities),
        "lease_expires_at": float(lease_expires_at),
        "rate_limit_per_min": 30,
        "endpoint": endpoint,
    }
    return {
        "ok": True,
        "verified": True,
        "status": "VERIFIED_PENDING_OPERATOR_APPROVAL",
        "peer_id": publication["node_id"],
        "endpoint": endpoint,
        "capabilities": sorted(capabilities),
        "contract": contract,
        "enrolled": False,
        "granted_capabilities": [],
    }
