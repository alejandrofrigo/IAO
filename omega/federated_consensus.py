"""Strict BFT certificate verification for federated task fencing.

This module verifies BFT certificates. Peer-to-peer delivery and a durable
replay-safe message inbox are provided by federated_consensus_gossip.py and
federation_gossipsub.py; durable anti-equivocation is provided by
federated_consensus_voter.py. This verifier does not itself activate a validator
set, prove independent failure domains, or provide a complete replicated state
machine.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from omega.federated_execution import ContractError, canonical_json


@dataclass(frozen=True)
class Membership:
    """An immutable, epoch-pinned BFT validator set (n = 3f + 1)."""

    epoch: int
    validators: dict[str, str]
    fault_tolerance: int

    def __post_init__(self) -> None:
        if isinstance(self.epoch, bool) or not isinstance(self.epoch, int) or self.epoch < 1:
            raise ContractError("BFT_MEMBERSHIP_EPOCH_INVALID")
        if isinstance(self.fault_tolerance, bool) or not isinstance(self.fault_tolerance, int) or self.fault_tolerance < 0:
            raise ContractError("BFT_FAULT_TOLERANCE_INVALID")
        if len(self.validators) != 3 * self.fault_tolerance + 1:
            raise ContractError("BFT_MEMBERSHIP_MUST_BE_3F_PLUS_1")
        if not self.validators or any(not isinstance(peer, str) or not peer for peer in self.validators):
            raise ContractError("BFT_MEMBERSHIP_PEER_INVALID")
        for key in self.validators.values():
            _public_key(key)

    @property
    def quorum(self) -> int:
        return 2 * self.fault_tolerance + 1


def _public_key(encoded: str) -> Ed25519PublicKey:
    try:
        raw = base64.b64decode(encoded, validate=True)
        if len(raw) != 32:
            raise ValueError("key length")
        return Ed25519PublicKey.from_public_bytes(raw)
    except (ValueError, TypeError) as exc:
        raise ContractError("BFT_PUBLIC_KEY_INVALID") from exc


def _verify_envelope(envelope: Any, *, peer_id: str, membership: Membership,
                     expected_kind: str) -> dict[str, Any]:
    if not isinstance(envelope, dict) or set(envelope) != {"body", "publicKey", "signature"}:
        raise ContractError("BFT_SIGNED_ENVELOPE_INVALID")
    expected_key = membership.validators.get(peer_id)
    if expected_key is None or envelope.get("publicKey") != expected_key:
        raise ContractError("BFT_SIGNER_NOT_IN_MEMBERSHIP")
    body = envelope.get("body")
    if not isinstance(body, dict) or body.get("kind") != expected_kind or body.get("peerId") != peer_id:
        raise ContractError("BFT_SIGNED_BODY_BINDING_INVALID")
    try:
        signature = base64.b64decode(envelope["signature"], validate=True)
        _public_key(expected_key).verify(signature, canonical_json(body))
    except (InvalidSignature, ValueError, TypeError, KeyError) as exc:
        raise ContractError("BFT_SIGNATURE_INVALID") from exc
    if (isinstance(body.get("epoch"), bool) or not isinstance(body.get("epoch"), int)
            or body.get("epoch") != membership.epoch):
        raise ContractError("BFT_MEMBERSHIP_EPOCH_MISMATCH")
    return body


def _verify_quorum(votes: Any, *, membership: Membership, phase: str,
                   height: int, view: int, proposal_digest: str) -> set[str]:
    if not isinstance(votes, list):
        raise ContractError("BFT_VOTES_INVALID")
    accepted: set[str] = set()
    for envelope in votes:
        peer_id = envelope.get("body", {}).get("peerId") if isinstance(envelope, dict) else None
        if not isinstance(peer_id, str) or peer_id in accepted:
            continue
        try:
            body = _verify_envelope(
                envelope, peer_id=peer_id, membership=membership,
                expected_kind="consensus-vote",
            )
        except ContractError:
            continue
        if (body.get("phase") == phase
                and not isinstance(body.get("height"), bool) and body.get("height") == height
                and not isinstance(body.get("view"), bool) and body.get("view") == view
                and body.get("proposalDigest") == proposal_digest):
            accepted.add(peer_id)
    if len(accepted) < membership.quorum:
        raise ContractError("BFT_QUORUM_NOT_REACHED")
    return accepted


def verify_lock_certificate(certificate: Any, *, membership: Membership,
                            height: int) -> dict[str, Any]:
    """A lock is established only by a 2f+1 PREVOTE certificate."""
    if not isinstance(certificate, dict):
        raise ContractError("BFT_LOCK_CERTIFICATE_INVALID")
    view = certificate.get("view")
    digest = certificate.get("proposalDigest")
    if (isinstance(view, bool) or not isinstance(view, int) or view < 0
            or not isinstance(digest, str) or len(digest) != 64):
        raise ContractError("BFT_LOCK_CERTIFICATE_FIELDS_INVALID")
    try:
        int(digest, 16)
    except ValueError as exc:
        raise ContractError("BFT_LOCK_CERTIFICATE_FIELDS_INVALID") from exc
    voters = _verify_quorum(
        certificate.get("votes"), membership=membership, phase="PREVOTE",
        height=height, view=view, proposal_digest=digest,
    )
    return {"view": view, "proposalDigest": digest, "voters": voters}


def verify_view_change_certificate(certificate: Any, *, membership: Membership,
                                   height: int, target_view: int) -> dict[str, Any]:
    """Verify 2f+1 signed view-change messages and derive the highest safe lock."""
    if isinstance(target_view, bool) or not isinstance(target_view, int) or target_view < 1:
        raise ContractError("BFT_TARGET_VIEW_INVALID")
    if not isinstance(certificate, list):
        raise ContractError("BFT_VIEW_CHANGE_CERTIFICATE_INVALID")
    accepted: dict[str, dict[str, Any]] = {}
    for envelope in certificate:
        peer_id = envelope.get("body", {}).get("peerId") if isinstance(envelope, dict) else None
        if not isinstance(peer_id, str) or peer_id in accepted:
            continue
        try:
            body = _verify_envelope(
                envelope, peer_id=peer_id, membership=membership,
                expected_kind="view-change",
            )
        except ContractError:
            continue
        if (isinstance(body.get("height"), bool) or body.get("height") != height
                or isinstance(body.get("targetView"), bool) or body.get("targetView") != target_view):
            continue
        lock = body.get("highestLock")
        if lock is not None:
            try:
                verified = verify_lock_certificate(lock, membership=membership, height=height)
            except ContractError:
                continue
            if verified["view"] >= target_view:
                continue
            accepted[peer_id] = {"view": verified["view"], "proposalDigest": verified["proposalDigest"]}
        else:
            accepted[peer_id] = {"view": -1, "proposalDigest": None}
    if len(accepted) < membership.quorum:
        raise ContractError("BFT_VIEW_CHANGE_QUORUM_NOT_REACHED")
    highest = max((item["view"] for item in accepted.values()), default=-1)
    highest_locks = {
        item["proposalDigest"] for item in accepted.values() if item["view"] == highest
    }
    if len(highest_locks) > 1:
        raise ContractError("BFT_CONFLICTING_HIGHEST_LOCKS")
    safe_digest = next(iter(highest_locks), None)
    return {"height": height, "targetView": target_view,
            "safeProposalDigest": safe_digest, "highestLockedView": highest,
            "voters": set(accepted)}


def verify_proposal(proposal: Any, *, membership: Membership,
                    view_change_certificate: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Verify proposal signature and enforce the highest-lock view-change rule."""
    if not isinstance(proposal, dict):
        raise ContractError("BFT_PROPOSAL_INVALID")
    body = proposal.get("body")
    if not isinstance(body, dict):
        raise ContractError("BFT_PROPOSAL_BODY_INVALID")
    proposer = body.get("peerId")
    if not isinstance(proposer, str) or proposer not in membership.validators:
        raise ContractError("BFT_PROPOSER_NOT_IN_MEMBERSHIP")
    signed_body = _verify_envelope(
        {"body": body, "publicKey": proposal.get("publicKey"),
         "signature": proposal.get("signature")},
        peer_id=proposer, membership=membership, expected_kind="proposal",
    )
    height, view, digest = signed_body.get("height"), signed_body.get("view"), signed_body.get("proposalDigest")
    if (isinstance(height, bool) or not isinstance(height, int) or height < 1
            or isinstance(view, bool) or not isinstance(view, int) or view < 0
            or not isinstance(digest, str) or len(digest) != 64):
        raise ContractError("BFT_PROPOSAL_FIELDS_INVALID")
    try:
        int(digest, 16)
    except ValueError as exc:
        raise ContractError("BFT_PROPOSAL_DIGEST_INVALID") from exc
    if view == 0:
        if view_change_certificate:
            raise ContractError("BFT_UNEXPECTED_VIEW_CHANGE_CERTIFICATE")
        return signed_body
    if view_change_certificate is None:
        raise ContractError("BFT_VIEW_CHANGE_PROOF_REQUIRED")
    proof = verify_view_change_certificate(
        view_change_certificate, membership=membership, height=height, target_view=view,
    )
    if proof["safeProposalDigest"] is not None and digest != proof["safeProposalDigest"]:
        raise ContractError("BFT_PROPOSAL_VIOLATES_HIGHEST_LOCK")
    return {**signed_body, "verifiedViewChange": proof}


def verify_commit_certificate(certificate: Any, *, membership: Membership,
                              height: int, view: int, proposal_digest: str) -> dict[str, Any]:
    """A commit is final only after 2f+1 distinct PRECOMMIT signatures."""
    voters = _verify_quorum(
        certificate, membership=membership, phase="PRECOMMIT",
        height=height, view=view, proposal_digest=proposal_digest,
    )
    return {"epoch": membership.epoch, "height": height, "view": view,
            "proposalDigest": proposal_digest, "committedBy": sorted(voters)}
