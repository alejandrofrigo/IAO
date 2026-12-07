from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.edge_rewards import (
    OFFER_DOMAIN, PROOF_DOMAIN, RECEIPT_DOMAIN, EdgeRewardIssuer,
    RewardProtocolError, canonical_json,
)


class Clock:
    def __init__(self) -> None:
        self.value = 1_800_000_000.0

    def __call__(self) -> float:
        return self.value


def signed_offer(key: Ed25519PrivateKey, clock: Clock) -> dict:
    public = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    body = {
        "schema": "iaogpt-edge-resource-offer",
        "version": 1,
        "node_id": hashlib.sha256(public).hexdigest(),
        "public_key": public.hex(),
        "role": "storage",
        "storage_bytes": 500_000,
        "memory_bytes": 0,
        "cpu_percent": 0,
        "bandwidth_bps": 0,
        "battery_min_percent": 35,
        "consent": True,
        "compute_opt_in": False,
        "issued_at": int(clock()),
        "expires_at": int(clock()) + 3600,
        "nonce": "ab" * 32,
        "remote_code_execution": False,
        "private_data_access": False,
    }
    return {
        **body,
        "signature": key.sign(OFFER_DOMAIN + canonical_json(body)).hex(),
    }


def setup(tmp_path: Path):
    clock = Clock()
    issuer = EdgeRewardIssuer(
        tmp_path / "rewards.sqlite3", tmp_path / "issuer.pem", clock=clock
    )
    target, verifier_a, verifier_b = [Ed25519PrivateKey.generate() for _ in range(3)]
    offers = [signed_offer(key, clock) for key in (target, verifier_a, verifier_b)]
    for offer in offers:
        issuer.register_offer(offer)
    return clock, issuer, target, verifier_a, verifier_b, offers


def signed_proof(key, challenge, clock):
    body = {
        "assignment_id": challenge["assignment_id"],
        "challenge_id": challenge["challenge_id"],
        "nonce": challenge["nonce"],
        "shard_sha256": challenge["shard_sha256"],
        "size_bytes": challenge["size_bytes"],
        "target_node_id": challenge["target_node_id"],
        "verified_at": int(clock()),
        "verifier_node_id": challenge["verifier_node_id"],
    }
    return {
        **{k: v for k, v in body.items() if k != "nonce"},
        "signature": key.sign(PROOF_DOMAIN + canonical_json(body)).hex(),
    }


def test_two_independent_retrieval_attestations_issue_signed_receipt(tmp_path):
    clock, issuer, target, va, vb, offers = setup(tmp_path)
    target_id, va_id, vb_id = [item["node_id"] for item in offers]
    assignment = issuer.create_assignment(
        target_id, "cd" * 32, 4096, [va_id, vb_id]
    )
    ca = issuer.create_challenge(assignment["assignment_id"], va_id)
    pending = issuer.submit_attestation(signed_proof(va, ca, clock))
    assert pending["status"] == "VERIFICATION_PENDING"
    assert pending["receipt"] is None

    cb = issuer.create_challenge(assignment["assignment_id"], vb_id)
    completed = issuer.submit_attestation(signed_proof(vb, cb, clock))
    assert completed["status"] == "VERIFIED_REWARDED"
    assert completed["verified_independent_peers"] == 2
    receipt = completed["receipt"]
    body = {k: v for k, v in receipt.items() if k != "signature"}
    issuer.key.public_key().verify(
        bytes.fromhex(receipt["signature"]), RECEIPT_DOMAIN + canonical_json(body)
    )
    assert issuer.receipts_for(target_id) == [receipt]
    assert issuer.assignment_status(assignment["assignment_id"])["status"] == "VERIFIED_REWARDED"


def test_rejects_self_verification_and_duplicate_or_tampered_proofs(tmp_path):
    clock, issuer, _target, va, vb, offers = setup(tmp_path)
    target_id, va_id, vb_id = [item["node_id"] for item in offers]
    with pytest.raises(RewardProtocolError, match="TWO_INDEPENDENT_VERIFIERS_REQUIRED"):
        issuer.create_assignment(target_id, "cd" * 32, 100, [target_id, va_id])
    assignment = issuer.create_assignment(target_id, "cd" * 32, 100, [va_id, vb_id])
    challenge = issuer.create_challenge(assignment["assignment_id"], va_id)
    proof = signed_proof(va, challenge, clock)
    proof["shard_sha256"] = "ee" * 32
    with pytest.raises(RewardProtocolError, match="PLACEMENT_ATTESTATION_BINDING_MISMATCH"):
        issuer.submit_attestation(proof)
    proof = signed_proof(va, challenge, clock)
    proof["signature"] = "00" * 64
    with pytest.raises(RewardProtocolError, match="PLACEMENT_ATTESTATION_SIGNATURE_INVALID"):
        issuer.submit_attestation(proof)
    proof = signed_proof(va, challenge, clock)
    issuer.submit_attestation(proof)
    with pytest.raises(RewardProtocolError, match="CHALLENGE_EXPIRED_OR_REPLAYED"):
        issuer.submit_attestation(proof)


def test_offer_requires_owner_consent_and_no_compute(tmp_path):
    clock = Clock()
    issuer = EdgeRewardIssuer(tmp_path / "r.db", tmp_path / "key.pem", clock=clock)
    key = Ed25519PrivateKey.generate()
    offer = signed_offer(key, clock)
    offer["compute_opt_in"] = True
    body = {k: v for k, v in offer.items() if k != "signature"}
    offer["signature"] = key.sign(OFFER_DOMAIN + canonical_json(body)).hex()
    with pytest.raises(RewardProtocolError, match="STORAGE_OFFER_POLICY_REJECTED"):
        issuer.register_offer(offer)


def test_issuer_key_survives_restart(tmp_path):
    clock, issuer, *_rest, offers = setup(tmp_path)
    public = issuer.public_key_hex
    restarted = EdgeRewardIssuer(
        tmp_path / "rewards.sqlite3", tmp_path / "issuer.pem", clock=clock
    )
    assert restarted.public_key_hex == public

def test_owner_signed_revocation_cancels_pending_assignments(tmp_path):
    clock, issuer, target, va, vb, offers = setup(tmp_path)
    target_id, va_id, vb_id = [item["node_id"] for item in offers]
    assignment = issuer.create_assignment(target_id, "cd" * 32, 512, [va_id, vb_id])
    challenge = issuer.create_challenge(assignment["assignment_id"], va_id)
    public = target.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    body = {
        "schema": "iaogpt-edge-resource-revocation",
        "version": 1,
        "node_id": target_id,
        "public_key": public.hex(),
        "request_id": "ef" * 16,
        "issued_at": int(clock()),
        "nonce": "12" * 32,
    }
    revocation = {
        **body,
        "signature": target.sign(
            b"IAOGPT_EDGE_RESOURCE_REVOCATION_V1\\0" + canonical_json(body)
        ).hex(),
    }
    assert issuer.revoke_participant(revocation)["status"] == "REVOKED"
    assert issuer.assignment_status(assignment["assignment_id"])["status"] == "REVOKED"
    with pytest.raises(RewardProtocolError, match="ASSIGNMENT_NOT_PENDING"):
        issuer.create_challenge(assignment["assignment_id"], vb_id)
    assert issuer.receipts_for(target_id) == []
