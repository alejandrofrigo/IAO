from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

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


class EdgeRewardIssuerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.clock = Clock()
        self.issuer = EdgeRewardIssuer(
            self.root / "rewards.sqlite3", self.root / "issuer.pem", clock=self.clock
        )
        self.target, self.verifier_a, self.verifier_b = [
            Ed25519PrivateKey.generate() for _ in range(3)
        ]
        self.offers = [
            signed_offer(key, self.clock)
            for key in (self.target, self.verifier_a, self.verifier_b)
        ]
        for offer in self.offers:
            self.issuer.register_offer(offer)
        self.target_id, self.verifier_a_id, self.verifier_b_id = [
            item["node_id"] for item in self.offers
        ]

    def test_two_independent_retrieval_attestations_issue_signed_receipt(self) -> None:
        assignment = self.issuer.create_assignment(
            self.target_id, "cd" * 32, 4096,
            [self.verifier_a_id, self.verifier_b_id],
        )
        challenge_a = self.issuer.create_challenge(
            assignment["assignment_id"], self.verifier_a_id
        )
        pending = self.issuer.submit_attestation(
            signed_proof(self.verifier_a, challenge_a, self.clock)
        )
        self.assertEqual(pending["status"], "VERIFICATION_PENDING")
        self.assertIsNone(pending["receipt"])

        challenge_b = self.issuer.create_challenge(
            assignment["assignment_id"], self.verifier_b_id
        )
        completed = self.issuer.submit_attestation(
            signed_proof(self.verifier_b, challenge_b, self.clock)
        )
        self.assertEqual(completed["status"], "VERIFIED_REWARDED")
        self.assertEqual(completed["verified_independent_peers"], 2)
        receipt = completed["receipt"]
        body = {k: v for k, v in receipt.items() if k != "signature"}
        self.issuer.key.public_key().verify(
            bytes.fromhex(receipt["signature"]), RECEIPT_DOMAIN + canonical_json(body)
        )
        self.assertEqual(self.issuer.receipts_for(self.target_id), [receipt])
        self.assertEqual(
            self.issuer.assignment_status(assignment["assignment_id"])["status"],
            "VERIFIED_REWARDED",
        )

    def test_rejects_self_verification_and_duplicate_or_tampered_proofs(self) -> None:
        with self.assertRaisesRegex(RewardProtocolError, "TWO_INDEPENDENT_VERIFIERS_REQUIRED"):
            self.issuer.create_assignment(
                self.target_id, "cd" * 32, 100,
                [self.target_id, self.verifier_a_id],
            )
        assignment = self.issuer.create_assignment(
            self.target_id, "cd" * 32, 100,
            [self.verifier_a_id, self.verifier_b_id],
        )
        challenge = self.issuer.create_challenge(
            assignment["assignment_id"], self.verifier_a_id
        )
        proof = signed_proof(self.verifier_a, challenge, self.clock)
        proof["shard_sha256"] = "ee" * 32
        with self.assertRaisesRegex(
            RewardProtocolError, "PLACEMENT_ATTESTATION_BINDING_MISMATCH"
        ):
            self.issuer.submit_attestation(proof)
        proof = signed_proof(self.verifier_a, challenge, self.clock)
        proof["signature"] = "00" * 64
        with self.assertRaisesRegex(
            RewardProtocolError, "PLACEMENT_ATTESTATION_SIGNATURE_INVALID"
        ):
            self.issuer.submit_attestation(proof)
        proof = signed_proof(self.verifier_a, challenge, self.clock)
        self.issuer.submit_attestation(proof)
        with self.assertRaisesRegex(
            RewardProtocolError, "CHALLENGE_EXPIRED_OR_REPLAYED"
        ):
            self.issuer.submit_attestation(proof)

    def test_offer_requires_owner_consent_and_no_compute(self) -> None:
        offer = signed_offer(self.target, self.clock)
        offer["compute_opt_in"] = True
        body = {k: v for k, v in offer.items() if k != "signature"}
        offer["signature"] = self.target.sign(OFFER_DOMAIN + canonical_json(body)).hex()
        with self.assertRaisesRegex(
            RewardProtocolError, "STORAGE_OFFER_POLICY_REJECTED"
        ):
            self.issuer.register_offer(offer)

    def test_issuer_key_survives_restart(self) -> None:
        public = self.issuer.public_key_hex
        restarted = EdgeRewardIssuer(
            self.root / "rewards.sqlite3", self.root / "issuer.pem", clock=self.clock
        )
        self.assertEqual(restarted.public_key_hex, public)

    def test_aggregate_assignments_cannot_exceed_device_storage_offer(self) -> None:
        self.issuer.create_assignment(
            self.target_id, "cd" * 32, 400_000,
            [self.verifier_a_id, self.verifier_b_id],
        )
        with self.assertRaisesRegex(
            RewardProtocolError, "STORAGE_ALLOCATION_QUOTA_EXCEEDED"
        ):
            self.issuer.create_assignment(
                self.target_id, "ef" * 32, 100_001,
                [self.verifier_a_id, self.verifier_b_id],
            )

    def test_owner_signed_revocation_cancels_pending_assignments(self) -> None:
        assignment = self.issuer.create_assignment(
            self.target_id, "cd" * 32, 512,
            [self.verifier_a_id, self.verifier_b_id],
        )
        self.issuer.create_challenge(assignment["assignment_id"], self.verifier_a_id)
        public = self.target.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        body = {
            "schema": "iaogpt-edge-resource-revocation",
            "version": 1,
            "node_id": self.target_id,
            "public_key": public.hex(),
            "request_id": "ef" * 16,
            "issued_at": int(self.clock()),
            "nonce": "12" * 32,
        }
        revocation = {
            **body,
            "signature": self.target.sign(
                b"IAOGPT_EDGE_RESOURCE_REVOCATION_V1\0" + canonical_json(body)
            ).hex(),
        }
        self.assertEqual(self.issuer.revoke_participant(revocation)["status"], "REVOKED")
        self.assertEqual(
            self.issuer.assignment_status(assignment["assignment_id"])["status"],
            "REVOKED",
        )
        with self.assertRaisesRegex(RewardProtocolError, "ASSIGNMENT_NOT_PENDING"):
            self.issuer.create_challenge(
                assignment["assignment_id"], self.verifier_b_id
            )
        self.assertEqual(self.issuer.receipts_for(self.target_id), [])


if __name__ == "__main__":
    unittest.main()
