from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.federation import Node, _sign
from omega.federation_enrollment import build_enrollment_challenge, verify_enrollment_candidate
from omega.store import Store
from omega.tools.registry import ToolRegistry, ToolSpec


class EnrollmentCandidateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.now = [1_000_000.0]
        self.clock = lambda: self.now[0]
        registry = ToolRegistry()
        registry.register(ToolSpec(
            "knowledge.search", "1.0.0", "knowledge.search", "READ_ONLY", 5.0,
            lambda value: value, lambda value: {"items": []}, lambda value: "PASS",
        ))
        self.local = Node(
            Store(Path(self.tmp.name) / "local.db", audit_key=b"enrollment-test-key"),
            registry, clock=self.clock, served=frozenset({"knowledge.search"}),
        )
        self.remote_key = Ed25519PrivateKey.generate()
        from omega.federation import node_id_of
        self.remote_pub = self.remote_key.public_key().public_bytes_raw()
        self.remote_id = node_id_of(self.remote_pub)
        self.publication = {
            "protocol": "iao-federation-publication",
            "version": 1,
            "node_id": self.remote_id,
            "public_key": self.remote_pub.hex(),
            "endpoint": "https://node.example.org/fed/v1/message",
            "capabilities": ["knowledge.search"],
            "consent": True,
            "lease_expires_at": self.now[0] + 3600,
            "issued_at": self.now[0],
        }
        self.publication = {**self.publication, "sig": _sign(self.remote_key, self.publication)["sig"]}
        self.challenge = build_enrollment_challenge(self.local, self.remote_id)
        req = self.challenge["request"]
        self.response = _sign(self.remote_key, {
            "v": 1, "protocol": "iao-federation", "from": self.remote_id,
            "to": self.local.node_id, "nonce": req["nonce"],
            "request_ts": req["ts"], "ts": self.now[0],
        })

    def tearDown(self):
        self.local.store.close()
        self.tmp.cleanup()

    def verify(self, publication=None, challenge=None, response=None):
        return verify_enrollment_candidate(
            self.local, publication or self.publication,
            challenge or self.challenge, response or self.response,
        )

    def test_verified_candidate_is_not_automatically_enrolled(self):
        result = self.verify()
        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "VERIFIED_PENDING_OPERATOR_APPROVAL")
        self.assertFalse(result["enrolled"])
        self.assertNotIn(self.remote_id, self.local.peers)
        self.local.enroll(result["contract"])
        self.assertIn(self.remote_id, self.local.peers)

    def test_missing_consent_rejected_even_with_valid_signature(self):
        body = {key: value for key, value in self.publication.items() if key != "sig"}
        body["consent"] = False
        publication = {**body, "sig": _sign(self.remote_key, body)["sig"]}
        self.assertEqual(self.verify(publication=publication)["error"], "PEER_CONSENT_REQUIRED")

    def test_forged_publication_rejected(self):
        publication = dict(self.publication)
        publication["endpoint"] = "https://attacker.example/fed/v1/message"
        self.assertEqual(self.verify(publication=publication)["error"], "INVALID_SIGNED_PUBLICATION")

    def test_expired_publication_rejected(self):
        body = {key: value for key, value in self.publication.items() if key != "sig"}
        body["lease_expires_at"] = self.now[0] - 1
        publication = {**body, "sig": _sign(self.remote_key, body)["sig"]}
        self.assertEqual(self.verify(publication=publication)["error"], "PUBLICATION_TIME_INVALID")

    def test_non_message_endpoint_rejected(self):
        body = {key: value for key, value in self.publication.items() if key != "sig"}
        body["endpoint"] = "https://node.example.org/fed/v1/other"
        publication = {**body, "sig": _sign(self.remote_key, body)["sig"]}
        self.assertEqual(self.verify(publication=publication)["error"], "PUBLICATION_ENDPOINT_INVALID")

    def test_unoffered_capability_rejected(self):
        body = {key: value for key, value in self.publication.items() if key != "sig"}
        body["capabilities"] = ["admin.execute"]
        publication = {**body, "sig": _sign(self.remote_key, body)["sig"]}
        self.assertEqual(self.verify(publication=publication)["error"], "PUBLICATION_CAPABILITIES_INVALID")

    def test_wrong_challenge_signature_rejected(self):
        attacker = Ed25519PrivateKey.generate()
        response = _sign(attacker, {key: value for key, value in self.response.items() if key != "sig"})
        self.assertEqual(self.verify(response=response)["error"], "BAD_CHALLENGE_SIGNATURE")

    def test_challenge_is_bound_to_remote_identity(self):
        challenge = dict(self.challenge)
        challenge["nonce"] = "f" * 64
        self.assertEqual(self.verify(challenge=challenge)["error"], "CHALLENGE_BINDING_MISMATCH")



    def test_non_finite_local_clock_rejected(self):
        self.now[0] = float("nan")
        self.assertEqual(self.verify()["error"], "INVALID_LOCAL_CLOCK")
        self.now[0] = float("inf")
        self.assertEqual(self.verify()["error"], "INVALID_LOCAL_CLOCK")

    def test_non_numeric_local_clock_rejected(self):
        self.local.clock = lambda: "not-a-timestamp"
        self.assertEqual(self.verify()["error"], "INVALID_LOCAL_CLOCK")

    def test_challenge_rejects_self_identity(self):
        with self.assertRaisesRegex(ValueError, "INVALID_CANDIDATE_NODE_ID"):
            build_enrollment_challenge(self.local, self.local.node_id)


if __name__ == "__main__":
    unittest.main()
