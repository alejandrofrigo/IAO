"""Tests for the GPT -> IAO signed push-sharing receiver."""
import base64
import hashlib
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from omega.gpt_share import GPTShareRegistry, _canonical, verify_share_catalog


class GPTShareReceiverTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.root = self.key.public_key().public_bytes_raw().hex()
        self.root_id = __import__("hashlib").sha256(bytes.fromhex(self.root)).hexdigest()
        self.tmp = tempfile.TemporaryDirectory()
        self.registry = GPTShareRegistry(Path(self.tmp.name) / "share.db", self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def catalog(self, sequence=1, resources=None, revocations=None, **changes):
        body = {"schema": "iao-gpt-shared-resources", "version": 1,
                "issuer_id": self.root_id, "sequence": sequence,
                "issued_at": 1000, "expires_at": 1600,
                "resources": resources if resources is not None else [{
                    "resource_id": "gpt-node-01", "kind": "node",
                    "endpoint": "https://node.example/fed", 
                    "capabilities": ["chat.completions", "models.list"],
                    "consent": True}],
                "revocations": revocations if revocations is not None else []}
        body.update(changes)
        return {**body, "signature": base64.b64encode(self.key.sign(_canonical(body))).decode()}

    def test_accepts_signed_push_without_granting_permissions(self):
        result = self.registry.accept(self.catalog(), now=1100)
        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "GPT_SHARE_CATALOG_ACCEPTED")
        self.assertFalse(result["permissions_granted"])
        self.assertEqual(self.registry.status(now=1100)["resources"][0]["status"], "SHARED_BY_GPT")

    def test_wrong_root_is_rejected(self):
        other = Ed25519PrivateKey.generate()
        wrong = other.public_key().public_bytes_raw().hex()
        self.assertEqual(verify_share_catalog(self.catalog(), wrong, now=1100)["error"],
                         "GPT_SHARE_ISSUER_MISMATCH")

    def test_tampering_is_rejected(self):
        catalog = self.catalog()
        catalog["resources"][0]["endpoint"] = "https://evil.example"
        self.assertEqual(verify_share_catalog(catalog, self.root, now=1100)["error"],
                         "GPT_SHARE_SIGNATURE_INVALID")

    def test_replay_and_stale_sequence_are_rejected(self):
        self.assertTrue(self.registry.accept(self.catalog(2), now=1100)["ok"])
        result = self.registry.accept(self.catalog(2), now=1100)
        self.assertEqual(result["error"], "GPT_SHARE_REPLAY_OR_STALE_SEQUENCE")

    def test_revocation_is_applied(self):
        self.registry.accept(self.catalog(1), now=1100)
        result = self.registry.accept(self.catalog(2, resources=[], revocations=["gpt-node-01"]), now=1100)
        self.assertTrue(result["ok"])
        self.assertEqual(self.registry.status(now=1100)["resources"][0]["status"], "REVOKED")

    def test_expired_catalog_is_rejected(self):
        self.assertEqual(verify_share_catalog(self.catalog(), self.root, now=1600)["error"],
                         "GPT_SHARE_EXPIRED")

    def test_missing_consent_is_rejected(self):
        resource = self.catalog()["resources"][0]
        resource["consent"] = False
        self.assertEqual(verify_share_catalog(self.catalog(resources=[resource]), self.root, now=1100)["error"],
                         "GPT_SHARE_CONSENT_REQUIRED")

    def test_remote_code_is_not_a_catalog_capability(self):
        resource = self.catalog()["resources"][0]
        resource["capabilities"] = ["remote.exec"]
        self.assertEqual(verify_share_catalog(self.catalog(resources=[resource]), self.root, now=1100)["error"],
                         "GPT_SHARE_CAPABILITIES_INVALID")

    def test_http_endpoint_is_rejected(self):
        resource = self.catalog()["resources"][0]
        resource["endpoint"] = "http://node.example"
        self.assertEqual(verify_share_catalog(self.catalog(resources=[resource]), self.root, now=1100)["error"],
                         "GPT_SHARE_RESOURCE_ENDPOINT_INVALID")



if __name__ == "__main__":
    unittest.main()
