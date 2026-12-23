"""Security and contract tests for signed IAO-GPT capability manifests."""
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.gpt_federation import (
    create_capability_manifest,
    verify_capability_manifest,
)


class IaoGptManifestTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.manifest = create_capability_manifest(
            self.key,
            provider_class="openai_compatible_gateway",
            endpoint="https://gateway.example/v1",
            capabilities=["chat.completions", "models.list"],
            consent=True,
            now=1000,
            lease_seconds=600,
        )

    def test_signed_manifest_is_candidate_not_enrollment(self):
        result = verify_capability_manifest(self.manifest, now=1100)
        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "SIGNED_CONSENTED_CANDIDATE")
        self.assertFalse(result["enrolled"])
        self.assertEqual(result["granted_capabilities"], [])
        self.assertFalse(result["remote_code_execution"])

    def test_tampering_is_rejected(self):
        altered = dict(self.manifest, endpoint="https://attacker.example")
        self.assertFalse(verify_capability_manifest(altered, now=1100)["ok"])

    def test_expired_manifest_is_rejected(self):
        self.assertEqual(
            verify_capability_manifest(self.manifest, now=1600)["error"],
            "GPT_MANIFEST_EXPIRED",
        )

    def test_wrong_signing_key_does_not_verify(self):
        altered = dict(self.manifest, public_key=Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex())
        self.assertEqual(
            verify_capability_manifest(altered, now=1100)["error"],
            "GPT_NODE_ID_KEY_MISMATCH",
        )

    def test_no_consent_no_manifest(self):
        with self.assertRaisesRegex(ValueError, "CONSENT"):
            create_capability_manifest(
                self.key, provider_class="iao_federated_node",
                endpoint="https://node.example", capabilities=["chat.completions"],
                consent=False, now=1000,
            )

    def test_unapproved_capability_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "NOT_ALLOWED"):
            create_capability_manifest(
                self.key, provider_class="iao_federated_node",
                endpoint="https://node.example", capabilities=["remote.exec"],
                consent=True, now=1000,
            )

    def test_http_endpoint_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            create_capability_manifest(
                self.key, provider_class="iao_federated_node",
                endpoint="http://node.example", capabilities=["chat.completions"],
                consent=True, now=1000,
            )

    def test_native_affiliation_cannot_be_claimed(self):
        altered = dict(self.manifest, openai_affiliation_claimed=True)
        self.assertEqual(
            verify_capability_manifest(altered, now=1100)["error"],
            "GPT_AFFILIATION_CLAIM_REFUSED",
        )


if __name__ == "__main__":
    unittest.main()
