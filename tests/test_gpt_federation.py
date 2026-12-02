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



class IaoGptAdmissionRequestTests(unittest.TestCase):
    def setUp(self):
        from omega.gpt_federation import create_join_request
        self.node_key = Ed25519PrivateKey.generate()
        self.manifest = create_capability_manifest(
            self.node_key, provider_class="iao_federated_node",
            endpoint="https://iao.example/fed/v1",
            capabilities=["chat.completions", "knowledge.search"],
            consent=True, now=2000, lease_seconds=1800,
        )
        self.request = create_join_request(
            self.node_key, self.manifest,
            requested_capabilities=["chat.completions"],
            now=2100, ttl_seconds=300,
        )

    def test_request_is_verified_but_not_implicitly_enrolled(self):
        from omega.gpt_federation import verify_join_request
        result = verify_join_request(self.request, now=2200)
        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "ADMISSION_REQUEST_VERIFIED")
        self.assertFalse(result["enrolled"])
        self.assertEqual(result["granted_capabilities"], [])
        self.assertEqual(result["requested_capabilities"], ["chat.completions"])

    def test_request_tampering_is_rejected(self):
        from omega.gpt_federation import verify_join_request
        altered = dict(self.request, target_network="other")
        self.assertEqual(
            verify_join_request(altered, now=2200)["error"],
            "GPT_JOIN_TARGET_INVALID",
        )

    def test_unadvertised_capability_cannot_be_requested(self):
        from omega.gpt_federation import create_join_request
        with self.assertRaisesRegex(ValueError, "NOT_ADVERTISED"):
            create_join_request(
                self.node_key, self.manifest,
                requested_capabilities=["remote.exec"], now=2100,
            )

    def test_only_gpt_root_signed_admission_receipt_confirms_join(self):
        from omega.gpt_federation import _canonical, verify_admission_receipt
        gpt_root = Ed25519PrivateKey.generate()
        body = {
            "schema": "gpt-iao-node-admission", "version": 1,
            "decision": "accepted",
            "request_id": self.request["request_id"],
            "node_id": self.request["node_id"],
            "granted_capabilities": ["chat.completions"],
            "issued_at": 2200, "expires_at": 3000,
        }
        receipt = {
            **body,
            "signature": __import__("base64").b64encode(
                gpt_root.sign(_canonical(body))
            ).decode("ascii"),
        }
        result = verify_admission_receipt(
            receipt,
            gpt_root_public_key_hex=gpt_root.public_key().public_bytes_raw().hex(),
            expected_request=self.request, now=2300,
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "GPT_ADMITTED")
        self.assertTrue(result["enrolled"])
        self.assertEqual(result["granted_capabilities"], ["chat.completions"])

    def test_receipt_cannot_grant_unrequested_capability(self):
        from omega.gpt_federation import _canonical, verify_admission_receipt
        gpt_root = Ed25519PrivateKey.generate()
        body = {
            "schema": "gpt-iao-node-admission", "version": 1,
            "decision": "accepted",
            "request_id": self.request["request_id"],
            "node_id": self.request["node_id"],
            "granted_capabilities": ["knowledge.search"],
            "issued_at": 2200, "expires_at": 3000,
        }
        receipt = {
            **body,
            "signature": __import__("base64").b64encode(
                gpt_root.sign(_canonical(body))
            ).decode("ascii"),
        }
        result = verify_admission_receipt(
            receipt,
            gpt_root_public_key_hex=gpt_root.public_key().public_bytes_raw().hex(),
            expected_request=self.request, now=2300,
        )
        self.assertEqual(result["error"], "GPT_ADMISSION_CAPABILITIES_INVALID")
