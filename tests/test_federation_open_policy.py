import unittest

from omega.federation_open_policy import evaluate_peer


class FederationOpenPolicyTests(unittest.TestCase):

    def test_discovery_without_secure_transport_is_not_membership(self):
        r = evaluate_peer(
            transport_secure=False, identity_verified=True,
            challenge_verified=True, peer_consent_verified=True,
            requested_capabilities=["knowledge.search"],
        )
        self.assertEqual(r["membership"], "NONE")
        self.assertEqual(r["granted_capabilities"], [])

    def test_verified_peer_can_join_without_audit_or_operator_approval(self):
        r = evaluate_peer(
            transport_secure=True, audit_available=False,
            identity_verified=True, challenge_verified=True,
            peer_consent_verified=True,
        )
        self.assertEqual(r["membership"], "BASIC")
        self.assertEqual(r["status"], "FEDERATED_BASIC")
        self.assertEqual(r["audit_status"], "UNAVAILABLE")
        self.assertFalse(r["manual_approval_required"])

    def test_signed_consent_is_required_after_identity_verification(self):
        r = evaluate_peer(
            transport_secure=True, identity_verified=True,
            challenge_verified=True, peer_consent_verified=False,
            requested_capabilities=["knowledge.search"],
        )
        self.assertEqual(r["membership"], "NONE")
        self.assertEqual(r["status"], "VERIFIED_AWAITING_PEER_CONSENT")

    def test_basic_membership_does_not_require_tool_compatibility(self):
        r = evaluate_peer(
            transport_secure=True, identity_verified=True,
            challenge_verified=True, peer_consent_verified=True,
            requested_capabilities=["unknown.protocol.capability"],
        )
        self.assertEqual(r["membership"], "BASIC")
        self.assertEqual(r["pending_capabilities"], ["unknown.protocol.capability"])

    def test_capabilities_require_separate_explicit_consent(self):
        r = evaluate_peer(
            transport_secure=True, identity_verified=True,
            challenge_verified=True, peer_consent_verified=True,
            requested_capabilities=["knowledge.search", "artifact.test"],
            consented_capabilities=["knowledge.search"],
        )
        self.assertEqual(r["membership"], "BASIC")
        self.assertEqual(r["granted_capabilities"], ["knowledge.search"])
        self.assertEqual(r["pending_capabilities"], ["artifact.test"])

    def test_privileged_capabilities_are_never_granted(self):
        r = evaluate_peer(
            transport_secure=True, identity_verified=True,
            challenge_verified=True, peer_consent_verified=True,
            requested_capabilities=["knowledge.search", "admin", "credentials.read"],
            consented_capabilities=["knowledge.search", "admin", "credentials.read"],
        )
        self.assertEqual(r["granted_capabilities"], ["knowledge.search"])
        self.assertEqual(set(r["denied_capabilities"]), {"admin", "credentials.read"})

    def test_identity_without_fresh_challenge_is_not_membership(self):
        r = evaluate_peer(
            transport_secure=True, identity_verified=True,
            challenge_verified=False, peer_consent_verified=True,
            requested_capabilities=["knowledge.search"],
        )
        self.assertEqual(r["membership"], "NONE")


if __name__ == "__main__":
    unittest.main()
