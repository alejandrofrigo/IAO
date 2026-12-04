import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from omega.federation_autojoin import _auto_admit, run_cycle


class FakeNode:
    node_id = "aaaaaaaaaaaaaaaa"

    def __init__(self):
        self.peers = {}
        self.grants_seen = None

    @staticmethod
    def verify_publication(publication):
        return publication.get("signature_ok") is True

    @staticmethod
    def clock():
        return 1000.0

    def _clean_grants(self, grants):
        if grants != ["agents.catalog"]:
            raise ValueError("LOCAL_POLICY_REJECTED")
        return grants

    def enroll_verified_publication(self, publication, challenge, proof, *, granted_capabilities):
        self.grants_seen = granted_capabilities
        assert challenge["nonce"] == proof["nonce"]
        return publication["node_id"]


class AutomaticFederationAdmissionTests(unittest.TestCase):
    def test_candidate_without_local_auto_accept_policy_is_not_enrolled(self):
        class MustNotEnroll:
            peers = {}

        with tempfile.TemporaryDirectory() as directory:
            configured = {
                "status": "VALID",
                "nodes": [{
                    "precheck": "URL_ACCEPTED",
                    "id": "0123456789abcdef",
                    "url": "https://peer.example.test",
                    "auto_accept": False,
                    "auto_grants": ["agents.catalog"],
                }],
            }
            with patch("tools.iao_federation_agent.load_nodes", return_value=configured):
                result = run_cycle(MustNotEnroll(), Path(directory))
            self.assertEqual(result["status"], "COMPLETED")
            self.assertEqual(result["enrolled"], 0)
            self.assertEqual(result["pending_policy"], 1)

    def test_opted_in_candidate_is_automatically_enrolled_after_crypto_checks(self):
        node = FakeNode()
        publication = {
            "signature_ok": True,
            "consent": True,
            "node_id": "0123456789abcdef",
            "endpoint": "https://peer.example.test/fed/v1/message",
            "capabilities": ["agents.catalog"],
        }
        proof = {"nonce": "a" * 64}
        candidate = {
            "id": "0123456789abcdef",
            "url": "https://peer.example.test",
            "auto_accept": True,
            "auto_grants": ["agents.catalog"],
        }
        with patch("omega.federation_transport.get_public_federation_json",
                   return_value=(200, publication)), \
             patch("omega.federation_transport.post_public_federation_handshake",
                   side_effect=lambda _url, challenge: (200, {"nonce": challenge["nonce"]})):
            accepted = _auto_admit(node, candidate, Path("."))
        self.assertEqual(accepted, "0123456789abcdef")
        self.assertEqual(node.grants_seen, ["agents.catalog"])

    def test_remote_without_explicit_consent_is_rejected(self):
        node = FakeNode()
        publication = {
            "signature_ok": True,
            "consent": False,
            "node_id": "0123456789abcdef",
            "endpoint": "https://peer.example.test/fed/v1/message",
        }
        candidate = {
            "id": "0123456789abcdef",
            "url": "https://peer.example.test",
            "auto_accept": True,
            "auto_grants": ["agents.catalog"],
        }
        with patch("omega.federation_transport.get_public_federation_json",
                   return_value=(200, publication)):
            with self.assertRaisesRegex(ValueError, "REMOTE_OPERATOR_CONSENT_REQUIRED"):
                _auto_admit(node, candidate, Path("."))

    def test_discovered_consenting_candidates_are_auto_admitted_with_bounded_read_only_grants(self):
        class PeerNode:
            peers = {}

        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            inventory = state / "external-network"
            inventory.mkdir()
            (inventory / "registry.json").write_text(json.dumps({
                "schema": 1,
                "candidates": {
                    "candidate": {
                        "node_id": "0123456789abcdef",
                        "origin": "https://discovered.example.test",
                        "source": "signed_https_directories",
                        "status": "DISCOVERED_UNVERIFIED",
                    }
                },
            }), encoding="utf-8")
            with patch("tools.iao_federation_agent.load_nodes",
                       return_value={"status": "MISSING", "nodes": [], "ignored": 0}), \
                 patch("omega.federation_autojoin._auto_admit",
                       return_value="0123456789abcdef") as admit, \
                 patch.dict("os.environ", {"IAO_FEDERATION_AUTO_ACCEPT_DISCOVERED": "true"}, clear=False):
                result = run_cycle(PeerNode(), state)
            self.assertEqual(result["enrolled"], 1)
            self.assertTrue(result["discovered_admission_enabled"])
            self.assertEqual(admit.call_args.args[1]["auto_grants"], [
                "agents.catalog", "skills.catalog", "providers.catalog",
            ])

    def test_auto_grants_must_be_in_local_read_only_registry(self):
        node = FakeNode()
        publication = {
            "signature_ok": True,
            "consent": True,
            "node_id": "0123456789abcdef",
            "endpoint": "https://peer.example.test/fed/v1/message",
        }
        candidate = {
            "id": "0123456789abcdef",
            "url": "https://peer.example.test",
            "auto_accept": True,
            "auto_grants": ["shell.execute"],
        }
        with patch("omega.federation_transport.get_public_federation_json",
                   return_value=(200, publication)):
            with self.assertRaisesRegex(ValueError, "LOCAL_POLICY_REJECTED"):
                _auto_admit(node, candidate, Path("."))


if __name__ == "__main__":
    unittest.main()
