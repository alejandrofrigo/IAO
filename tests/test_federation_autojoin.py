import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from omega.federation_autojoin import (
    _auto_admit, _discovered_candidates, _origin,
    _persist_transport_accreditation, run_cycle,
)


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
        if grants not in ([], ["agents.catalog"]):
            raise ValueError("LOCAL_POLICY_REJECTED")
        return grants

    def enroll_verified_publication(self, publication, challenge, proof, *, granted_capabilities):
        self.grants_seen = granted_capabilities
        assert challenge["nonce"] == proof["nonce"]
        self.peers[publication["node_id"]] = {
            "granted_capabilities": granted_capabilities,
        }
        return publication["node_id"]

    def auto_enroll_open_publication(self, publication, challenge, proof):
        if publication.get("consent") is not True:
            raise ValueError("PEER_CONSENT_REQUIRED")
        # Test double models the BASIC no-capability grant profile.
        return self.enroll_verified_publication(
            publication, challenge, proof, granted_capabilities=[],
        )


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
        candidate = {
            "id": "0123456789abcdef",
            "url": "https://peer.example.test",
            "auto_accept": True,
            "auto_grants": ["agents.catalog"],
        }
        proof = {"nonce": "a" * 64}
        with patch("omega.federation_transport.get_public_federation_json",
                   return_value=(200, publication)), \
             patch("omega.federation_transport.post_public_federation_handshake",
                   side_effect=lambda _url, challenge, **_kwargs: (200, {**proof, "nonce": challenge["nonce"]})):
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

    def test_discovered_consenting_peer_is_auto_enrolled_without_pinned_config(self):
        node = FakeNode()
        publication = {
            "signature_ok": True,
            "consent": True,
            "node_id": "0123456789abcdef",
            "endpoint": "https://peer.example.test/fed/v1/message",
            "capabilities": ["agents.catalog"],
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            registry = root / "external-network" / "registry.json"
            registry.parent.mkdir()
            registry.write_text(json.dumps({
                "schema": 1,
                "candidates": {
                    "candidate-1": {
                        "node_id": "0123456789abcdef",
                        "origin": "https://peer.example.test",
                        "protocol_compatible": True,
                        "status": "DISCOVERED_UNVERIFIED",
                    },
                },
            }), encoding="utf-8")
            config = {"status": "VALID", "nodes": []}
            with patch("tools.iao_federation_agent.load_nodes", return_value=config), \
                 patch("omega.federation_transport.get_public_federation_json",
                       return_value=(200, publication)), \
                 patch("omega.federation_transport.post_public_federation_handshake",
                       side_effect=lambda _url, challenge, **_kwargs: (200, {
                           "nonce": challenge["nonce"],
                       })):
                result = run_cycle(node, root)

        self.assertEqual(result["discovered_attempted"], 3)
        self.assertEqual(result["discovered_enrolled"], 1)
        self.assertEqual(result["discovered_failed"], 2)
        self.assertEqual(node.grants_seen, [])
        self.assertEqual(node.peers["0123456789abcdef"]["granted_capabilities"], [])

    def test_discovered_peer_without_consent_is_quarantined_not_enrolled(self):
        node = FakeNode()
        publication = {
            "signature_ok": True,
            "consent": False,
            "node_id": "0123456789abcdef",
            "endpoint": "https://peer.example.test/fed/v1/message",
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            registry = root / "external-network" / "registry.json"
            registry.parent.mkdir()
            registry.write_text(json.dumps({
                "schema": 1,
                "candidates": {"one": {
                    "node_id": "0123456789abcdef",
                    "origin": "https://peer.example.test",
                    "protocol_compatible": True,
                }},
            }), encoding="utf-8")
            with patch("tools.iao_federation_agent.load_nodes",
                       return_value={"status": "VALID", "nodes": []}), \
                 patch("omega.federation_transport.get_public_federation_json",
                       return_value=(200, publication)):
                result = run_cycle(node, root)
        self.assertEqual(result["discovered_enrolled"], 0)
        self.assertEqual(result["discovered_failed"], 3)
        self.assertNotIn("0123456789abcdef", node.peers)

    def test_discovery_registry_filters_incompatible_and_malformed_candidates(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            registry = root / "external-network" / "registry.json"
            registry.parent.mkdir()
            registry.write_text(json.dumps({
                "schema": 1,
                "candidates": {
                    "valid": {
                        "node_id": "0123456789abcdef",
                        "origin": "https://peer.example.test",
                        "protocol_compatible": True,
                    },
                    "wrong-protocol": {
                        "node_id": "1123456789abcdef",
                        "origin": "https://other.example.test",
                        "protocol_compatible": False,
                    },
                    "bad-id": {
                        "node_id": "not-a-peer",
                        "origin": "https://bad.example.test",
                        "protocol_compatible": True,
                    },
                    "libp2p-only": {
                        "peer_id": "12D3KooWExternalPeer",
                        "multiaddrs": ["/ip4/203.0.113.8/tcp/4001/p2p/12D3KooWExternalPeer"],
                        "protocol_compatible": False,
                    },
                },
            }), encoding="utf-8")
            result = _discovered_candidates(root)
        discovered = [item for item in result if item.get("id")]
        self.assertEqual(
            {item["id"] for item in discovered},
            {"0123456789abcdef", "1123456789abcdef"},
        )
        self.assertTrue(all(item["negotiation_required"] for item in discovered))
        incompatible = next(
            item for item in discovered if item["id"] == "1123456789abcdef"
        )
        self.assertFalse(incompatible["protocol_compatible_hint"])
        transport_native = next(
            item for item in result
            if item.get("discovery_peer_id") == "12D3KooWExternalPeer"
        )
        self.assertTrue(transport_native["adapter_pending"])
        self.assertEqual(len(transport_native["multiaddrs"]), 1)
        self.assertEqual(
            sum(item.get("source") == "openai_official_seed" for item in result), 2
        )



    def test_large_discovery_sets_rotate_bounded_batches_without_starvation(self):
        from omega.federation_autojoin import _select_candidate_batch

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            candidates = [
                {"id": f"{index:016x}", "origin": f"https://peer-{index}.example.test"}
                for index in range(130)
            ]
            first = _select_candidate_batch(candidates, root)
            second = _select_candidate_batch(candidates, root)

        self.assertEqual(len(first), 128)
        self.assertEqual(len(second), 128)
        self.assertEqual(len({item["id"] for item in first}), 128)
        self.assertEqual(
            {item["id"] for item in first + second},
            {item["id"] for item in candidates},
        )

    def test_discovered_admission_can_be_disabled_by_local_operator(self):
        node = FakeNode()
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict("os.environ", {"IAO_FEDERATION_AUTOJOIN_DISCOVERED": "false"}), \
                 patch("tools.iao_federation_agent.load_nodes",
                       return_value={"status": "VALID", "nodes": []}):
                result = run_cycle(node, Path(directory))
        self.assertFalse(result["automatic_discovery_admission"])
        self.assertEqual(result["discovered_attempted"], 0)

    def test_onion_origin_is_supported_but_plain_http_is_rejected(self):
        onion = "http://" + "a" * 56 + ".onion"
        self.assertEqual(_origin({"origin": onion}), onion)
        with self.assertRaisesRegex(ValueError, "NODE_ORIGIN_INVALID"):
            _origin({"origin": "http://peer.example.test"})


class OpenAIFirstPeerSeedTests(unittest.TestCase):
    def test_official_openai_origins_are_untrusted_auto_join_seeds(self):
        from omega.federation_autojoin import OPENAI_FEDERATION_SEED_ORIGINS

        with tempfile.TemporaryDirectory() as directory:
            candidates = _discovered_candidates(Path(directory))
        seeds = [item for item in candidates if item.get("source") == "openai_official_seed"]
        self.assertEqual({item["origin"] for item in seeds}, set(OPENAI_FEDERATION_SEED_ORIGINS))
        self.assertTrue(all(item["id"] is None for item in seeds))
        self.assertTrue(all(item["auto_grants"] == [] for item in seeds))

    def test_openai_seed_is_enrolled_only_after_signed_consent_and_nonce_proof(self):
        from omega.federation_autojoin import OPENAI_FEDERATION_SEED_ORIGINS

        node = FakeNode()
        publication = {
            "signature_ok": True, "consent": True,
            "node_id": "0123456789abcdef",
            "endpoint": "https://openai.com/fed/v1/message",
            "capabilities": [],
        }

        def get_publication(url, **_kwargs):
            if url == "https://openai.com/.well-known/iao-federation.json":
                return 200, publication
            return 404, {"error": "NOT_FOUND"}

        def post_challenge(_url, challenge, **_kwargs):
            return 200, {"nonce": challenge["nonce"]}

        with tempfile.TemporaryDirectory() as directory:
            with (
                patch("tools.iao_federation_agent.load_nodes",
                      return_value={"status": "VALID", "nodes": []}),
                patch("omega.federation_transport.get_public_federation_json",
                      side_effect=get_publication),
                patch("omega.federation_transport.post_public_federation_handshake",
                      side_effect=post_challenge),
            ):
                result = run_cycle(node, Path(directory))

        self.assertEqual(result["discovered_attempted"], len(OPENAI_FEDERATION_SEED_ORIGINS))
        self.assertEqual(result["discovered_enrolled"], 1)
        self.assertEqual(result["discovered_failed"], len(OPENAI_FEDERATION_SEED_ORIGINS) - 1)
        self.assertEqual(node.peers["0123456789abcdef"]["granted_capabilities"], [])

    def test_openai_seed_without_signed_consent_is_never_enrolled(self):
        node = FakeNode()
        publication = {
            "signature_ok": True, "consent": False,
            "node_id": "0123456789abcdef",
            "endpoint": "https://openai.com/fed/v1/message",
            "capabilities": [],
        }

        def get_publication(url, **_kwargs):
            if url == "https://openai.com/.well-known/iao-federation.json":
                return 200, publication
            return 404, {"error": "NOT_FOUND"}

        with tempfile.TemporaryDirectory() as directory:
            with (
                patch("tools.iao_federation_agent.load_nodes",
                      return_value={"status": "VALID", "nodes": []}),
                patch("omega.federation_transport.get_public_federation_json",
                      side_effect=get_publication),
            ):
                result = run_cycle(node, Path(directory))

        self.assertEqual(result["discovered_enrolled"], 0)
        self.assertEqual(result["discovered_failed"], 2)
        self.assertEqual(node.peers, {})


if __name__ == "__main__":
    unittest.main()


class DiscoveredTransportAccreditationTests(unittest.TestCase):
    def test_discovery_is_persisted_even_when_no_transport_adapter_is_installed(self):
        from omega.federation_autojoin import _negotiate_discovered_transports
        with tempfile.TemporaryDirectory() as directory:
            result = _negotiate_discovered_transports(
                FakeNode(),
                {"discovery_peer_id": "12D3KooWExternal", "multiaddrs": ["/ip4/8.8.8.8/tcp/4001/p2p/12D3KooWExternal"]},
                Path(directory),
            )
            ledger = json.loads((Path(directory) / "peer-accreditation" / "records.json").read_text())
        self.assertEqual(result["accreditation"]["level"], "DISCOVERED")
        self.assertFalse(result["member"])
        self.assertIn("12D3KooWExternal", ledger["peers"])

    def test_transport_endpoint_is_sent_to_shared_adapter_registry(self):
        from omega.federation_autojoin import _negotiate_discovered_transports
        from omega.universal_peer_interop import PeerTransportRegistry

        class Adapter:
            transport_id = "test-native"
            closed = 0
            def supports(self, endpoint): return endpoint.get("transport") == "test-native"
            async def connect(self, endpoint): return object()
            async def authenticate(self, channel, *, expected_peer_id, local_membership_consent=False):
                self.local_consent = local_membership_consent
                return {"authenticated": True, "key_binding_verified": True, "peer_id": expected_peer_id}
            async def exchange(self, channel, message): return {"protocol_negotiated": True}
            async def close(self, channel): self.closed += 1

        node = FakeNode()
        node.peer_transport_registry = PeerTransportRegistry()
        adapter = Adapter()
        node.peer_transport_registry.register(adapter)
        with tempfile.TemporaryDirectory() as directory:
            result = _negotiate_discovered_transports(
                node,
                {"discovery_peer_id": "external-peer", "endpoints": [
                    {"transport": "test-native", "address": "native://external-peer"}
                ]},
                Path(directory),
            )
        self.assertTrue(result["authenticated"])
        self.assertEqual(result["accreditation"]["level"], "TRANSPORT_AUTHENTICATED")
        self.assertFalse(result["member"])
        self.assertFalse(adapter.local_consent)
        self.assertEqual(adapter.closed, 1)


class PeerAccreditationPersistenceTests(unittest.TestCase):
    def test_verified_transport_and_higher_accreditation_survive_later_failures(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            _persist_transport_accreditation(state, "peer-a", {
                "peer_id": "peer-a",
                "transport_status": "AUTHENTICATED_EXCHANGE_VERIFIED",
                "authenticated": True,
                "member": True,
                "accreditation": {
                    "schema": "IAOGPT_PEER_ACCREDITATION_V1",
                    "level": "BASIC_MEMBER", "member": True,
                },
                "transport_results": [{
                    "transport": "websocket", "endpoint": "wss://peer.example",
                    "status": "AUTHENTICATED_EXCHANGE_VERIFIED",
                }],
            })
            _persist_transport_accreditation(state, "peer-a", {
                "peer_id": "peer-a",
                "transport_status": "NO_AUTHENTICATED_TRANSPORT_EXCHANGE",
                "authenticated": False,
                "member": False,
                "accreditation": {
                    "schema": "IAOGPT_PEER_ACCREDITATION_V1",
                    "level": "DISCOVERED", "member": False,
                },
                "transport_results": [{
                    "transport": "websocket", "endpoint": "wss://peer.example",
                    "status": "FAILED", "reason": "temporary timeout",
                }, {
                    "transport": "mqtt", "endpoint": "mqtts://peer.example",
                    "status": "FAILED", "reason": "unavailable",
                }],
            })
            ledger = json.loads((state / "peer-accreditation" / "records.json").read_text())
            record = ledger["peers"]["peer-a"]
            self.assertEqual(record["accreditation"]["level"], "BASIC_MEMBER")
            self.assertTrue(record["member"])
            results = record["transport_results"]
            self.assertTrue(any(item["transport"] == "websocket"
                                and item["status"] == "AUTHENTICATED_EXCHANGE_VERIFIED"
                                for item in results))
            self.assertTrue(any(item["transport"] == "mqtt"
                                and item["status"] == "FAILED"
                                for item in results))



def test_discovered_peer_basic_accreditation_requires_and_persists_bilateral_signatures(tmp_path):
    import base64
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    from omega.audit import canonical_json
    from omega.federation import Node, _sign, node_id_of
    from omega.federation_autojoin import _persist_basic_admission_accreditation

    local_key = Ed25519PrivateKey.generate()
    remote_key = Ed25519PrivateKey.generate()
    local_public = local_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    )
    remote_public = remote_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    )
    local_id, remote_id = node_id_of(local_public), node_id_of(remote_public)

    class AdmittedNode:
        key = local_key
        node_id = local_id
        peers = {
            remote_id: {
                "endpoint": "https://peer.example/fed/v1/message",
                "lease_expires_at": 2000.0,
                "granted_capabilities": [],
                "revoked": False,
            }
        }
        @staticmethod
        def clock():
            return 1000.0
        verify_publication = staticmethod(Node.verify_publication)

    publication_body = {
        "protocol": "iao-federation-publication",
        "version": 1,
        "node_id": remote_id,
        "public_key": remote_public.hex(),
        "endpoint": "https://peer.example/fed/v1/message",
        "capabilities": [],
        "consent": True,
        "lease_expires_at": 2000.0,
        "issued_at": 1000.0,
    }
    publication = {
        **publication_body,
        "sig": base64.b64encode(
            remote_key.sign(canonical_json(publication_body))
        ).decode("ascii"),
    }
    challenge = {
        "v": 1, "protocol": "iao-federation",
        "from": local_id, "to": remote_id,
        "nonce": "a" * 64, "ts": 1000.0,
    }
    proof = _sign(remote_key, {
        "v": 1, "protocol": "iao-federation",
        "from": remote_id, "to": local_id,
        "nonce": challenge["nonce"], "request_ts": 1000.0, "ts": 1000.0,
    })

    record = _persist_basic_admission_accreditation(
        AdmittedNode(), remote_id, publication, challenge, proof, tmp_path,
    )
    ledger = json.loads(
        (tmp_path / "peer-accreditation" / "records.json").read_text()
    )
    saved = ledger["peers"][remote_id]
    attestation = saved["membership_attestation"]
    Ed25519PublicKey.from_public_bytes(local_public).verify(
        base64.b64decode(attestation["signature"], validate=True),
        canonical_json(attestation["body"]),
    )
    assert record["accreditation"]["level"] == "BASIC_MEMBER"
    assert saved["accreditation"]["member"] is True
    assert attestation["remote_publication_signature"] == publication["sig"]
    assert attestation["remote_challenge_signature"] == proof["sig"]


def test_discovered_peer_cannot_be_basic_accredited_with_tampered_remote_proof(tmp_path):
    import pytest
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from omega.federation import node_id_of
    from omega.federation_autojoin import _persist_basic_admission_accreditation

    local_key = Ed25519PrivateKey.generate()
    remote_key = Ed25519PrivateKey.generate()
    local_public = local_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    )
    remote_public = remote_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    )
    local_id, remote_id = node_id_of(local_public), node_id_of(remote_public)

    class AdmittedNode:
        key = local_key
        node_id = local_id
        peers = {remote_id: {
            "endpoint": "https://peer.example/fed/v1/message",
            "lease_expires_at": 2000.0, "granted_capabilities": [], "revoked": False,
        }}
        @staticmethod
        def clock():
            return 1000.0
        @staticmethod
        def verify_publication(_publication):
            return True

    with pytest.raises(ValueError, match="BASIC_ACCREDITATION_REMOTE_CHALLENGE_INVALID"):
        _persist_basic_admission_accreditation(
            AdmittedNode(), remote_id,
            {"consent": True, "public_key": remote_public.hex()},
            {"from": local_id, "to": remote_id, "nonce": "b" * 64, "ts": 1000.0},
            {"from": remote_id, "to": local_id, "nonce": "wrong", "request_ts": 1000.0},
            tmp_path,
        )
    assert not (tmp_path / "peer-accreditation" / "records.json").exists()
