import unittest

from scripts.validate_genesis_manifest import validate_manifest


def peer(peer_id: str, operator: str, host: str) -> dict:
    return {
        "peer_id": peer_id,
        "operator_id": operator,
        "multiaddr": f"/dns4/{host}/tcp/4001/p2p/{peer_id}",
        "public_key_ed25519": "a" * 64,
        "descriptor_signature": "b" * 128,
    }


class GenesisManifestContractTests(unittest.TestCase):
    def manifest(self) -> dict:
        return {
            "schema_version": 1,
            "network_id": "iaogpt-sovereign-v1",
            "bootstrap_peers": [
                peer("12D3KooWPeerIdentity000000000001", "operator-a", "seed-a.example.net"),
                peer("12D3KooWPeerIdentity000000000002", "operator-b", "seed-b.example.org"),
            ],
        }

    def test_accepts_two_independent_public_bootstrap_descriptors_structurally(self):
        self.assertEqual(validate_manifest(self.manifest()), [])

    def test_rejects_single_bootstrap_peer(self):
        data = self.manifest()
        data["bootstrap_peers"] = data["bootstrap_peers"][:1]
        self.assertTrue(any("at least two" in item for item in validate_manifest(data)))

    def test_rejects_same_operator(self):
        data = self.manifest()
        data["bootstrap_peers"][1]["operator_id"] = "operator-a"
        self.assertTrue(any("independent operator_id" in item for item in validate_manifest(data)))

    def test_rejects_duplicate_host(self):
        data = self.manifest()
        data["bootstrap_peers"][1]["multiaddr"] = data["bootstrap_peers"][1]["multiaddr"].replace(
            "seed-b.example.org", "seed-a.example.net"
        )
        self.assertTrue(any("host is duplicated" in item for item in validate_manifest(data)))

    def test_rejects_private_address(self):
        data = self.manifest()
        data["bootstrap_peers"][0]["multiaddr"] = "/ip4/192.168.1.10/tcp/4001/p2p/12D3KooWPeerIdentity000000000001"
        self.assertTrue(any("non-global IP space" in item for item in validate_manifest(data)))

    def test_rejects_missing_signature_material(self):
        data = self.manifest()
        data["bootstrap_peers"][0]["descriptor_signature"] = ""
        self.assertTrue(any("descriptor_signature" in item for item in validate_manifest(data)))

    def test_rejects_all_private_ipv4_ranges(self):
        data = self.manifest()
        data["bootstrap_peers"][0]["multiaddr"] = "/ip4/172.31.9.4/tcp/4001/p2p/12D3KooWPeerIdentity000000000001"
        self.assertTrue(any("non-global IP space" in item for item in validate_manifest(data)))

    def test_rejects_ipv6_loopback(self):
        data = self.manifest()
        data["bootstrap_peers"][0]["multiaddr"] = "/ip6/::1/tcp/4001/p2p/12D3KooWPeerIdentity000000000001"
        self.assertTrue(any("non-global IP space" in item for item in validate_manifest(data)))


if __name__ == "__main__":
    unittest.main()
