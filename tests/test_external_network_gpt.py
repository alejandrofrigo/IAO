"""External discovery integration tests for signed IAO-GPT manifests."""
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.external_network import ExternalNetwork
from omega.gpt_federation import create_capability_manifest


class StaticSource:
    name = "test_signed_gpt"

    def __init__(self, record):
        self.record = record

    def discover(self):
        return [self.record]


class ExternalNetworkGptTests(unittest.TestCase):
    def test_signed_gpt_manifest_enriches_inventory_without_enrollment(self):
        key = Ed25519PrivateKey.generate()
        manifest = create_capability_manifest(
            key,
            provider_class="openai_compatible_gateway",
            endpoint="https://gateway.example",
            capabilities=["chat.completions"],
            consent=True,
            now=1000,
        )
        record = {
            "node_id": manifest["node_id"],
            "origin": "https://gateway.example",
            "gpt_capability_manifest": manifest,
        }
        with tempfile.TemporaryDirectory() as directory:
            network = ExternalNetwork(Path(directory), [StaticSource(record)])
            result = network.run_cycle()
            self.assertEqual(result["discovered"], 1)
            registry = network._load_registry()
            candidate = next(iter(registry["candidates"].values()))
            self.assertTrue(candidate["gpt_federation"]["manifest_verified"])
            self.assertEqual(
                candidate["gpt_federation"]["provider_class"],
                "openai_compatible_gateway",
            )
            self.assertEqual(candidate["status"], "DISCOVERED_UNVERIFIED")
            self.assertFalse(candidate["identity_verified"])
            self.assertFalse(candidate["enrolled"])
            self.assertEqual(candidate["granted_capabilities"], [])

    def test_manifest_for_different_node_is_not_trusted(self):
        key = Ed25519PrivateKey.generate()
        manifest = create_capability_manifest(
            key,
            provider_class="iao_federated_node",
            endpoint="https://node.example",
            capabilities=["knowledge.search"],
            consent=True,
            now=1000,
        )
        record = {
            "node_id": "0000000000000000",
            "origin": "https://node.example",
            "gpt_capability_manifest": manifest,
        }
        with tempfile.TemporaryDirectory() as directory:
            network = ExternalNetwork(Path(directory), [StaticSource(record)])
            network.run_cycle()
            candidate = next(iter(network._load_registry()["candidates"].values()))
            self.assertNotIn("gpt_federation", candidate)
            self.assertFalse(candidate["enrolled"])


if __name__ == "__main__":
    unittest.main()
