import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from omega.ecc_federation_adapter import register_repository_catalog
from omega.federation import Node
from omega.federation_identity import load_or_create_key
from omega.store import Store
from omega.tools.registry import ToolRegistry
from tools.ecc_federation_enroll import accept_peer


class ExplicitECCFederationAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.root = self.base / "ECC"
        (self.root / "agents").mkdir(parents=True)
        (self.root / "skills").mkdir()
        self.state = self.base / "state"
        self.state.mkdir()
        load_or_create_key(self.state / "federation-node-ed25519.key")
        self.old_audit_key = os.environ.get("AUDIT_HMAC_KEY")
        self.old_agents = os.environ.get("IAO_ECC_EXPORT_AGENTS")
        os.environ["AUDIT_HMAC_KEY"] = "test-audit-key-material-32-bytes-minimum"
        os.environ["IAO_ECC_EXPORT_AGENTS"] = "*"
        self.remote_store = Store(self.base / "remote.db", audit_key=b"r" * 32)
        self.remote_registry = ToolRegistry()
        self.remote_caps = register_repository_catalog(
            self.remote_registry, self.root, namespace="iao",
            export_agents=["*"],
        )
        self.remote = Node(
            self.remote_store, self.remote_registry,
            served=frozenset(self.remote_caps),
        )
        self.origin = "https://ecc-node.example.test"

    def tearDown(self):
        self.remote_store.close()
        if self.old_audit_key is None:
            os.environ.pop("AUDIT_HMAC_KEY", None)
        else:
            os.environ["AUDIT_HMAC_KEY"] = self.old_audit_key
        if self.old_agents is None:
            os.environ.pop("IAO_ECC_EXPORT_AGENTS", None)
        else:
            os.environ["IAO_ECC_EXPORT_AGENTS"] = self.old_agents
        self.tmp.cleanup()

    def _accept(self, expected=None):
        publication = self.remote.identity_publication(
            self.origin + "/fed/v1/message",
            capabilities=sorted(self.remote.served),
            lease_seconds=1800, consent=True,
        )

        def challenge(_url, payload):
            return self.remote.answer_challenge(
                json.dumps(payload, sort_keys=True).encode("utf-8")
            )

        with patch(
            "tools.ecc_federation_enroll._publication",
            return_value=publication,
        ), patch(
            "tools.ecc_federation_enroll.post_public_federation_handshake",
            side_effect=challenge,
        ):
            return accept_peer(
                namespace="ecc", repository_root=self.root,
                state_dir=self.state, remote_origin=self.origin,
                expected_node_id=expected or self.remote.node_id,
                grants=["agents.catalog"],
            )

    def test_acceptance_requires_remote_signed_publication_and_persists_local_peer(self):
        result = self._accept()
        self.assertEqual(result["status"], "LOCAL_ACCEPTANCE_PERSISTED")
        self.assertFalse(result["remote_side_accepted"])
        self.assertTrue(result["restart_required"])
        peers = json.loads((self.state / "peers.json").read_text())
        self.assertEqual(peers["peers"][0]["peer_id"], self.remote.node_id)
        self.assertEqual(peers["peers"][0]["granted_capabilities"], ["agents.catalog"])

    def test_acceptance_requires_out_of_band_node_id_pin(self):
        with self.assertRaisesRegex(ValueError, "REMOTE_NODE_ID_PIN_MISMATCH"):
            self._accept("0000000000000000")

    def test_acceptance_rejects_missing_local_operator_audit_key(self):
        os.environ.pop("AUDIT_HMAC_KEY", None)
        with self.assertRaisesRegex(ValueError, "AUDIT_HMAC_KEY_REQUIRED"):
            self._accept()


if __name__ == "__main__":
    unittest.main()
