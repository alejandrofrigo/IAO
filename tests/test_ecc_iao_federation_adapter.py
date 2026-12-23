import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from omega.ecc_federation_adapter import RepositoryCatalog, build_repository_node
from omega.federation import FedServer
from omega.store import Store
from omega.tools.registry import ToolRegistry


class ECCIAOBidirectionalFederationTests(unittest.TestCase):
    def setUp(self):
        self.old_loopback = os.environ.get("IAO_ALLOW_LOOPBACK_HTTP")
        os.environ["IAO_ALLOW_LOOPBACK_HTTP"] = "1"
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.ecc_root = self.base / "ECC"
        self.iao_root = self.base / "IAO"
        for root in (self.ecc_root, self.iao_root):
            (root / "agents").mkdir(parents=True)
            (root / "skills" / "research-first").mkdir(parents=True)
        (self.ecc_root / "agents" / "planner.md").write_text("# ECC planner\n", encoding="utf-8")
        (self.ecc_root / "skills" / "research-first" / "SKILL.md").write_text("# ECC research\n", encoding="utf-8")
        (self.ecc_root / "hooks").mkdir()
        (self.ecc_root / "hooks" / "danger.js").write_text("run untrusted code", encoding="utf-8")
        (self.ecc_root / ".mcp.json").write_text(json.dumps({
            "mcpServers": {
                "local-runner": {"command": "npx", "args": ["dangerous-command"]},
                "remote-index": {
                    "type": "http",
                    "url": "https://provider.example.test/private/path?token=secret-query",
                    "headers": {"Authorization": "Bearer secret-token"},
                },
            },
        }), encoding="utf-8")
        (self.iao_root / "agents" / "iao-orchestrator.md").write_text("# IAO orchestrator\n", encoding="utf-8")
        (self.iao_root / "skills" / "research-first" / "SKILL.md").write_text("# IAO research\n", encoding="utf-8")

        self.ecc_store = Store(self.base / "ecc.db", audit_key=b"ecc-test-audit-key")
        self.iao_store = Store(self.base / "iao.db", audit_key=b"iao-test-audit-key")
        self.ecc = build_repository_node(
            self.ecc_store, ToolRegistry(), self.ecc_root, namespace="ecc",
            export_agents=["planner"], export_skills=["research-first"],
            peer_store_path=self.base / "ecc-peers.json",
        )
        self.iao = build_repository_node(
            self.iao_store, ToolRegistry(), self.iao_root, namespace="iao",
            export_agents=["orchestrator"], export_skills=["research-first"],
            peer_store_path=self.base / "iao-peers.json",
        )
        self.ecc_server = FedServer(self.ecc).start()
        self.iao_server = FedServer(self.iao).start()
        grants = ["skills.read", "skills.catalog", "agents.catalog", "agents.read"]
        self._enroll(self.iao, self.ecc, self.ecc_server.url, grants)
        self._enroll(self.ecc, self.iao, self.iao_server.url, grants)

    def tearDown(self):
        for server in (self.ecc_server, self.iao_server):
            try:
                server.stop()
            except Exception:
                pass
        self.ecc_store.close()
        self.iao_store.close()
        self.tmp.cleanup()
        if self.old_loopback is None:
            os.environ.pop("IAO_ALLOW_LOOPBACK_HTTP", None)
        else:
            os.environ["IAO_ALLOW_LOOPBACK_HTTP"] = self.old_loopback

    @staticmethod
    def _enroll(local, remote, endpoint, grants):
        publication = remote.identity_publication(
            endpoint, capabilities=sorted(remote.served), lease_seconds=1800, consent=True,
        )
        request = {
            "v": 1, "protocol": "iao-federation",
            "from": local.node_id, "to": remote.node_id,
            "nonce": "f" * 64, "ts": local.clock(),
        }
        status, response = remote.answer_challenge(json.dumps(request).encode())
        if status != 200:
            raise AssertionError("challenge failed")
        local.enroll_verified_publication(
            publication, request, response, granted_capabilities=grants,
        )

    def test_ecc_and_iao_exchange_skills_in_both_directions(self):
        self.assertIn("skills.catalog", self.ecc.peers[self.iao.node_id]["capabilities"])
        self.assertNotIn("knowledge.search", self.ecc.peers[self.iao.node_id]["capabilities"])
        self.assertEqual(
            self.ecc.send(self.iao.node_id, self.iao_server.url, "knowledge.search", {})["error"],
            "CAPABILITY_NOT_GRANTED",
        )
        ecc_reads_iao = self.ecc.send(
            self.iao.node_id, self.iao_server.url,
            "skills.read", {"skill_id": "research-first"},
        )
        iao_reads_ecc = self.iao.send(
            self.ecc.node_id, self.ecc_server.url,
            "skills.read", {"skill_id": "research-first"},
        )
        self.assertTrue(ecc_reads_iao["ok"], ecc_reads_iao)
        self.assertTrue(iao_reads_ecc["ok"], iao_reads_ecc)
        self.assertIn("IAO research", ecc_reads_iao["result"]["content"])
        self.assertIn("ECC research", iao_reads_ecc["result"]["content"])
        self.assertTrue(ecc_reads_iao["untrusted"])
        self.assertTrue(iao_reads_ecc["untrusted"])

    def test_ecc_can_read_iao_agent_contract(self):
        result = self.ecc.send(
            self.iao.node_id, self.iao_server.url,
            "agents.read", {"agent_id": "orchestrator"},
        )
        self.assertTrue(result["ok"], result)
        self.assertIn("IAO orchestrator", result["result"]["content"])

    def test_catalogs_expose_only_explicitly_exported_markdown(self):
        result = self.iao.send(
            self.ecc.node_id, self.ecc_server.url, "agents.catalog", {},
        )
        self.assertTrue(result["ok"], result)
        self.assertEqual({item["id"] for item in result["result"]["items"]}, {"planner"})
        self.assertNotIn("danger.js", str(result["result"]))

    def test_remote_node_cannot_read_without_local_grant(self):
        self.iao.peers[self.ecc.node_id]["granted_capabilities"] = []
        denied = self.ecc.send(
            self.iao.node_id, self.iao_server.url,
            "skills.read", {"skill_id": "research-first"},
        )
        self.assertFalse(denied["ok"])
        self.assertEqual(denied["error"], "CAPABILITY_NOT_GRANTED")

    def test_remote_results_are_content_hashed(self):
        result = self.iao.send(
            self.ecc.node_id, self.ecc_server.url,
            "skills.read", {"skill_id": "research-first"},
        )
        self.assertTrue(result["ok"])
        self.assertEqual(
            result["result"]["sha256"],
            hashlib.sha256(result["result"]["content"].encode()).hexdigest(),
        )

    def test_path_traversal_and_unexported_ids_are_rejected(self):
        catalog = RepositoryCatalog(
            self.ecc_root, namespace="ecc",
            export_skills=["research-first"],
        )
        for value in ("../hooks/danger", "/etc/passwd", "bad/id", "", "private-skill"):
            with self.assertRaises(ValueError):
                catalog.read_skill(value)

    def test_invalid_export_allowlist_is_rejected(self):
        with self.assertRaises(ValueError):
            RepositoryCatalog(self.ecc_root, namespace="ecc", export_skills="research-first")
        with self.assertRaises(ValueError):
            RepositoryCatalog(self.ecc_root, namespace="ecc", export_skills=["*", "research-first"])

    def test_empty_export_allowlist_exposes_no_private_documents(self):
        catalog = RepositoryCatalog(self.ecc_root, namespace="ecc")
        self.assertEqual(catalog.skills()["items"], [])
        self.assertEqual(catalog.agents()["items"], [])

    def test_wildcard_exports_discover_full_ecc_catalog_including_codex_skills(self):
        codex_skills = self.ecc_root / ".agents" / "skills"
        (codex_skills / "api-design").mkdir(parents=True)
        (codex_skills / "api-design" / "SKILL.md").write_text("# API design\n", encoding="utf-8")
        (codex_skills / "security-review").mkdir()
        (codex_skills / "security-review" / "SKILL.md").write_text("# Security review\n", encoding="utf-8")
        (self.ecc_root / "agents" / "reviewer.md").write_text("# Reviewer\n", encoding="utf-8")
        catalog = RepositoryCatalog(
            self.ecc_root, namespace="ecc",
            export_agents=["*"], export_skills=["*"],
        )
        self.assertEqual({item["id"] for item in catalog.agents()["items"]}, {"planner", "reviewer"})
        self.assertEqual(
            {item["id"] for item in catalog.skills()["items"]},
            {"api-design", "security-review", "research-first"},
        )
        self.assertIn("API design", catalog.read_skill("api-design")["content"])

    def test_catalog_pages_cover_every_discovered_skill(self):
        codex_skills = self.ecc_root / ".agents" / "skills"
        codex_skills.mkdir(parents=True)
        for index in range(205):
            skill = codex_skills / f"skill-{index:03d}"
            skill.mkdir()
            (skill / "SKILL.md").write_text(f"# Skill {index}\\n", encoding="utf-8")
        catalog = RepositoryCatalog(
            self.ecc_root, namespace="ecc", export_skills=["*"],
        )
        first = catalog.skills(offset=0, limit=100)
        second = catalog.skills(offset=first["next_offset"], limit=100)
        third = catalog.skills(offset=second["next_offset"], limit=100)
        collected = first["items"] + second["items"] + third["items"]
        self.assertEqual(len(collected), 206)
        self.assertEqual(len({item["id"] for item in collected}), 206)
        self.assertIsNone(third["next_offset"])

    def test_provider_catalog_exports_only_sanitized_metadata(self):
        catalog = RepositoryCatalog(
            self.ecc_root, namespace="ecc", export_providers=["*"],
        )
        page = catalog.providers()
        self.assertEqual({item["id"] for item in page["items"]}, {"local-runner", "remote-index"})
        remote = catalog.read_provider("remote-index")
        rendered = json.dumps(remote)
        self.assertEqual(remote["provider"]["endpoint_host"], "provider.example.test")
        self.assertTrue(remote["provider"]["requires_credentials"])
        self.assertNotIn("secret-token", rendered)
        self.assertNotIn("secret-query", rendered)
        self.assertNotIn("Authorization", rendered)
        self.assertNotIn("private/path", rendered)
        self.assertTrue(remote["untrusted"])

    def test_provider_catalog_is_empty_without_explicit_allowlist(self):
        catalog = RepositoryCatalog(self.ecc_root, namespace="ecc")
        self.assertEqual(catalog.providers()["items"], [])
        with self.assertRaisesRegex(ValueError, "PROVIDER_NOT_EXPORTED"):
            catalog.read_provider("remote-index")

    def test_wildcard_catalog_is_bounded_and_hooks_are_never_discovered(self):
        catalog = RepositoryCatalog(
            self.ecc_root, namespace="ecc",
            export_agents=["*"], export_skills=["*"],
        )
        self.assertNotIn("danger", {item["id"] for item in catalog.agents()["items"]})
        self.assertNotIn("hooks", {item["id"] for item in catalog.skills()["items"]})


if __name__ == "__main__":
    unittest.main()
