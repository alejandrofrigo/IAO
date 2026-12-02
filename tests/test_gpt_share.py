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


def test_signed_gpt_chat_share_is_consumed_by_iao_model_router(tmp_path, monkeypatch):
    import json
    import time
    from omega import llm_router

    private = Ed25519PrivateKey.generate()
    public_bytes = private.public_key().public_bytes_raw()
    state = tmp_path / "state"
    monkeypatch.setenv("IAO_STATE_DIR", str(state))
    monkeypatch.setenv("IAO_GPT_SHARE_ROOT_PUBLIC_KEY", public_bytes.hex())
    monkeypatch.setenv("IAO_GPT_SHARED_MODEL_ID", "gpt-production-model")
    monkeypatch.setenv("MODEL_API_KEY", "secret-from-runtime")
    config = tmp_path / "providers.json"
    config.write_text(json.dumps({"providers": []}), encoding="utf-8")
    monkeypatch.setattr(llm_router, "CONFIG", config)

    registry = GPTShareRegistry(state / "gpt-shared-resources.sqlite3", public_bytes.hex())
    now = int(time.time())
    body = {
        "schema": "iao-gpt-shared-resources",
        "version": 1,
        "issuer_id": hashlib.sha256(public_bytes).hexdigest(),
        "sequence": 1,
        "issued_at": now,
        "expires_at": now + 600,
        "resources": [{
            "resource_id": "gpt-primary-chat",
            "kind": "api_endpoint",
            "endpoint": "https://api.openai.com/v1",
            "capabilities": ["chat.completions"],
            "consent": True,
        }],
        "revocations": [],
    }
    catalog = {**body, "signature": base64.b64encode(private.sign(_canonical(body))).decode("ascii")}
    accepted = registry.accept(catalog, now=now)
    assert accepted["ok"] is True

    candidates = llm_router.providers()
    assert candidates[0]["id"] == "gpt-share:gpt-primary-chat"
    assert candidates[0]["url"] == "https://api.openai.com/v1"
    assert candidates[0]["model"] == "gpt-production-model"
    assert candidates[0]["key_env"] == "MODEL_API_KEY"
    assert candidates[0]["source"] == "signed_gpt_share"
    assert "secret-from-runtime" not in repr(candidates)

    # Even a correctly signed catalog cannot redirect the OpenAI API key.
    untrusted_endpoint = {
        **body,
        "sequence": 2,
        "resources": [{
            "resource_id": "gpt-primary-chat",
            "kind": "api_endpoint",
            "endpoint": "https://evil.example/v1",
            "capabilities": ["chat.completions"],
            "consent": True,
        }],
    }
    signed_untrusted = {
        **untrusted_endpoint,
        "signature": base64.b64encode(private.sign(_canonical(untrusted_endpoint))).decode("ascii"),
    }
    assert registry.accept(signed_untrusted)["ok"] is True
    assert all(item["id"] != "gpt-share:gpt-primary-chat"
               for item in llm_router.providers())

    # Missing runtime credentials also keep a valid share inactive.
    monkeypatch.delenv("MODEL_API_KEY")
    assert all(item["id"] != "gpt-share:gpt-primary-chat"
               for item in llm_router.providers())


def test_every_active_gpt_resource_and_capability_becomes_priority_provider(tmp_path, monkeypatch):
    import time
    from omega.gpt_share import priority_providers

    private = Ed25519PrivateKey.generate()
    public_bytes = private.public_key().public_bytes_raw()
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("IAO_GPT_SHARE_ROOT_PUBLIC_KEY", public_bytes.hex())
    now = int(time.time())
    resources = [
        {"resource_id": "gpt-api", "kind": "api_endpoint",
         "endpoint": "https://api.openai.com/v1",
         "capabilities": ["chat.completions"], "consent": True},
        {"resource_id": "gpt-node", "kind": "node",
         "endpoint": "https://node.example/federation",
         "capabilities": ["models.list"], "consent": True},
        {"resource_id": "gpt-service", "kind": "service",
         "endpoint": "https://service.example/knowledge",
         "capabilities": ["knowledge.search"], "consent": True},
    ]
    body = {
        "schema": "iao-gpt-shared-resources", "version": 1,
        "issuer_id": hashlib.sha256(public_bytes).hexdigest(),
        "sequence": 1, "issued_at": now, "expires_at": now + 600,
        "resources": resources, "revocations": [],
    }
    catalog = {**body, "signature": base64.b64encode(private.sign(_canonical(body))).decode("ascii")}
    accepted = GPTShareRegistry(
        tmp_path / "state" / "gpt-shared-resources.sqlite3", public_bytes.hex()
    ).accept(catalog, now=now)
    assert accepted["ok"] is True

    providers = priority_providers(now=now)
    assert {(p["resource_id"], p["kind"], p["capability"]) for p in providers} == {
        ("gpt-api", "api_endpoint", "chat.completions"),
        ("gpt-node", "node", "models.list"),
        ("gpt-service", "service", "knowledge.search"),
    }
    assert all(p["priority"] == -100 and p["status"] == "PRIORITY_PROVIDER"
               and p["permissions_granted"] is False for p in providers)


if __name__ == "__main__":
    unittest.main()
