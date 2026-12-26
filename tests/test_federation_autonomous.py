from __future__ import annotations

import base64
import json
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

from omega.audit import canonical_json
from omega.federation import _sign, node_id_of
from omega import federation_autonomous as autonomous


class FakeFederationNode:
    def __init__(self):
        self.node_id = "1" * 16
        self.served = frozenset({"knowledge.search"})
        self.peers = {}

    @staticmethod
    def verify_publication(publication):
        from omega.federation import Node
        return Node.verify_publication(publication)

    @staticmethod
    def clock():
        return time.time()

    def _validate_peer_contract(self, contract):
        assert isinstance(contract["capabilities"], list)
        assert contract["endpoint"].endswith("/fed/v1/message")
        assert contract["lease_expires_at"] > self.clock()

    def _clean_grants(self, grants):
        if any(cap not in self.served for cap in grants):
            raise ValueError("INVALID_GRANTED_CAPABILITIES")
        return sorted(grants)

    def enroll(self, contract, *, granted_capabilities):
        self.peers[contract["peer_id"]] = {
            **contract, "granted_capabilities": granted_capabilities,
            "revoked": False,
        }


def setup_peer(monkeypatch, tmp_path, *, consent=True, revoked=False, onion=False,
               capabilities=("knowledge.search",), llm_manifest=None):
    remote_key = Ed25519PrivateKey.generate()
    pub = remote_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    peer_id = node_id_of(pub)
    origin = "http://" + "c" * 56 + ".onion" if onion else "https://peer.example.org"
    endpoint = origin + "/fed/v1/message"
    now = time.time()
    body = {
        "protocol": "iao-federation-publication",
        "version": 1,
        "node_id": peer_id,
        "public_key": pub.hex(),
        "endpoint": endpoint,
        "capabilities": list(capabilities),
        "consent": consent,
        "lease_expires_at": now + 3600,
        "issued_at": now,
        **({"llm": llm_manifest} if llm_manifest is not None else {}),
    }
    publication = {
        **body,
        "sig": base64.b64encode(remote_key.sign(canonical_json(body))).decode(),
    }
    identity = {
        "protocol": "iao-federation", "version": 1,
        "node_id": peer_id, "public_key": pub.hex(),
    }
    contract = {
        "peer_id": peer_id,
        "pubkey": base64.b64encode(pub).decode(),
        "capabilities": list(capabilities),
        "lease_expires_at": now + 3600,
        "rate_limit_per_min": 30,
    }
    def fake_get(url, *, timeout, max_bytes):
        if url.endswith("/fed/v1/publication"):
            return publication
        if url.endswith("/fed/v1/identity"):
            return identity
        if url.endswith("/fed/v1/contract"):
            return contract
        raise AssertionError(url)
    def fake_post(url, payload, *, timeout, max_bytes):
        proof = {
            "v": 1, "protocol": "iao-federation",
            "from": peer_id, "to": payload["from"],
            "nonce": payload["nonce"],
            "request_ts": float(payload["ts"]),
            "ts": time.time(),
        }
        return 200, _sign(remote_key, proof)
    from omega import federation_transport
    if onion:
        monkeypatch.setattr(federation_transport, "fetch_onion_json", fake_get)
        monkeypatch.setattr(federation_transport, "post_federation_json", fake_post)
    else:
        monkeypatch.setattr(federation_transport, "fetch_public_json", fake_get)
        monkeypatch.setattr(federation_transport, "post_public_json", fake_post)
    node = FakeFederationNode()
    if revoked:
        node.peers[peer_id] = {"pub": pub, "endpoint": endpoint, "revoked": True}
    candidate = {
        "candidate_id": "a" * 64, "node_id": peer_id,
        "origin": origin, "status": "DISCOVERED_UNVERIFIED",
        "identity_verified": False, "enrolled": False,
    }
    registry = tmp_path / "registry.json"
    registry.write_text(json.dumps({
        "schema": 1, "candidates": {candidate["candidate_id"]: candidate},
        "p2p_peers": {},
    }))
    return node, registry, candidate, peer_id


def test_discovered_peer_enrolls_only_after_signed_consent_and_challenge(monkeypatch, tmp_path):
    node, registry, candidate, peer_id = setup_peer(monkeypatch, tmp_path)
    result = autonomous.run_discovered_cycle(node, tmp_path, registry)
    saved = json.loads(registry.read_text())["candidates"][candidate["candidate_id"]]
    assert result["enrolled"] == 1
    assert peer_id in node.peers
    assert node.peers[peer_id]["granted_capabilities"] == []
    assert saved["status"] == "ENROLLED"
    assert saved["identity_verified"] is True
    assert saved["remote_code_execution"] is False


def test_basic_membership_grants_no_additional_capabilities(monkeypatch, tmp_path):
    node, registry, candidate, peer_id = setup_peer(monkeypatch, tmp_path)
    node.served = frozenset({
        "agents.catalog", "agents.read",
        "skills.catalog", "skills.read",
        "providers.catalog", "providers.read",
        "knowledge.search",
    })
    result = autonomous.run_discovered_cycle(node, tmp_path, registry)
    assert result["enrolled"] == 1
    assert node.peers[peer_id]["granted_capabilities"] == []
    assert result["inbound_capabilities_granted"] == 0


def test_peer_without_local_capability_overlap_still_joins_basic_federation(monkeypatch, tmp_path):
    node, registry, candidate, peer_id = setup_peer(
        monkeypatch, tmp_path, capabilities=("agents.catalog",),
    )
    node.served = frozenset({"knowledge.search"})
    result = autonomous.run_discovered_cycle(node, tmp_path, registry)
    assert result["enrolled"] == 1
    assert peer_id in node.peers
    assert node.peers[peer_id]["capabilities"] == ["agents.catalog"]
    assert node.peers[peer_id]["granted_capabilities"] == []


def test_peer_with_zero_capabilities_still_joins_basic_federation(monkeypatch, tmp_path):
    node, registry, candidate, peer_id = setup_peer(
        monkeypatch, tmp_path, capabilities=(),
    )
    result = autonomous.run_discovered_cycle(node, tmp_path, registry)
    assert result["enrolled"] == 1
    assert peer_id in node.peers
    assert node.peers[peer_id]["capabilities"] == []
    assert node.peers[peer_id]["granted_capabilities"] == []


def test_discovered_peer_without_explicit_consent_is_not_enrolled(monkeypatch, tmp_path):
    node, registry, candidate, peer_id = setup_peer(
        monkeypatch, tmp_path, consent=False
    )
    result = autonomous.run_discovered_cycle(node, tmp_path, registry)
    saved = json.loads(registry.read_text())["candidates"][candidate["candidate_id"]]
    assert result["enrolled"] == 0
    assert peer_id not in node.peers
    assert saved["identity_verified"] is False


def test_local_revocation_cannot_be_overridden_by_automatic_reenrollment(monkeypatch, tmp_path):
    node, registry, candidate, peer_id = setup_peer(
        monkeypatch, tmp_path, revoked=True
    )
    result = autonomous.run_discovered_cycle(node, tmp_path, registry)
    assert result["enrolled"] == 0
    assert node.peers[peer_id]["revoked"] is True


def test_discovered_origin_rejects_non_public_or_ambiguous_urls():
    for value in (
        "http://peer.example.org", "https://user:pass@peer.example.org",
        "https://peer.example.org:8443", "https://peer.example.org/path",
        "https://127.0.0.1",
    ):
        try:
            autonomous._origin(value)
        except ValueError:
            continue
        raise AssertionError("unsafe origin accepted: " + value)



def test_discovered_tor_v3_peer_enrolls_over_socks_after_signed_consent(monkeypatch, tmp_path):
    node, registry, candidate, peer_id = setup_peer(monkeypatch, tmp_path, onion=True)
    result = autonomous.run_discovered_cycle(node, tmp_path, registry)
    saved = json.loads(registry.read_text())["candidates"][candidate["candidate_id"]]
    assert result["enrolled"] == 1
    assert result["failed"] == 0
    assert peer_id in node.peers
    assert node.peers[peer_id]["endpoint"] == candidate["origin"] + "/fed/v1/message"
    assert saved["status"] == "ENROLLED"
    assert saved["identity_verified"] is True
    assert saved["remote_code_execution"] is False


def test_discovered_onion_origin_rejects_non_v3_and_ambiguous_urls():
    for value in (
        "http://short.onion", "http://" + "a" * 56 + ".onion:8080",
        "http://" + "a" * 56 + ".onion/path",
        "http://user:pass@" + "a" * 56 + ".onion",
        "http://" + "a" * 56 + ".onion?target=internal",
    ):
        try:
            autonomous._origin(value)
        except ValueError:
            continue
        raise AssertionError("unsafe onion origin accepted: " + value)



def test_gpt_only_peer_can_be_enrolled_for_remote_reasoning(monkeypatch, tmp_path):
    capability = "llm.openai_compatible.chat_completions"
    node, registry, candidate, peer_id = setup_peer(
        monkeypatch, tmp_path, capabilities=(capability,),
    )
    result = autonomous.run_discovered_cycle(node, tmp_path, registry)
    assert result["enrolled"] == 1
    assert node.peers[peer_id]["capabilities"] == [capability]
    assert node.peers[peer_id]["granted_capabilities"] == []



def test_signed_publication_automatically_registers_gpt_endpoint(monkeypatch, tmp_path):
    capability = "llm.openai_compatible.chat_completions"
    manifest = {
        "protocol": "openai-compatible-chat-completions-v1",
        "endpoint": "https://peer.example.org/fed/v1/llm/chat/completions",
        "models": ["gpt-peer-1", "gpt-peer-2"],
        "consent": True,
    }
    node, registry, candidate, peer_id = setup_peer(
        monkeypatch, tmp_path, capabilities=(capability,),
        llm_manifest=manifest,
    )
    result = autonomous.run_discovered_cycle(node, tmp_path, registry)
    saved = json.loads(registry.read_text())["candidates"][candidate["candidate_id"]]
    assert result["enrolled"] == 1
    assert saved["identity_verified"] is True
    assert saved["llm_manifest"]["endpoint"] == manifest["endpoint"]
    assert saved["llm_manifest"]["models"] == manifest["models"]
    assert saved["llm_manifest"]["consent"] is True


def test_signed_gpt_manifest_cannot_escape_enrolled_origin(monkeypatch, tmp_path):
    capability = "llm.openai_compatible.chat_completions"
    manifest = {
        "protocol": "openai-compatible-chat-completions-v1",
        "endpoint": "https://attacker.example/fed/v1/llm/chat/completions",
        "models": ["gpt-peer-1"],
        "consent": True,
    }
    node, registry, candidate, peer_id = setup_peer(
        monkeypatch, tmp_path, capabilities=(capability,),
        llm_manifest=manifest,
    )
    result = autonomous.run_discovered_cycle(node, tmp_path, registry)
    saved = json.loads(registry.read_text())["candidates"][candidate["candidate_id"]]
    assert result["enrolled"] == 0
    assert peer_id not in node.peers
    assert "llm_manifest" not in saved



def test_signed_gpt_manifest_supports_tor_v3_onion_endpoint(monkeypatch, tmp_path):
    capability = "llm.openai_compatible.chat_completions"
    onion_host = "c" * 56 + ".onion"
    manifest = {
        "protocol": "openai-compatible-chat-completions-v1",
        "endpoint": "http://" + onion_host + "/fed/v1/llm/chat/completions",
        "models": ["gpt-onion"],
        "consent": True,
    }
    node, registry, candidate, peer_id = setup_peer(
        monkeypatch, tmp_path, onion=True, capabilities=(capability,),
        llm_manifest=manifest,
    )
    result = autonomous.run_discovered_cycle(node, tmp_path, registry)
    saved = json.loads(registry.read_text())["candidates"][candidate["candidate_id"]]
    assert result["enrolled"] == 1
    assert saved["llm_manifest"]["endpoint"] == manifest["endpoint"]



def test_failed_gpt_manifest_refresh_removes_stale_callable_route(monkeypatch, tmp_path):
    node, registry, candidate, _peer_id = setup_peer(
        monkeypatch, tmp_path,
        llm_manifest={
            "protocol": "openai-compatible-chat-completions-v1",
            "endpoint": "https://peer.example.org/fed/v1/llm/chat/completions",
            "models": ["peer-model"],
            "consent": True,
        },
    )
    data = json.loads(registry.read_text(encoding="utf-8"))
    saved = data["candidates"][candidate["candidate_id"]]
    saved.update({
        "status": "ENROLLED",
        "identity_verified": True,
        "enrolled": True,
        "llm_manifest": {
            "protocol": "openai-compatible-chat-completions-v1",
            "endpoint": "https://peer.example.org/fed/v1/llm/chat/completions",
            "models": ["peer-model"],
            "consent": True,
        },
        "llm_manifest_checked_at": 0,
    })
    registry.write_text(json.dumps(data), encoding="utf-8")

    def fail_refresh(*_args):
        raise ValueError("remote consent or identity can no longer be verified")

    monkeypatch.setattr(autonomous, "_enroll_one", fail_refresh)
    result = autonomous.run_discovered_cycle(node, tmp_path, registry)
    refreshed = json.loads(registry.read_text(encoding="utf-8"))["candidates"][candidate["candidate_id"]]
    assert result["failed"] == 1
    assert "llm_manifest" not in refreshed



def test_signed_gpt_manifest_accepts_standard_openai_endpoint_path(monkeypatch, tmp_path):
    capability = "llm.openai_compatible.chat_completions"
    manifest = {
        "protocol": "openai-compatible-chat-completions-v1",
        "endpoint": "https://peer.example.org/v1/chat/completions",
        "models": ["peer-model"],
        "consent": True,
    }
    node, registry, candidate, peer_id = setup_peer(
        monkeypatch, tmp_path, capabilities=(capability,),
        llm_manifest=manifest,
    )
    result = autonomous.run_discovered_cycle(node, tmp_path, registry)
    saved = json.loads(registry.read_text())["candidates"][candidate["candidate_id"]]
    assert result["enrolled"] == 1
    assert saved["llm_manifest"]["endpoint"] == manifest["endpoint"]


def test_tor_only_https_enrollment_uses_tor_get_and_post(monkeypatch):
    from omega import federation_transport

    monkeypatch.setenv("IAO_FEDERATION_TOR_ONLY", "true")
    monkeypatch.setattr(
        federation_transport, "fetch_tor_https_json",
        lambda url, **kw: {"routed": "tor", "url": url},
    )
    monkeypatch.setattr(
        federation_transport, "post_tor_https_json",
        lambda url, payload, **kw: (200, {"routed": "tor", "url": url}),
    )
    assert autonomous._fetch_peer_json(
        "https://peer.example.org/fed/v1/publication", timeout=1, max_bytes=100
    ) == {
        "routed": "tor",
        "url": "https://peer.example.org/fed/v1/publication",
    }
    assert autonomous._post_peer_json(
        "https://peer.example.org/fed/v1/handshake", {}, timeout=1, max_bytes=100
    ) == (
        200,
        {"routed": "tor", "url": "https://peer.example.org/fed/v1/handshake"},
    )


def test_https_peer_auto_enrollment_uses_tor_only_transport(monkeypatch, tmp_path):
    from omega import federation_transport

    node, registry, candidate, peer_id = setup_peer(monkeypatch, tmp_path)
    fake_get = federation_transport.fetch_public_json
    fake_post = federation_transport.post_public_json
    calls = []
    monkeypatch.setenv("IAO_FEDERATION_TOR_ONLY", "true")

    def tor_get(url, *, timeout, max_bytes):
        calls.append(("GET", url))
        return fake_get(url, timeout=timeout, max_bytes=max_bytes)

    def tor_post(url, payload, *, timeout, max_bytes):
        calls.append(("POST", url))
        return fake_post(url, payload, timeout=timeout, max_bytes=max_bytes)

    monkeypatch.setattr(federation_transport, "fetch_tor_https_json", tor_get)
    monkeypatch.setattr(federation_transport, "post_tor_https_json", tor_post)
    monkeypatch.setattr(
        federation_transport, "fetch_public_json",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("Tor-only peer verification must not use clearnet")
        ),
    )
    monkeypatch.setattr(
        federation_transport, "post_public_json",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("Tor-only peer handshake must not use clearnet")
        ),
    )

    result = autonomous.run_discovered_cycle(node, tmp_path, registry)

    assert result["enrolled"] == 1
    assert peer_id in node.peers
    assert ("GET", candidate["origin"] + "/fed/v1/publication") in calls
    assert ("GET", candidate["origin"] + "/fed/v1/identity") in calls
    assert ("GET", candidate["origin"] + "/fed/v1/contract") in calls
    assert ("POST", candidate["origin"] + "/fed/v1/handshake") in calls
    assert all(url.startswith("https://peer.example.org/") for _, url in calls)


def test_discovered_gpt_peer_routes_remote_reasoning_over_tor(monkeypatch, tmp_path):
    from omega import federation_llm, federation_transport

    capability = federation_llm.CAPABILITY
    manifest = {
        "protocol": federation_llm.PROTOCOL,
        "endpoint": "https://peer.example.org/fed/v1/llm/chat/completions",
        "models": ["gpt-peer-v1"],
        "consent": True,
    }
    node, registry, candidate, peer_id = setup_peer(
        monkeypatch, tmp_path,
        capabilities=(capability,),
        llm_manifest=manifest,
    )
    fake_get = federation_transport.fetch_public_json
    fake_handshake = federation_transport.post_public_json
    monkeypatch.setenv("IAO_FEDERATION_TOR_ONLY", "true")
    monkeypatch.setattr(
        federation_transport, "fetch_tor_https_json",
        lambda url, **kwargs: fake_get(url, **kwargs),
    )
    monkeypatch.setattr(
        federation_transport, "post_tor_https_json",
        lambda url, payload, **kwargs: fake_handshake(url, payload, **kwargs),
    )
    monkeypatch.setattr(
        federation_transport, "fetch_public_json",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("Tor-only peer discovery must not use clearnet")
        ),
    )
    monkeypatch.setattr(
        federation_transport, "post_public_json",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("Tor-only peer handshake must not use clearnet")
        ),
    )
    result = autonomous.run_discovered_cycle(node, tmp_path, registry)
    assert result["enrolled"] == 1

    peer_store = tmp_path / "federation-peers.json"
    peer_store.write_text(json.dumps({
        "version": 2,
        "node_id": node.node_id,
        "peers": list(node.peers.values()),
    }), encoding="utf-8")
    providers = federation_llm.providers(
        registry_path=registry,
        peer_store_path=peer_store,
    )
    assert len(providers) == 1
    assert providers[0]["id"] == "federated:" + peer_id + ":gpt-peer-v1"

    calls = []

    def tor_chat(url, payload, **kwargs):
        calls.append((url, payload, kwargs))
        return 200, {
            "model": "gpt-peer-v1",
            "choices": [{"message": {"content": "Remote GPT reasoning verified"}}],
        }

    monkeypatch.setattr(federation_transport, "post_tor_https_json", tor_chat)
    monkeypatch.setattr(
        federation_transport, "post_public_json",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("federated GPT reasoning must not use clearnet")
        ),
    )
    reply, model = federation_llm.request(
        providers[0],
        [{"role": "user", "content": "Reason across this independent peer"}],
        8,
    )

    assert reply == "Remote GPT reasoning verified"
    assert model == "gpt-peer-v1"
    assert calls[0][0] == manifest["endpoint"]
    assert calls[0][2] == {"timeout": 8, "max_bytes": 1_000_000}



def test_discovery_endpoint_can_learn_identity_only_from_signed_publication(monkeypatch, tmp_path):
    node, registry, candidate, peer_id = setup_peer(monkeypatch, tmp_path)
    data = json.loads(registry.read_text(encoding="utf-8"))
    data["candidates"][candidate["candidate_id"]]["node_id"] = None
    registry.write_text(json.dumps(data), encoding="utf-8")

    result = autonomous.run_discovered_cycle(node, tmp_path, registry)
    saved = json.loads(registry.read_text(encoding="utf-8"))["candidates"][candidate["candidate_id"]]

    assert result["enrolled"] == 1
    assert saved["node_id"] == peer_id
    assert saved["identity_verified"] is True
    assert saved["enrolled"] is True


def test_discovery_pinned_identity_mismatch_is_rejected(monkeypatch, tmp_path):
    node, registry, candidate, _peer_id = setup_peer(monkeypatch, tmp_path)
    data = json.loads(registry.read_text(encoding="utf-8"))
    data["candidates"][candidate["candidate_id"]]["node_id"] = "f" * 16
    registry.write_text(json.dumps(data), encoding="utf-8")

    result = autonomous.run_discovered_cycle(node, tmp_path, registry)
    saved = json.loads(registry.read_text(encoding="utf-8"))["candidates"][candidate["candidate_id"]]

    assert result["enrolled"] == 0
    assert saved["identity_verified"] is False
    assert "llm_manifest" not in saved
