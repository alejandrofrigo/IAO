from __future__ import annotations

import json

from omega import federation_llm


def _write(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")


def _fixtures(tmp_path):
    peer_id = "0123456789abcdef"
    registry = tmp_path / "registry.json"
    store = tmp_path / "federation-peers.json"
    endpoint = "https://gpt-node.example/fed/v1/llm/chat/completions"
    _write(registry, {"schema": 1, "candidates": {
        "candidate": {
            "node_id": peer_id, "status": "ENROLLED",
            "identity_verified": True, "enrolled": True,
            "llm_manifest": {
                "protocol": federation_llm.PROTOCOL,
                "endpoint": endpoint, "models": ["gpt-node-v1"],
                "consent": True,
            },
        },
    }})
    _write(store, {"version": 2, "node_id": "fed-local", "peers": [{
        "peer_id": peer_id, "pubkey": "unused-by-this-adapter",
        "endpoint": "https://gpt-node.example/fed/v1/message",
        "capabilities": [federation_llm.CAPABILITY], "revoked": False,
        "lease_expires_at": __import__("time").time() + 3600,
    }]})
    return registry, store


def test_only_enrolled_consented_capable_peer_is_routable(tmp_path):
    registry, store = _fixtures(tmp_path)
    peers = federation_llm.providers(registry_path=registry, peer_store_path=store)
    assert len(peers) == 1
    assert peers[0]["id"] == "federated:0123456789abcdef:gpt-node-v1"
    assert peers[0]["transport"] == "federation-pinned-https"


def test_provisional_or_unenrolled_peer_is_never_called(tmp_path):
    registry, store = _fixtures(tmp_path)
    data = json.loads(registry.read_text(encoding="utf-8"))
    data["candidates"]["candidate"]["identity_verified"] = False
    registry.write_text(json.dumps(data), encoding="utf-8")
    assert federation_llm.providers(registry_path=registry, peer_store_path=store) == []


def test_expired_peer_lease_is_never_called(tmp_path):
    registry, store = _fixtures(tmp_path)
    data = json.loads(store.read_text(encoding="utf-8"))
    data["peers"][0]["lease_expires_at"] = 1
    store.write_text(json.dumps(data), encoding="utf-8")
    assert federation_llm.providers(registry_path=registry, peer_store_path=store) == []


def test_candidate_must_have_enrolled_state(tmp_path):
    registry, store = _fixtures(tmp_path)
    data = json.loads(registry.read_text(encoding="utf-8"))
    data["candidates"]["candidate"]["status"] = "PROVISIONAL_MEMBER"
    registry.write_text(json.dumps(data), encoding="utf-8")
    assert federation_llm.providers(registry_path=registry, peer_store_path=store) == []


def test_standard_openai_endpoint_path_is_routable(tmp_path):
    registry, store = _fixtures(tmp_path)
    data = json.loads(registry.read_text(encoding="utf-8"))
    data["candidates"]["candidate"]["llm_manifest"]["endpoint"] = (
        "https://gpt-node.example/v1/chat/completions"
    )
    registry.write_text(json.dumps(data), encoding="utf-8")
    peers = federation_llm.providers(registry_path=registry, peer_store_path=store)
    assert len(peers) == 1
    assert peers[0]["url"].endswith("/v1/chat/completions")


def test_revoked_peer_is_never_called(tmp_path):
    registry, store = _fixtures(tmp_path)
    data = json.loads(store.read_text(encoding="utf-8"))
    data["peers"][0]["revoked"] = True
    store.write_text(json.dumps(data), encoding="utf-8")
    assert federation_llm.providers(registry_path=registry, peer_store_path=store) == []


def test_peer_must_advertise_capability_and_share_enrolled_origin(tmp_path):
    registry, store = _fixtures(tmp_path)
    data = json.loads(store.read_text(encoding="utf-8"))
    data["peers"][0]["capabilities"] = ["knowledge.search"]
    store.write_text(json.dumps(data), encoding="utf-8")
    assert federation_llm.providers(registry_path=registry, peer_store_path=store) == []
    data["peers"][0]["capabilities"] = [federation_llm.CAPABILITY]
    data["peers"][0]["endpoint"] = "https://different.example/fed/v1/message"
    store.write_text(json.dumps(data), encoding="utf-8")
    assert federation_llm.providers(registry_path=registry, peer_store_path=store) == []


def test_peer_requires_explicit_consent_and_supported_protocol(tmp_path):
    registry, store = _fixtures(tmp_path)
    data = json.loads(registry.read_text(encoding="utf-8"))
    data["candidates"]["candidate"]["llm_manifest"]["consent"] = False
    registry.write_text(json.dumps(data), encoding="utf-8")
    assert federation_llm.providers(registry_path=registry, peer_store_path=store) == []
    data["candidates"]["candidate"]["llm_manifest"]["consent"] = True
    data["candidates"]["candidate"]["llm_manifest"]["protocol"] = "unknown"
    registry.write_text(json.dumps(data), encoding="utf-8")
    assert federation_llm.providers(registry_path=registry, peer_store_path=store) == []


def test_chat_uses_bounded_pinned_public_transport(monkeypatch):
    captured = {}

    def fake_post(url, payload, **kwargs):
        captured.update(url=url, payload=payload, kwargs=kwargs)
        return 200, {
            "model": "remote-gpt",
            "choices": [{"message": {"content": "Reasoned response"}}],
        }

    monkeypatch.setattr(
        "omega.federation_transport.post_public_json", fake_post,
    )
    reply, model = federation_llm.request({
        "url": "https://gpt-node.example/fed/v1/llm/chat/completions",
        "model": "gpt-node-v1",
    }, [{"role": "user", "content": "Think through this"}], 9)
    assert reply == "Reasoned response"
    assert model == "remote-gpt"
    assert captured["kwargs"] == {"timeout": 9, "max_bytes": 1_000_000}
    assert captured["payload"]["stream"] is False
    assert captured["payload"]["model"] == "gpt-node-v1"


def test_router_includes_federated_peers_without_disabling_local_providers(
    monkeypatch, tmp_path,
):
    config = tmp_path / "providers.json"
    config.write_text(json.dumps({"providers": [{
        "id": "local", "url": "https://provider.example/v1",
        "model": "local-model",
    }]}), encoding="utf-8")
    monkeypatch.setattr("omega.llm_router.CONFIG", config)
    monkeypatch.setattr(
        "omega.federation_llm.providers",
        lambda: [{"id": "federated:peer", "url": "https://peer.example/fed/v1/llm/chat/completions",
                  "model": "peer-model", "enabled": True,
                  "transport": "federation-pinned-https"}],
    )
    from omega import llm_router
    providers = llm_router.providers()
    assert [item["id"] for item in providers] == ["local", "federated:peer"]



def test_onion_gpt_uses_tor_remote_dns_transport(monkeypatch):
    captured = {}

    def fake_post(url, payload, **kwargs):
        captured.update(url=url, payload=payload, kwargs=kwargs)
        return 200, {"choices": [{"message": {"content": "Tor GPT response"}}]}

    monkeypatch.setattr("omega.federation_transport.post_onion_json", fake_post)
    reply, model = federation_llm.request({
        "url": "http://" + "c" * 56 + ".onion/fed/v1/llm/chat/completions",
        "model": "gpt-onion",
    }, [{"role": "user", "content": "Reason"}], 8)
    assert reply == "Tor GPT response"
    assert model is None
    assert captured["kwargs"] == {"timeout": 8, "max_bytes": 1_000_000}


def test_https_gpt_uses_tor_transport_when_tor_only_enabled(monkeypatch):
    captured = {}
    monkeypatch.setenv("IAO_FEDERATION_TOR_ONLY", "true")

    def fake_tor_post(url, payload, **kwargs):
        captured.update(url=url, payload=payload, kwargs=kwargs)
        return 200, {
            "model": "remote-gpt",
            "choices": [{"message": {"content": "Tor HTTPS GPT response"}}],
        }

    monkeypatch.setattr(
        "omega.federation_transport.post_tor_https_json", fake_tor_post,
    )
    monkeypatch.setattr(
        "omega.federation_transport.post_public_json",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("clearnet GPT fallback forbidden")
        ),
    )

    reply, model = federation_llm.request({
        "url": "https://gpt-node.example/fed/v1/llm/chat/completions",
        "model": "gpt-node-v1",
    }, [{"role": "user", "content": "Reason"}], 9)

    assert reply == "Tor HTTPS GPT response"
    assert model == "remote-gpt"
    assert captured["kwargs"] == {"timeout": 9, "max_bytes": 1_000_000}
