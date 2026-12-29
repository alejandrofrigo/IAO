from __future__ import annotations

import pytest

from omega import llm_router


def test_arbitrary_hosted_model_gateways_are_not_loaded(monkeypatch, tmp_path):
    monkeypatch.setattr("omega.federation_llm.providers", lambda: [])
    monkeypatch.setattr("omega.federation_libp2p_llm.providers", lambda: [])
    monkeypatch.setattr(llm_router, "STATE", tmp_path / "llm-health.json")
    assert llm_router.providers() == []
    with pytest.raises(RuntimeError, match="IAO_NO_FEDERATED_PEERS"):
        llm_router.chat_with_metadata([{"role": "user", "content": "test prompt"}])
    assert not (tmp_path / "llm-health.json").exists()


def test_router_model_adapter_falls_back_to_local_model(monkeypatch):
    class Fallback:
        def chat(self, messages):
            assert messages[-1]["role"] == "user"
            return "Local model response"

    monkeypatch.setattr(
        llm_router, "chat_with_metadata",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError("peer unavailable")),
    )
    adapter = llm_router.RouterModelAdapter(fallback=Fallback())
    result = adapter.chat_with_metadata([{"role": "user", "content": "hello"}])
    assert result["reply"] == "Local model response"
    assert result["model_identity"]["identity_status"] == "local_fallback"


def test_router_combines_multiple_admitted_peers_without_central_synthesis(monkeypatch, tmp_path):
    peers = [
        {"id": "federated:peer-a:model-a", "peer_id": "peer-a",
         "model": "model-a", "transport": "federation-pinned-https"},
        {"id": "federated:peer-b:model-b", "peer_id": "peer-b",
         "model": "model-b", "transport": "federation-libp2p"},
    ]
    monkeypatch.setattr(llm_router, "providers", lambda: peers)
    monkeypatch.setattr(llm_router, "STATE", tmp_path / "health.json")
    captured = {}

    def fake_collaborate(messages, candidates, **kwargs):
        captured["peer_ids"] = [item["peer_id"] for item in candidates]
        captured["timeout"] = kwargs["timeout"]
        return [
            {"peer_id": "peer-a", "provider_id": peers[0]["id"],
             "model": "model-a", "reply": "Analysis A"},
            {"peer_id": "peer-b", "provider_id": peers[1]["id"],
             "model": "model-b", "reply": "Analysis B"},
        ]

    monkeypatch.setattr(llm_router, "_collaborate_peers", fake_collaborate)
    monkeypatch.setattr(llm_router, "_record_federated_successes", lambda *_args: ["e1", "e2"])
    result = llm_router.chat_with_metadata(
        [{"role": "user", "content": "Solve jointly"}], timeout=11,
    )
    assert "Analysis A" in result["reply"]
    assert "Analysis B" in result["reply"]
    assert result["model_identity"]["identity_status"] == "federated_multi_peer_responses"
    assert result["model_identity"]["collaboration_count"] == 2
    assert captured["peer_ids"] == ["peer-a", "peer-b"]
    assert captured["timeout"] == 11


def test_generic_remote_provider_transport_is_rejected():
    with pytest.raises(RuntimeError, match="CENTRAL_MODEL_PROVIDER_FORBIDDEN"):
        llm_router._request(
            {"id": "vendor", "transport": "openai-compatible-https"},
            [{"role": "user", "content": "hello"}],
            1,
        )
