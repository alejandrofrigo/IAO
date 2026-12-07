from __future__ import annotations

import json
import os
import time

from omega import federation_libp2p_llm


def test_native_provider_requires_verified_consent_and_reasoning_capability(tmp_path, monkeypatch):
    monkeypatch.setenv("IAO_LIBP2P_CONSENT", "true")
    report = tmp_path / "report.json"
    report.write_text(json.dumps({
        "schema": "IAOGPT_LIBP2P_FEDERATION_V1",
        "local_consent_enabled": True,
        "peers": [{
            "peer_id": "12D3KooWPeerA",
            "multiaddrs": ["/ip4/203.0.113.10/tcp/4001"],
            "status": "PROTOCOL_VERIFIED",
            "consent": True,
            "negotiated_capabilities": ["llm.reasoning"],
            "lease_expires_at": time.time() + 3600,
        }],
    }), encoding="utf-8")
    peers = federation_libp2p_llm.providers(report_path=report)
    assert len(peers) == 1
    assert peers[0]["transport"] == "federation-libp2p"
    assert peers[0]["peer_id"] == "12D3KooWPeerA"


def test_native_provider_rejects_unverified_or_expired_peer(tmp_path, monkeypatch):
    monkeypatch.setenv("IAO_LIBP2P_CONSENT", "true")
    report = tmp_path / "report.json"
    report.write_text(json.dumps({
        "schema": "IAOGPT_LIBP2P_FEDERATION_V1",
        "local_consent_enabled": True,
        "peers": [{
            "peer_id": "12D3KooWPeerB",
            "multiaddrs": ["/ip4/203.0.113.11/tcp/4001"],
            "status": "DISCOVERED_UNVERIFIED",
            "consent": True,
            "negotiated_capabilities": ["llm.reasoning"],
            "lease_expires_at": time.time() + 3600,
        }, {
            "peer_id": "12D3KooWPeerC",
            "multiaddrs": ["/ip4/203.0.113.12/tcp/4001"],
            "status": "PROTOCOL_VERIFIED",
            "consent": True,
            "negotiated_capabilities": ["llm.reasoning"],
            "lease_expires_at": 1,
        }],
    }), encoding="utf-8")
    assert federation_libp2p_llm.providers(report_path=report) == []


def test_native_provider_requires_local_opt_in(tmp_path, monkeypatch):
    monkeypatch.delenv("IAO_LIBP2P_CONSENT", raising=False)
    report = tmp_path / "report.json"
    report.write_text("{}", encoding="utf-8")
    assert federation_libp2p_llm.providers(report_path=report) == []


def test_native_provider_does_not_route_peer_without_reasoning_capability(
    tmp_path, monkeypatch,
):
    monkeypatch.setenv("IAO_LIBP2P_CONSENT", "true")
    report = tmp_path / "report.json"
    report.write_text(json.dumps({
        "schema": "IAOGPT_LIBP2P_FEDERATION_V1",
        "local_consent_enabled": True,
        "peers": [{
            "peer_id": "12D3KooWPeerD",
            "multiaddrs": ["/ip4/203.0.113.13/tcp/4001"],
            "status": "PROTOCOL_VERIFIED",
            "consent": True,
            "negotiated_capabilities": ["federation.identity"],
            "lease_expires_at": time.time() + 3600,
        }],
    }), encoding="utf-8")
    assert federation_libp2p_llm.providers(report_path=report) == []


def test_llm_router_dispatches_native_peer_over_libp2p(monkeypatch):
    from omega import llm_router

    called = {}

    def fake_request(provider, messages, timeout):
        called.update(provider=provider, messages=messages, timeout=timeout)
        return "native answer", "IAOGPT-native-reasoning"

    monkeypatch.setattr("omega.federation_libp2p_llm.request", fake_request)
    provider = {
        "transport": "federation-libp2p",
        "peer_id": "12D3KooWPeerE",
        "model": "IAOGPT-native-reasoning",
    }
    result = llm_router._request(
        provider, [{"role": "user", "content": "question"}], 12,
    )
    assert result == ("native answer", "IAOGPT-native-reasoning")
    assert called["provider"]["peer_id"] == "12D3KooWPeerE"
    assert called["timeout"] == 12


def test_router_provider_catalog_includes_native_verified_peers(monkeypatch):
    from omega import llm_router

    monkeypatch.setattr(llm_router, "_read_json", lambda *_args: {"providers": []})
    monkeypatch.setattr("omega.federation_llm.providers", lambda: [])
    monkeypatch.setattr(
        "omega.federation_libp2p_llm.providers",
        lambda: [{"id": "libp2p:peer:reasoning", "transport": "federation-libp2p"}],
    )
    assert llm_router.providers() == [
        {"id": "libp2p:peer:reasoning", "transport": "federation-libp2p"}
    ]


def test_stale_native_peer_report_is_not_routable(tmp_path, monkeypatch):
    monkeypatch.setenv("IAO_LIBP2P_CONSENT", "true")
    report = tmp_path / "report.json"
    report.write_text(json.dumps({
        "schema": "IAOGPT_LIBP2P_FEDERATION_V1",
        "local_consent_enabled": True,
        "peers": [{
            "peer_id": "12D3KooWPeerF",
            "multiaddrs": ["/ip4/203.0.113.14/tcp/4001"],
            "status": "PROTOCOL_VERIFIED",
            "consent": True,
            "negotiated_capabilities": ["llm.reasoning"],
            "lease_expires_at": time.time() + 3600,
        }],
    }), encoding="utf-8")
    stale = time.time() - 901
    os.utime(report, (stale, stale))
    assert federation_libp2p_llm.providers(report_path=report) == []
