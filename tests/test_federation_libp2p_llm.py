from __future__ import annotations

import json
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
