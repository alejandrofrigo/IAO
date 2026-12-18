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
            "multiaddrs": ["/ip4/8.8.8.8/tcp/4001"],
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
            "multiaddrs": ["/ip4/8.8.4.4/tcp/4001"],
            "status": "DISCOVERED_UNVERIFIED",
            "consent": True,
            "negotiated_capabilities": ["llm.reasoning"],
            "lease_expires_at": time.time() + 3600,
        }, {
            "peer_id": "12D3KooWPeerC",
            "multiaddrs": ["/ip4/1.1.1.1/tcp/4001"],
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
            "multiaddrs": ["/ip4/1.0.0.1/tcp/4001"],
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
            "multiaddrs": ["/ip4/9.9.9.9/tcp/4001"],
            "status": "PROTOCOL_VERIFIED",
            "consent": True,
            "negotiated_capabilities": ["llm.reasoning"],
            "lease_expires_at": time.time() + 3600,
        }],
    }), encoding="utf-8")
    stale = time.time() - 901
    os.utime(report, (stale, stale))
    assert federation_libp2p_llm.providers(report_path=report) == []


def test_multiaddr_candidate_validation_accepts_multiple_transports_and_binds_peer_ids():
    from omega.libp2p_federation import is_public_dialable_multiaddr

    # PeerId may be carried by the signed discovery record separately.
    assert is_public_dialable_multiaddr(
        "/ip4/8.8.8.8/tcp/4001",
        expected_peer_id="12D3KooWPeerA",
    )
    # Loopback, RFC1918 and split-horizon/internal DNS are deliberately
    # rejected by the public discovery filter to avoid private-network dials.
    # Local overlay transports must use a separately authorized dial path.
    assert not is_public_dialable_multiaddr("/ip4/127.0.0.1/tcp/4001")
    assert not is_public_dialable_multiaddr("/ip4/10.0.0.2/tcp/4001")
    assert not is_public_dialable_multiaddr("/dns4/internal.example/tcp/4001")
    assert is_public_dialable_multiaddr(
        "/ip4/8.8.8.8/tcp/4001/p2p/12D3KooWPeerA",
        expected_peer_id="12D3KooWPeerA",
    )
    assert not is_public_dialable_multiaddr(
        "/ip4/8.8.8.8/tcp/4001/p2p/other-peer",
        expected_peer_id="12D3KooWPeerA",
    )
    assert not is_public_dialable_multiaddr("https://bootstrap.example")
