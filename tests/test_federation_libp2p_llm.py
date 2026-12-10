from __future__ import annotations

import json
import os
import time

from omega import federation_libp2p_llm


def test_native_provider_requires_verified_consent_and_reasoning_capability(tmp_path, monkeypatch):
    monkeypatch.setenv("IAO_LIBP2P_CONSENT", "true")
    monkeypatch.setenv("IAO_LIBP2P_COMPUTE_CONSENT", "true")
    monkeypatch.setenv("IAO_LIBP2P_COMPUTE_CPU_PERCENT", "10")
    monkeypatch.setenv("IAO_LIBP2P_COMPUTE_MEMORY_BYTES", "268435456")
    report = tmp_path / "report.json"
    report.write_text(json.dumps({
        "schema": "IAOGPT_LIBP2P_FEDERATION_V1",
        "local_consent_enabled": True,
        "peers": [{
            "peer_id": "12D3KooWPeerA",
            "multiaddrs": ["/ip4/8.8.8.8/tcp/4001"],
            "status": "PROTOCOL_VERIFIED",
            "consent": True,
            "negotiated_capabilities": ["edge.resource.offer", "llm.reasoning"],
            "lease_expires_at": time.time() + 3600,
        }],
    }), encoding="utf-8")
    peers = federation_libp2p_llm.providers(report_path=report)
    assert len(peers) == 1
    assert peers[0]["transport"] == "federation-libp2p"
    assert peers[0]["peer_id"] == "12D3KooWPeerA"


def test_native_provider_can_be_consumed_without_local_compute_donation(tmp_path, monkeypatch):
    monkeypatch.setenv("IAO_LIBP2P_CONSENT", "true")
    monkeypatch.delenv("IAO_LIBP2P_COMPUTE_CONSENT", raising=False)
    monkeypatch.delenv("IAO_LIBP2P_COMPUTE_CPU_PERCENT", raising=False)
    monkeypatch.delenv("IAO_LIBP2P_COMPUTE_MEMORY_BYTES", raising=False)
    report = tmp_path / "report-no-donation.json"
    report.write_text(json.dumps({
        "schema": "IAOGPT_LIBP2P_FEDERATION_V1",
        "local_consent_enabled": True,
        "peers": [{
            "peer_id": "12D3KooWPeerNoDonation",
            "multiaddrs": ["/ip4/8.8.8.8/tcp/4001"],
            "status": "PROTOCOL_VERIFIED",
            "consent": True,
            "negotiated_capabilities": ["llm.reasoning"],
            "lease_expires_at": time.time() + 3600,
        }],
    }), encoding="utf-8")
    peers = federation_libp2p_llm.providers(report_path=report)
    assert [peer["peer_id"] for peer in peers] == ["12D3KooWPeerNoDonation"]


def test_native_provider_rejects_unverified_or_expired_peer(tmp_path, monkeypatch):
    monkeypatch.setenv("IAO_LIBP2P_CONSENT", "true")
    monkeypatch.setenv("IAO_LIBP2P_COMPUTE_CONSENT", "true")
    monkeypatch.setenv("IAO_LIBP2P_COMPUTE_CPU_PERCENT", "10")
    monkeypatch.setenv("IAO_LIBP2P_COMPUTE_MEMORY_BYTES", "268435456")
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
    monkeypatch.setenv("IAO_LIBP2P_COMPUTE_CONSENT", "true")
    monkeypatch.setenv("IAO_LIBP2P_COMPUTE_CPU_PERCENT", "10")
    monkeypatch.setenv("IAO_LIBP2P_COMPUTE_MEMORY_BYTES", "268435456")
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
    monkeypatch.setenv("IAO_LIBP2P_COMPUTE_CONSENT", "true")
    monkeypatch.setenv("IAO_LIBP2P_COMPUTE_CPU_PERCENT", "10")
    monkeypatch.setenv("IAO_LIBP2P_COMPUTE_MEMORY_BYTES", "268435456")
    report = tmp_path / "report.json"
    report.write_text(json.dumps({
        "schema": "IAOGPT_LIBP2P_FEDERATION_V1",
        "local_consent_enabled": True,
        "peers": [{
            "peer_id": "12D3KooWPeerF",
            "multiaddrs": ["/ip4/9.9.9.9/tcp/4001"],
            "status": "PROTOCOL_VERIFIED",
            "consent": True,
            "negotiated_capabilities": ["edge.resource.offer", "llm.reasoning"],
            "lease_expires_at": time.time() + 3600,
        }],
    }), encoding="utf-8")
    stale = time.time() - 901
    os.utime(report, (stale, stale))
    assert federation_libp2p_llm.providers(report_path=report) == []


def test_public_multiaddr_filter_rejects_private_dns_and_mismatched_peer_ids():
    from omega.libp2p_federation import is_public_dialable_multiaddr

    assert is_public_dialable_multiaddr("/ip4/8.8.8.8/tcp/4001")
    assert is_public_dialable_multiaddr(
        "/ip4/8.8.8.8/tcp/4001/p2p/12D3KooWPeerA",
        expected_peer_id="12D3KooWPeerA",
    )
    assert not is_public_dialable_multiaddr("/ip4/127.0.0.1/tcp/4001")
    assert not is_public_dialable_multiaddr("/ip4/10.0.0.2/tcp/4001")
    assert not is_public_dialable_multiaddr("/dns4/internal.example/tcp/4001")
    assert not is_public_dialable_multiaddr(
        "/ip4/8.8.8.8/tcp/4001/p2p/other-peer",
        expected_peer_id="12D3KooWPeerA",
    )


def test_compute_provider_requires_separate_resource_opt_in(monkeypatch):
    monkeypatch.setenv("IAO_LIBP2P_CONSENT", "true")
    monkeypatch.delenv("IAO_LIBP2P_COMPUTE_CONSENT", raising=False)
    assert federation_libp2p_llm._local_compute_limits() is None
    monkeypatch.setenv("IAO_LIBP2P_COMPUTE_CONSENT", "true")
    monkeypatch.setenv("IAO_LIBP2P_COMPUTE_CPU_PERCENT", "0")
    monkeypatch.setenv("IAO_LIBP2P_COMPUTE_MEMORY_BYTES", "268435456")
    assert federation_libp2p_llm._local_compute_limits() is None
    monkeypatch.setenv("IAO_LIBP2P_COMPUTE_CPU_PERCENT", "10")
    assert federation_libp2p_llm._local_compute_limits() == (10, 268435456)


def test_native_request_consumes_remote_gpt_without_local_compute_offer(monkeypatch, tmp_path):
    import asyncio
    import sys
    from contextlib import nullcontext
    from types import ModuleType, SimpleNamespace
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    monkeypatch.setenv("IAO_LIBP2P_CONSENT", "true")
    monkeypatch.delenv("IAO_LIBP2P_COMPUTE_CONSENT", raising=False)
    monkeypatch.delenv("IAO_LIBP2P_COMPUTE_CPU_PERCENT", raising=False)
    monkeypatch.delenv("IAO_LIBP2P_COMPUTE_MEMORY_BYTES", raising=False)
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path))
    key = Ed25519PrivateKey.generate()
    peer_id = "12D3KooWPeerRequest"

    class Multiaddr:
        def __init__(self, value):
            self.value = value

    class Host:
        def run(self, **_kwargs):
            class Context:
                async def __aenter__(self):
                    return self
                async def __aexit__(self, *_args):
                    return None
            return Context()

        def get_peerstore(self):
            return SimpleNamespace(add_addrs=lambda *_args: None)

        async def connect(self, info):
            if info.addrs[0].startswith("/ip4/8.8.8.8"):
                raise OSError("first address unavailable")

    timeout_budgets = []
    clock = iter([0.0, 0.0, 4.0])
    trio = ModuleType("trio")
    trio.fail_after = lambda seconds: (
        timeout_budgets.append(seconds) or nullcontext()
    )
    trio.current_time = lambda: next(clock)
    trio.run = lambda async_fn: asyncio.run(async_fn())
    monkeypatch.setitem(sys.modules, "trio", trio)

    multiaddr = ModuleType("multiaddr")
    multiaddr.Multiaddr = Multiaddr
    monkeypatch.setitem(sys.modules, "multiaddr", multiaddr)
    libp2p = ModuleType("libp2p")
    libp2p.__path__ = []
    libp2p.new_host = lambda **_kwargs: Host()
    monkeypatch.setitem(sys.modules, "libp2p", libp2p)
    identity_utils = ModuleType("libp2p.identity_utils")
    identity_utils.create_identity_from_seed = lambda _seed: object()
    identity_utils.load_identity = lambda _path: object()
    identity_utils.save_identity = lambda *_args: None
    monkeypatch.setitem(sys.modules, "libp2p.identity_utils", identity_utils)
    tools_pkg = ModuleType("libp2p.tools")
    tools_pkg.__path__ = []
    monkeypatch.setitem(sys.modules, "libp2p.tools", tools_pkg)
    tools_utils = ModuleType("libp2p.tools.utils")
    tools_utils.info_from_p2p_addr = lambda address: SimpleNamespace(
        peer_id=peer_id, addrs=[address.value],
    )
    monkeypatch.setitem(sys.modules, "libp2p.tools.utils", tools_utils)

    identity_paths = []
    monkeypatch.setattr(
        "omega.libp2p_discovery._load_or_create_identity",
        lambda path, *_args: identity_paths.append(path) or object(),
    )
    monkeypatch.setattr(
        "omega.federation_identity.load_or_create_key",
        lambda _path: key,
    )

    captured = {}
    async def fake_request(_host, _peer, _key, capabilities, **kwargs):
        captured.update(capabilities=capabilities, kwargs=kwargs)
        return {
            "reasoning": {"response": {
                "result": "respuesta de nodo remoto",
                "model": "IAOGPT-test",
            }}
        }
    monkeypatch.setattr(
        "omega.libp2p_gpt_client.request_admitted_reasoning",
        fake_request,
    )

    answer = federation_libp2p_llm.request(
        {
            "peer_id": peer_id,
            "multiaddrs": [
                "/ip4/8.8.8.8/tcp/4001",
                "/ip4/9.9.9.9/tcp/4001",
            ],
            "model": "IAOGPT-native-reasoning",
        },
        [{"role": "user", "content": "pregunta"}],
        8,
    )
    assert answer == ("respuesta de nodo remoto", "IAOGPT-test")
    assert timeout_budgets == [8.0, 4.0]
    assert identity_paths == [
        tmp_path / "federation" / "libp2p" / "peer-identity.key"
    ]
    assert captured["capabilities"] == ["llm.reasoning"]
    assert captured["kwargs"]["consent"] is True
    assert "offer" not in captured["kwargs"]


def test_router_can_route_fresh_dht_candidates_without_verified_report(tmp_path, monkeypatch):
    from omega.libp2p_discovery import save_gpt_provider_candidates

    monkeypatch.setenv("IAO_LIBP2P_CONSENT", "true")
    monkeypatch.setenv("IAO_LIBP2P_COMPUTE_CONSENT", "true")
    monkeypatch.setenv("IAO_LIBP2P_COMPUTE_CPU_PERCENT", "10")
    monkeypatch.setenv("IAO_LIBP2P_COMPUTE_MEMORY_BYTES", "268435456")
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path))
    peer_id = "12D3KooW" + "B" * 40
    inventory = tmp_path / "federation" / "libp2p" / "gpt-provider-candidates.json"
    assert save_gpt_provider_candidates([{
        "peer_id": peer_id,
        "multiaddrs": ["/ip4/8.8.8.8/tcp/4001"],
    }], inventory) == 1

    peers = federation_libp2p_llm.providers(
        report_path=tmp_path / "missing-federation-report.json",
    )
    assert len(peers) == 1
    assert peers[0]["peer_id"] == peer_id
    assert peers[0]["discovery_status"] == "DISCOVERED_UNVERIFIED"
    assert peers[0]["negotiated_capabilities"] == []
    assert peers[0]["multiaddrs"] == [
        "/ip4/8.8.8.8/tcp/4001/p2p/" + peer_id
    ]
