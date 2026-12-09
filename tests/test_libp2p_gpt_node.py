from __future__ import annotations

import sys
from types import ModuleType, SimpleNamespace

import pytest

from omega.libp2p_gpt_node import _listen_addresses, build_runtime


def test_gpt_node_separates_provider_compute_consent_from_network_consent():
    from omega.libp2p_gpt_node import _compute_opt_in

    assert _compute_opt_in({"IAO_LIBP2P_CONSENT": "true"}) is False
    with pytest.raises(RuntimeError, match="P2P_LOCAL_COMPUTE_LIMITS_INVALID"):
        _compute_opt_in({"IAO_LIBP2P_COMPUTE_CONSENT": "true"})
    with pytest.raises(RuntimeError, match="P2P_LOCAL_COMPUTE_LIMITS_INVALID"):
        _compute_opt_in({
            "IAO_LIBP2P_COMPUTE_CONSENT": "true",
            "IAO_LIBP2P_COMPUTE_CPU_PERCENT": "0",
            "IAO_LIBP2P_COMPUTE_MEMORY_BYTES": "1024",
        })
    assert _compute_opt_in({
        "IAO_LIBP2P_COMPUTE_CONSENT": "true",
        "IAO_LIBP2P_COMPUTE_CPU_PERCENT": "10",
        "IAO_LIBP2P_COMPUTE_MEMORY_BYTES": "268435456",
    }) is True


def test_gpt_node_requires_explicit_local_network_consent():
    with pytest.raises(RuntimeError, match="P2P_LOCAL_CONSENT_REQUIRED"):
        build_runtime(env={"IAO_LIBP2P_CONSENT": "false"})


def test_gpt_node_requires_a_direct_local_model_adapter(monkeypatch, tmp_path):
    libp2p_module = ModuleType("libp2p")
    libp2p_module.__path__ = []
    libp2p_module.new_host = lambda **_kw: object()
    monkeypatch.setitem(sys.modules, "libp2p", libp2p_module)
    identity_utils = ModuleType("libp2p.identity_utils")
    identity_utils.create_identity_from_seed = lambda _seed: object()
    identity_utils.load_identity = lambda _path: object()
    identity_utils.save_identity = lambda _key, _path: None
    monkeypatch.setitem(sys.modules, "libp2p.identity_utils", identity_utils)
    monkeypatch.setattr("omega.libp2p_discovery._load_or_create_identity", lambda *_args: object())
    monkeypatch.setattr("omega.federation_identity.load_or_create_key", lambda _path: object())
    monkeypatch.setattr("omega.adapters.model.adapter_from_env", lambda _env: None)

    with pytest.raises(RuntimeError, match="P2P_LOCAL_GPT_ADAPTER_REQUIRED"):
        build_runtime(env={
            "IAO_LIBP2P_CONSENT": "true",
            "IAO_STATE_DIR": str(tmp_path),
            "MODEL_ADAPTER": "openai-responses",
        })


def test_gpt_node_builds_with_direct_adapter_and_persistent_admission(monkeypatch, tmp_path):
    host = object()
    captured = {}
    adapter = SimpleNamespace(model_id="gpt-local", chat=lambda _messages: "answer")
    libp2p_module = ModuleType("libp2p")
    libp2p_module.__path__ = []
    libp2p_module.new_host = lambda **kwargs: captured.update(kwargs) or host
    monkeypatch.setitem(sys.modules, "libp2p", libp2p_module)
    multiaddr_module = ModuleType("multiaddr")
    multiaddr_module.Multiaddr = lambda value: SimpleNamespace(value=value)
    monkeypatch.setitem(sys.modules, "multiaddr", multiaddr_module)
    identity_utils = ModuleType("libp2p.identity_utils")
    identity_utils.create_identity_from_seed = lambda _seed: object()
    identity_utils.load_identity = lambda _path: object()
    identity_utils.save_identity = lambda _key, _path: None
    monkeypatch.setitem(sys.modules, "libp2p.identity_utils", identity_utils)
    monkeypatch.setattr("omega.libp2p_discovery._load_or_create_identity", lambda *_args: "transport-key")
    monkeypatch.setattr("omega.federation_identity.load_or_create_key", lambda _path: "ed25519-key")
    monkeypatch.setattr("omega.adapters.model.adapter_from_env", lambda _env: adapter)

    built_host, built_adapter, identity_key, admission = build_runtime(env={
        "IAO_LIBP2P_CONSENT": "true",
        "IAO_STATE_DIR": str(tmp_path),
        "MODEL_ADAPTER": "openai-responses",
        "MODEL_ID": "gpt-local",
        "OPENAI_API_KEY": "test-secret",
        "IAO_LIBP2P_ANNOUNCE_ADDRESSES": "/ip4/8.8.8.8/tcp/4001",
    })
    assert built_host is host
    assert built_adapter is adapter
    assert identity_key == "ed25519-key"
    assert admission.database.endswith("edge-admission.sqlite3")
    assert [address.value for address in captured["announce_addrs"]] == [
        "/ip4/8.8.8.8/tcp/4001"
    ]


def test_gpt_node_listen_addresses_are_bounded_and_validated():
    assert _listen_addresses("/ip4/0.0.0.0/tcp/4001") == [
        "/ip4/0.0.0.0/tcp/4001"
    ]
    assert len(_listen_addresses("/ip4/0.0.0.0/tcp/4001,/ip6/::/tcp/4001")) == 2
    assert _listen_addresses("") == ["/ip4/0.0.0.0/tcp/4001"]
    with pytest.raises(ValueError, match="P2P_LISTEN_ADDRESSES_INVALID"):
        _listen_addresses(",".join(f"/ip4/0.0.0.0/tcp/{4000+i}" for i in range(9)))


def test_gpt_node_bootstrap_uses_bounded_default_or_operator_list():
    from omega.libp2p_gpt_node import _bootstrap_addresses

    defaults = _bootstrap_addresses(None)
    assert 1 <= len(defaults) <= 8
    assert all("/p2p/" in address for address in defaults)
    configured = _bootstrap_addresses(
        "/ip4/1.1.1.1/tcp/4001/p2p/12D3KooWTestPeer"
    )
    assert configured == ["/ip4/1.1.1.1/tcp/4001/p2p/12D3KooWTestPeer"]
    assert _bootstrap_addresses("") == []


def test_gpt_node_only_announces_explicit_public_dialable_addresses():
    from omega.libp2p_gpt_node import _announce_addresses

    assert _announce_addresses(None) == []
    assert _announce_addresses("/ip4/8.8.8.8/tcp/4001") == [
        "/ip4/8.8.8.8/tcp/4001"
    ]
    with pytest.raises(ValueError, match="P2P_ANNOUNCE_ADDRESSES_MUST_BE_PUBLIC_IP_TCP"):
        _announce_addresses("/ip4/0.0.0.0/tcp/4001")
    with pytest.raises(ValueError, match="P2P_ANNOUNCE_ADDRESSES_MUST_BE_PUBLIC_IP_TCP"):
        _announce_addresses("/ip4/192.168.1.20/tcp/4001")
    with pytest.raises(ValueError, match="P2P_ANNOUNCE_ADDRESSES_MUST_BE_PUBLIC_IP_TCP"):
        _announce_addresses("/dns4/node.example/tcp/4001")


def test_gpt_node_network_id_is_validated_and_stable():
    from omega.libp2p_gpt_node import _network_id
    from omega.libp2p_discovery import gpt_provider_content_id

    assert _network_id(None) == "iaogpt-mainnet-v1"
    assert gpt_provider_content_id("network-a") == gpt_provider_content_id("network-a")
    assert gpt_provider_content_id("network-a") != gpt_provider_content_id("network-b")
    with pytest.raises(ValueError, match="P2P_NETWORK_ID_INVALID"):
        _network_id("Main Net!")


def test_dht_gpt_provider_discovery_returns_unverified_candidates_only():
    from types import SimpleNamespace
    from omega.libp2p_discovery import find_gpt_providers, gpt_provider_content_id

    peer = SimpleNamespace(pretty=lambda: "12D3KooW" + "A" * 40)
    class PeerStore:
        def addrs(self, _peer_id):
            return ["/ip4/8.8.8.8/tcp/4001"]
    class DHT:
        host = SimpleNamespace(get_peerstore=lambda: PeerStore())

        async def find_providers(self, content_id, *, count):
            assert content_id == gpt_provider_content_id("testnet")
            assert count == 64
            return [SimpleNamespace(peer_id=peer)]

    import asyncio
    records = asyncio.run(find_gpt_providers(DHT(), "testnet"))
    assert len(records) == 1
    assert records[0]["status"] == "DISCOVERED_UNVERIFIED"
    assert records[0]["granted_capabilities"] == []
    assert records[0]["source"] == "libp2p_kad_dht_gpt_provider"


def test_dht_provider_discovery_uses_addresses_returned_with_provider_record():
    from types import SimpleNamespace
    from omega.libp2p_discovery import find_gpt_providers, gpt_provider_content_id

    peer = SimpleNamespace(pretty=lambda: "12D3KooW" + "B" * 40)
    advertised = ["/ip4/9.9.9.9/tcp/4100"]

    class EmptyPeerStore:
        def addrs(self, _peer_id):
            return []

    class DHT:
        host = SimpleNamespace(get_peerstore=lambda: EmptyPeerStore())

        async def find_providers(self, content_id, *, count):
            assert content_id == gpt_provider_content_id("testnet")
            assert count == 64
            return [SimpleNamespace(peer_id=peer, addrs=advertised)]

    import asyncio
    records = asyncio.run(find_gpt_providers(DHT(), "testnet"))
    assert len(records) == 1
    assert records[0]["multiaddrs"] == advertised
    assert records[0]["status"] == "DISCOVERED_UNVERIFIED"
    assert records[0]["granted_capabilities"] == []
