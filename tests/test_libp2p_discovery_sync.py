from __future__ import annotations

import asyncio
import sys
from types import SimpleNamespace

from omega import libp2p_discovery


def test_discover_sync_forwards_timeout_inside_coroutine(monkeypatch):
    observed = {}
    bootstrap = ["/dnsaddr/bootstrap.libp2p.io/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN"]

    async def fake_discover_peers(bootstrap_addrs=None, *, timeout, federation_node=None, enable_nat_traversal=False):
        observed["bootstrap_addrs"] = bootstrap_addrs
        observed["timeout"] = timeout
        observed["federation_node"] = federation_node
        observed["enable_nat_traversal"] = enable_nat_traversal
        return {"status": "DISCOVERY_COMPLETED"}

    def fake_trio_run(async_fn, *args, **kwargs):
        # trio.run accepts async_fn and positional arguments, not arbitrary
        # keyword arguments intended for the async function.
        assert kwargs == {}
        return asyncio.run(async_fn(*args))

    monkeypatch.setattr(libp2p_discovery, "discover_peers", fake_discover_peers)
    monkeypatch.setitem(sys.modules, "trio", SimpleNamespace(run=fake_trio_run))

    result = libp2p_discovery.discover_sync(bootstrap, timeout=42.0)

    assert result == {"status": "DISCOVERY_COMPLETED"}
    assert observed == {"bootstrap_addrs": bootstrap, "timeout": 42.0, "federation_node": None, "enable_nat_traversal": False}


def test_peer_record_skips_unserializable_multiaddr_and_keeps_valid_alternative():
    class BinaryParseError(Exception):
        pass

    class BrokenMultiaddr:
        def __str__(self):
            raise BinaryParseError("wildcard SNI cannot be encoded")

    class ValidMultiaddr:
        def __str__(self):
            return "/ip4/203.0.113.10/tcp/4001"

    peer_id = SimpleNamespace(pretty=lambda: "12D3KooWValidPeerIdentity123456789")
    record = libp2p_discovery._peer_record(
        peer_id, [BrokenMultiaddr(), ValidMultiaddr()]
    )

    assert record is not None
    assert record["multiaddrs"] == ["/ip4/203.0.113.10/tcp/4001"]
    assert record["status"] == "DISCOVERED_UNVERIFIED"
    assert record["granted_capabilities"] == []


def test_peer_record_discards_peer_when_all_multiaddrs_are_unserializable():
    class BrokenMultiaddr:
        def __str__(self):
            raise ValueError("invalid multiaddr encoding")

    peer_id = SimpleNamespace(pretty=lambda: "12D3KooWValidPeerIdentity123456789")
    assert libp2p_discovery._peer_record(peer_id, [BrokenMultiaddr()]) is None



def test_federation_handshake_requires_explicit_local_consent(monkeypatch):
    monkeypatch.delenv("IAO_LIBP2P_FEDERATION_CONSENT", raising=False)
    assert libp2p_discovery.local_federation_consent_enabled() is False

    for value in ("0", "false", "no", "off", "", "invalid"):
        monkeypatch.setenv("IAO_LIBP2P_FEDERATION_CONSENT", value)
        assert libp2p_discovery.local_federation_consent_enabled() is False

    for value in ("1", "true", "yes", "on"):
        monkeypatch.setenv("IAO_LIBP2P_FEDERATION_CONSENT", value)
        assert libp2p_discovery.local_federation_consent_enabled() is True


def test_discover_sync_forwards_explicit_nat_traversal_opt_in(monkeypatch):
    observed = {}

    async def fake_discover_peers(bootstrap_addrs=None, *, timeout, federation_node=None, enable_nat_traversal=False):
        observed["enable_nat_traversal"] = enable_nat_traversal
        return {"status": "DISCOVERY_COMPLETED"}

    def fake_trio_run(async_fn, *args, **kwargs):
        assert kwargs == {}
        return asyncio.run(async_fn(*args))

    monkeypatch.setattr(libp2p_discovery, "discover_peers", fake_discover_peers)
    monkeypatch.setitem(sys.modules, "trio", SimpleNamespace(run=fake_trio_run))

    result = libp2p_discovery.discover_sync(timeout=12.0, enable_nat_traversal=True)

    assert result == {"status": "DISCOVERY_COMPLETED"}
    assert observed["enable_nat_traversal"] is True
