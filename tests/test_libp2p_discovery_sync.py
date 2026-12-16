from __future__ import annotations

import asyncio
import sys
from types import SimpleNamespace

from omega import libp2p_discovery


def test_discover_sync_forwards_timeout_inside_coroutine(monkeypatch):
    observed = {}
    bootstrap = ["/dnsaddr/bootstrap.libp2p.io/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN"]

    async def fake_discover_peers(bootstrap_addrs=None, *, timeout):
        observed["bootstrap_addrs"] = bootstrap_addrs
        observed["timeout"] = timeout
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
    assert observed == {"bootstrap_addrs": bootstrap, "timeout": 42.0}



def test_peer_record_skips_unprintable_wildcard_multiaddr_without_losing_valid_peers():
    class PeerId:
        def pretty(self):
            return "12D3KooWValidPeerIdentityExample"

    class InvalidWildcardAddress:
        def __str__(self):
            raise RuntimeError("invalid wildcard SNI multiaddr")

    class ValidAddress:
        def __str__(self):
            return "/ip4/127.0.0.1/tcp/4001"

    record = libp2p_discovery._peer_record(
        PeerId(), [InvalidWildcardAddress(), ValidAddress()],
    )

    assert record is not None
    assert record["peer_id"] == "12D3KooWValidPeerIdentityExample"
    assert record["multiaddrs"] == ["/ip4/127.0.0.1/tcp/4001"]
    assert record["status"] == "DISCOVERED_UNVERIFIED"


def test_peer_record_drops_only_invalid_addresses_and_returns_none_if_no_dialable_address():
    class PeerId:
        def pretty(self):
            return "12D3KooWValidPeerIdentityExample"

    class InvalidWildcardAddress:
        def __str__(self):
            raise ValueError("invalid wildcard SNI multiaddr")

    assert libp2p_discovery._peer_record(
        PeerId(), [InvalidWildcardAddress()],
    ) is None
