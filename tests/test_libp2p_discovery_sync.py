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
