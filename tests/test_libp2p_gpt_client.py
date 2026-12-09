from __future__ import annotations

import asyncio
import sys
from contextlib import nullcontext
from types import ModuleType, SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.edge_admission import create_resource_offer
from omega.libp2p_gpt_client import request_admitted_reasoning


def _compute_offer(key):
    return create_resource_offer(
        key, role="compute", memory_bytes=1024 * 1024,
        cpu_percent=10, consent=True, compute_opt_in=True,
        lease_seconds=600,
    )


def test_outbound_gpt_requires_local_consent():
    async def call():
        await request_admitted_reasoning(
            None, None, Ed25519PrivateKey.generate(),
            ["edge.resource.offer", "llm.reasoning"],
            offer={}, prompt="hola", consent=False,
        )
    with pytest.raises(ValueError, match="P2P_LOCAL_CONSENT_REQUIRED"):
        asyncio.run(call())


def test_outbound_gpt_requires_signed_compute_opt_in():
    key = Ed25519PrivateKey.generate()
    offer = create_resource_offer(
        key, role="storage", storage_bytes=4096,
        consent=True, lease_seconds=600,
    )
    async def call():
        await request_admitted_reasoning(
            None, None, key, ["edge.resource.offer", "llm.reasoning"],
            offer=offer, prompt="hola", consent=True,
        )
    with pytest.raises(ValueError, match="P2P_LOCAL_COMPUTE_OPT_IN_REQUIRED"):
        asyncio.run(call())


def test_outbound_gpt_rejects_offer_signed_by_another_identity():
    key = Ed25519PrivateKey.generate()
    other = Ed25519PrivateKey.generate()
    offer = _compute_offer(other)
    async def call():
        await request_admitted_reasoning(
            None, None, key, ["edge.resource.offer", "llm.reasoning"],
            offer=offer, prompt="hola", consent=True,
        )
    with pytest.raises(ValueError, match="P2P_LOCAL_COMPUTE_OFFER_KEY_MISMATCH"):
        asyncio.run(call())


def test_outbound_gpt_admits_before_requesting_reasoning(monkeypatch):
    import omega.libp2p_federation as federation

    key = Ed25519PrivateKey.generate()
    offer = _compute_offer(key)
    events = []

    async def admit(*_args, **_kwargs):
        events.append("admitted")
        return {"attestation": {"verified": True, "transport": "libp2p", "libp2p_peer_id": "peer-test"}, "admission": {"status": "ACTIVE_LIMITED"}}

    async def reason(*_args, **_kwargs):
        events.append("reasoning")
        return {"attestation": {"verified": True, "transport": "libp2p", "libp2p_peer_id": "peer-test"}, "response": {
            "type": "reasoning.response", "result": "respuesta GPT",
        }}

    monkeypatch.setattr(federation, "submit_resource_offer", admit)
    monkeypatch.setattr(federation, "request_reasoning", reason)
    result = asyncio.run(request_admitted_reasoning(
        object(), "peer-test", key,
        ["edge.resource.offer", "llm.reasoning"],
        offer=offer, prompt="Explica la red", consent=True,
    ))
    assert events == ["admitted", "reasoning"]
    assert result["status"] == "GPT_REASONING_EXCHANGED"
    assert result["reasoning"]["response"]["result"] == "respuesta GPT"


def test_outbound_gpt_does_not_reason_if_remote_admission_fails(monkeypatch):
    import omega.libp2p_federation as federation

    key = Ed25519PrivateKey.generate()
    offer = _compute_offer(key)
    called = []

    async def admit(*_args, **_kwargs):
        return {"attestation": {"verified": True, "transport": "libp2p", "libp2p_peer_id": "peer-test"}, "admission": {"status": "REJECTED"}}

    async def reason(*_args, **_kwargs):
        called.append(True)
        return {}

    monkeypatch.setattr(federation, "submit_resource_offer", admit)
    monkeypatch.setattr(federation, "request_reasoning", reason)
    with pytest.raises(ValueError, match="P2P_REMOTE_COMPUTE_ADMISSION_NOT_ACTIVE"):
        asyncio.run(request_admitted_reasoning(
            object(), "peer-test", key,
            ["edge.resource.offer", "llm.reasoning"],
            offer=offer, prompt="hola", consent=True,
        ))
    assert called == []


def test_discovery_dials_verified_peer_then_requests_reasoning(monkeypatch):
    import omega.libp2p_discovery as discovery
    import omega.libp2p_gpt_client as client

    key = Ed25519PrivateKey.generate()
    offer = _compute_offer(key)
    peer_id = "12D3KooW" + "A" * 40
    candidate = {
        "peer_id": peer_id,
        "multiaddrs": ["/ip4/8.8.8.8/tcp/4001"],
        "status": "DISCOVERED_UNVERIFIED",
    }

    async def find(_dht, _network_id, *, limit):
        assert limit == 2
        return [candidate]

    class Multiaddr:
        def __init__(self, value):
            self.value = value

    class TrioModule:
        @staticmethod
        def fail_after(_seconds):
            return nullcontext()

    monkeypatch.setitem(sys.modules, "trio", TrioModule)
    multiaddr_module = ModuleType("multiaddr")
    multiaddr_module.Multiaddr = Multiaddr
    monkeypatch.setitem(sys.modules, "multiaddr", multiaddr_module)
    utils = ModuleType("libp2p.tools.utils")
    utils.info_from_p2p_addr = lambda address: SimpleNamespace(
        peer_id=peer_id, addrs=[address.value],
    )
    monkeypatch.setitem(sys.modules, "libp2p.tools.utils", utils)
    monkeypatch.setattr(discovery, "find_gpt_providers", find)

    connected = []
    class Host:
        async def connect(self, peer_info):
            connected.append(peer_info.peer_id)

    async def admitted(*_args, **_kwargs):
        return {
            "status": "GPT_REASONING_EXCHANGED",
            "peer_id": peer_id,
            "admission": {"admission": {"status": "ACTIVE_LIMITED"}},
            "reasoning": {"response": {"result": "nodo independiente"}},
        }
    monkeypatch.setattr(client, "request_admitted_reasoning", admitted)

    result = asyncio.run(client.discover_and_request_reasoning(
        object(), Host(), key,
        ["edge.resource.offer", "llm.reasoning"],
        offer=offer, prompt="saluda", consent=True, max_candidates=2,
    ))
    assert connected == [peer_id]
    assert result["status"] == "GPT_REASONING_EXCHANGED"
    assert result["candidate_status"] == "DISCOVERED_UNVERIFIED"
