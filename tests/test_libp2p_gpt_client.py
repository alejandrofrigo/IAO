from __future__ import annotations

import asyncio
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.libp2p_gpt_client import request_admitted_reasoning


def test_outbound_gpt_requires_local_network_consent():
    async def call():
        await request_admitted_reasoning(
            None, None, Ed25519PrivateKey.generate(),
            ["llm.reasoning"], prompt="hola", consent=False,
        )
    with pytest.raises(ValueError, match="P2P_LOCAL_CONSENT_REQUIRED"):
        asyncio.run(call())


def test_consumer_can_request_gpt_without_offering_compute(monkeypatch):
    import omega.libp2p_federation as federation

    async def reason(*_args, **_kwargs):
        return {
            "attestation": {
                "verified": True, "transport": "libp2p",
                "libp2p_peer_id": "peer-test",
            },
            "response": {
                "type": "reasoning.response", "result": "respuesta GPT",
                "request_id": "bound-request",
            },
        }

    monkeypatch.setattr(federation, "request_reasoning", reason)
    result = asyncio.run(request_admitted_reasoning(
        object(), "peer-test", Ed25519PrivateKey.generate(),
        ["llm.reasoning"], prompt="Explica la red", consent=True,
    ))
    assert result["status"] == "GPT_REASONING_EXCHANGED"
    assert result["states"] == ["AUTHENTICATED", "GPT_REASONING_EXCHANGED"]
    assert result["reasoning"]["response"]["result"] == "respuesta GPT"


def test_outbound_gpt_rejects_unverified_remote_peer(monkeypatch):
    import omega.libp2p_federation as federation

    async def reason(*_args, **_kwargs):
        return {
            "attestation": {
                "verified": False, "transport": "libp2p",
                "libp2p_peer_id": "attacker-peer",
            },
            "response": {
                "type": "reasoning.response", "result": "forged",
            },
        }

    monkeypatch.setattr(federation, "request_reasoning", reason)
    with pytest.raises(ValueError, match="P2P_REMOTE_PEER_ATTESTATION_INVALID"):
        asyncio.run(request_admitted_reasoning(
            object(), "peer-test", Ed25519PrivateKey.generate(),
            ["llm.reasoning"], prompt="hola", consent=True,
        ))


def test_discovery_dials_candidate_then_requests_gpt_without_compute_offer(monkeypatch):
    import sys
    from contextlib import nullcontext
    from types import ModuleType, SimpleNamespace
    import omega.libp2p_discovery as discovery
    import omega.libp2p_gpt_client as client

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
            "reasoning": {"response": {"result": "nodo independiente"}},
        }
    monkeypatch.setattr(client, "request_admitted_reasoning", admitted)

    result = asyncio.run(client.discover_and_request_reasoning(
        object(), Host(), Ed25519PrivateKey.generate(),
        ["llm.reasoning"], prompt="saluda", consent=True, max_candidates=2,
    ))
    assert connected == [peer_id]
    assert result["status"] == "GPT_REASONING_EXCHANGED"
    assert result["states"] == [
        "DISCOVERED_UNVERIFIED", "AUTHENTICATED", "GPT_REASONING_EXCHANGED",
    ]
    assert "ADMITTED" not in result["states"]
    assert result["candidate_status"] == "DISCOVERED_UNVERIFIED"


def test_two_independent_libp2p_hosts_exchange_gpt_without_consumer_compute_offer(tmp_path):
    """Exercise real TCP/libp2p streams between separately keyed hosts."""
    pytest.importorskip("multiaddr")
    pytest.importorskip("libp2p")
    import trio
    from multiaddr import Multiaddr
    from libp2p import new_host
    from libp2p.peer.peerinfo import PeerInfo
    from omega.libp2p_federation import make_local_gpt_reasoning_handler, register_protocol

    async def scenario(local_compute_opt_in):
        host_a = new_host()
        host_b = new_host()
        key_a = Ed25519PrivateKey.generate()
        key_b = Ed25519PrivateKey.generate()
        caps = ["llm.reasoning"]

        class NodeBModelAdapter:
            model_id = "gpt-node-b-test"

            def chat(self, messages):
                assert messages == [{
                    "role": "user", "content": "¿Qué nodo responde?",
                }]
                return "Respuesta GPT desde el nodo B"

        local_gpt = make_local_gpt_reasoning_handler(NodeBModelAdapter())
        async with host_b.run(listen_addrs=[Multiaddr("/ip4/127.0.0.1/tcp/0")]):
            register_protocol(
                host_b, key_b, caps, consent=True,
                local_compute_opt_in=local_compute_opt_in,
                reasoning_handler=local_gpt,
            )
            addresses = host_b.get_addrs()
            assert addresses
            peer_info = PeerInfo(peer_id=host_b.get_id(), addrs=addresses)
            async with host_a.run(listen_addrs=[Multiaddr("/ip4/127.0.0.1/tcp/0")]):
                await host_a.connect(peer_info)
                return await request_admitted_reasoning(
                    host_a, host_b.get_id(), key_a, caps,
                    prompt="¿Qué nodo responde?", consent=True,
                )

    async def bounded():
        with trio.fail_after(60):
            result = await scenario(True)
            assert result["status"] == "GPT_REASONING_EXCHANGED"
            assert result["states"] == ["AUTHENTICATED", "GPT_REASONING_EXCHANGED"]
            assert result["reasoning"]["response"]["result"] == "Respuesta GPT desde el nodo B"

    trio.run(bounded)


def test_provider_refuses_reasoning_without_its_own_compute_consent():
    pytest.importorskip("multiaddr")
    pytest.importorskip("libp2p")
    import trio
    from multiaddr import Multiaddr
    from libp2p import new_host
    from libp2p.peer.peerinfo import PeerInfo
    from omega.libp2p_federation import make_local_gpt_reasoning_handler, register_protocol

    async def scenario():
        host_a, host_b = new_host(), new_host()
        key_a, key_b = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        adapter = type("Adapter", (), {"chat": lambda self, _messages: "must not run"})()
        handler = make_local_gpt_reasoning_handler(adapter)
        async with host_b.run(listen_addrs=[Multiaddr("/ip4/127.0.0.1/tcp/0")]):
            register_protocol(
                host_b, key_b, ["llm.reasoning"], consent=True,
                local_compute_opt_in=False, reasoning_handler=handler,
            )
            info = PeerInfo(peer_id=host_b.get_id(), addrs=host_b.get_addrs())
            async with host_a.run(listen_addrs=[Multiaddr("/ip4/127.0.0.1/tcp/0")]):
                await host_a.connect(info)
                with pytest.raises(ValueError, match="P2P_PROVIDER_COMPUTE_CONSENT_DISABLED"):
                    await request_admitted_reasoning(
                        host_a, host_b.get_id(), key_a, ["llm.reasoning"],
                        prompt="hola", consent=True,
                    )

    async def bounded():
        with trio.fail_after(60):
            await scenario()

    trio.run(bounded)
