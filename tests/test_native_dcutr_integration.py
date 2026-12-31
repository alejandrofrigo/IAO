from __future__ import annotations

import json
from contextlib import AsyncExitStack
from pathlib import Path

import pytest


def test_native_dcutr_upgrades_relay_and_preserves_signed_application_message(tmp_path):
    """Exercise the pinned py-libp2p DCUtR stack with three real loopback hosts.

    This is a local transport integration test, not evidence of public-NAT
    reachability or independent operators. Relay HOP is explicitly enabled
    only on the disposable test relay. The application peers grant only the
    signed federation.message capability for this test.
    """
    pytest.importorskip("libp2p")
    trio = pytest.importorskip("trio")

    async def exercise() -> dict[str, object]:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from libp2p import new_host
        from libp2p.peer.peerinfo import PeerInfo
        from libp2p.tools.anyio_service import background_trio_service
        from multiaddr import Multiaddr

        from omega.libp2p_nat_traversal import configure_nat_traversal
        from omega.sovereign_libp2p_transport import (
            register_sovereign_protocol,
            send_signed_application_message,
        )
        from omega.sovereign_peer_cycle import SovereignPeerLedger

        relay, peer_a, peer_b = (new_host() for _ in range(3))
        hosts = (relay, peer_a, peer_b)
        runtimes = (
            configure_nat_traversal(relay, allow_hop=True),
            configure_nat_traversal(peer_a, allow_hop=False),
            configure_nat_traversal(peer_b, allow_hop=False),
        )
        handler_calls = {"peer_a": 0, "peer_b": 0}

        for label, runtime in (("peer_a", runtimes[1]), ("peer_b", runtimes[2])):
            original = runtime.dcutr._handle_dcutr_stream

            async def tracked(stream, *, _label=label, _original=original):
                handler_calls[_label] += 1
                await _original(stream)

            runtime.dcutr._handle_dcutr_stream = tracked

        async with AsyncExitStack() as stack:
            listen = [Multiaddr("/ip4/127.0.0.1/tcp/0")]
            for host in hosts:
                await stack.enter_async_context(host.run(listen))

            for runtime in runtimes:
                for service in runtime.services:
                    await stack.enter_async_context(background_trio_service(service))
            for runtime in runtimes:
                await runtime.dcutr.event_started.wait()

            relay_id = relay.get_id()
            relay_addrs = relay.get_addrs()
            assert relay_addrs, "TEST_RELAY_HAS_NO_LISTEN_ADDRESS"
            relay_info = PeerInfo(relay_id, relay_addrs)

            await peer_a.connect(relay_info)
            await peer_b.connect(relay_info)
            for runtime in runtimes[1:]:
                discovery = runtime.relay_transport.discovery
                await discovery._add_relay(relay_id)
                assert await discovery.make_reservation(relay_id), (
                    "TEST_RELAY_RESERVATION_FAILED"
                )

            relay_addr = str(relay_addrs[0])
            if f"/p2p/{relay_id}" not in relay_addr:
                relay_addr = f"{relay_addr}/p2p/{relay_id}"
            circuit_addr = Multiaddr(
                f"{relay_addr}/p2p-circuit/p2p/{peer_b.get_id()}"
            )

            # Force the first peer route to be the relay circuit only. This
            # prevents DCUtR's unilateral direct-dial fast path bypassing its
            # /libp2p/dcutr exchange.
            peer_a.get_peerstore().clear_addrs(peer_b.get_id())
            peer_a.get_peerstore().add_addrs(peer_b.get_id(), [circuit_addr], 3600)
            await runtimes[1].relay_transport.dial(circuit_addr)
            assert not await runtimes[1].dcutr._verify_direct_connection(peer_b.get_id()), (
                "INITIAL_CONNECTION_WAS_NOT_RELAYED"
            )

            upgraded = await runtimes[1].dcutr.initiate_hole_punch(peer_b.get_id())
            assert upgraded, "DCUTR_UPGRADE_FAILED"
            assert await runtimes[1].dcutr._verify_direct_connection(peer_b.get_id()), (
                "DIRECT_TRANSPORT_NOT_VERIFIED"
            )
            assert handler_calls["peer_b"] > 0, "REMOTE_DCUTR_HANDLER_NOT_INVOKED"

            key_a = Ed25519PrivateKey.generate()
            key_b = Ed25519PrivateKey.generate()
            ledger_a = SovereignPeerLedger(tmp_path / "peer-a.sqlite3")
            ledger_b = SovereignPeerLedger(tmp_path / "peer-b.sqlite3")
            capabilities = ["federation.message"]
            register_sovereign_protocol(
                peer_a, key_a, ledger_a, capabilities, consent=True,
            )
            register_sovereign_protocol(
                peer_b, key_b, ledger_b, capabilities, consent=True,
            )
            message = await send_signed_application_message(
                peer_a, peer_b.get_id(), key_a, ledger_a, capabilities,
                sequence=1, capability="federation.message",
                payload={"kind": "native.dcutr.integration", "value": "verified"},
                consent=True,
            )
            assert message["status"] == "SIGNED_RECEIPT_VERIFIED"

            evidence = {
                "schema": "iaogpt.native-dcutr-loopback.v1",
                "scope": "three local loopback hosts; not public-NAT evidence",
                "relay_peer_id": str(relay_id),
                "peer_a_id": str(peer_a.get_id()),
                "peer_b_id": str(peer_b.get_id()),
                "initial_connection": "circuit-relay-v2",
                "dcutr_remote_handler_calls": handler_calls["peer_b"],
                "dcutr_upgrade_returned_true": upgraded,
                "direct_transport_verified": True,
                "signed_application_message": message["status"],
                "application_capability": "federation.message",
                "storage_or_compute_consent_granted": False,
            }
            Path("native-dcutr-evidence.json").write_text(
                json.dumps(evidence, sort_keys=True, indent=2) + "\n",
                encoding="utf-8",
            )
            return evidence

    evidence = trio.run(exercise)
    assert evidence["direct_transport_verified"] is True
    assert evidence["signed_application_message"] == "SIGNED_RECEIPT_VERIFIED"
