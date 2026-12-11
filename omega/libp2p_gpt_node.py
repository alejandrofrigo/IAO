"""Opt-in, persistent libp2p GPT-serving node for IAOGPT.

This daemon is deliberately separate from the outbound-only DHT discovery
worker. It listens for authenticated peers only when the local operator sets
IAO_LIBP2P_CONSENT=true and selects a direct local model adapter.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

TRUTHY = {"1", "true", "yes", "on"}
CAPABILITIES = ("edge.resource.offer", "llm.reasoning")


def _enabled(value: str | None) -> bool:
    return isinstance(value, str) and value.strip().lower() in TRUTHY


def _compute_opt_in(values: dict[str, str]) -> bool:
    """Validate provider-side compute consent and its declared resource bounds."""
    if not _enabled(values.get("IAO_LIBP2P_COMPUTE_CONSENT")):
        return False
    try:
        cpu = int(values.get("IAO_LIBP2P_COMPUTE_CPU_PERCENT", ""))
        memory = int(values.get("IAO_LIBP2P_COMPUTE_MEMORY_BYTES", ""))
    except (TypeError, ValueError) as exc:
        raise RuntimeError("P2P_LOCAL_COMPUTE_LIMITS_INVALID") from exc
    if not 1 <= cpu <= 100 or not 1 <= memory <= (1 << 40):
        raise RuntimeError("P2P_LOCAL_COMPUTE_LIMITS_INVALID")
    return True


def _listen_addresses(value: str | None) -> list[str]:
    raw = value or "/ip4/0.0.0.0/tcp/4001"
    addresses = [item.strip() for item in raw.split(",") if item.strip()]
    if not addresses or len(addresses) > 8:
        raise ValueError("P2P_LISTEN_ADDRESSES_INVALID")
    if any(not item.startswith("/") or len(item) > 512 for item in addresses):
        raise ValueError("P2P_LISTEN_ADDRESSES_INVALID")
    return addresses


def _network_id(value: str | None) -> str:
    selected = value or "iaogpt-mainnet-v1"
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,63}", selected):
        raise ValueError("P2P_NETWORK_ID_INVALID")
    return selected


def _bootstrap_addresses(value: str | None) -> list[str]:
    from omega.libp2p_discovery import DEFAULT_BOOTSTRAP, _validate_bootstrap

    if value is None:
        return _validate_bootstrap(DEFAULT_BOOTSTRAP)
    values = [item.strip() for item in value.split(",") if item.strip()]
    return _validate_bootstrap(values)


def _announce_addresses(value: str | None) -> list[str]:
    from omega.libp2p_federation import is_public_dialable_multiaddr

    if value is None or not value.strip():
        return []
    values = [item.strip() for item in value.split(",") if item.strip()]
    if len(values) > 8 or any(not is_public_dialable_multiaddr(item) for item in values):
        raise ValueError("P2P_ANNOUNCE_ADDRESSES_MUST_BE_PUBLIC_IP_TCP")
    return sorted(set(values))


def build_runtime(*, env: dict[str, str] | None = None) -> tuple[Any, Any, Any, list[str]]:
    """Construct host, local adapter, signed identity and admission registry."""
    values = dict(os.environ if env is None else env)
    if not _enabled(values.get("IAO_LIBP2P_CONSENT")):
        raise RuntimeError("P2P_LOCAL_CONSENT_REQUIRED")

    from libp2p import new_host
    announce_addresses = _announce_addresses(
        values.get("IAO_LIBP2P_ANNOUNCE_ADDRESSES")
    )
    from libp2p.identity_utils import (
        create_identity_from_seed, load_identity, save_identity,
    )
    from omega.adapters.model import adapter_from_env
    from omega.edge_admission import EdgeAdmissionRegistry
    from omega.federation_identity import load_or_create_key
    from omega.libp2p_discovery import _load_or_create_identity

    state = Path(values.get("IAO_STATE_DIR", "/var/lib/iao")).expanduser()
    state.mkdir(parents=True, exist_ok=True)
    p2p_state = state / "federation" / "libp2p"
    p2p_state.mkdir(parents=True, exist_ok=True)
    transport_key = _load_or_create_identity(
        p2p_state / "peer-identity.key",
        create_identity_from_seed, load_identity, save_identity,
    )
    identity_key = load_or_create_key(state / "federation-node-ed25519.key")
    # This is intentionally a direct adapter_from_env result, not the
    # federated RouterModelAdapter: a peer request must never recurse to peers.
    model_adapter = adapter_from_env(values)
    if model_adapter is None:
        raise RuntimeError("P2P_LOCAL_GPT_ADAPTER_REQUIRED")
    # py-libp2p uses announce_addrs in BasicHost.get_addrs(); this is the
    # address source consumed by Kademlia's provider records and signed peer
    # records. Adding addresses only to the peerstore would not change it.
    advertised = None
    if announce_addresses:
        from multiaddr import Multiaddr
        advertised = [Multiaddr(item) for item in announce_addresses]
    host = new_host(key_pair=transport_key, announce_addrs=advertised)
    admission = EdgeAdmissionRegistry(state / "edge-admission.sqlite3")
    return host, model_adapter, identity_key, admission


async def serve(*, env: dict[str, str] | None = None) -> None:
    """Run a persistent inbound libp2p listener until process shutdown."""
    import trio
    from multiaddr import Multiaddr
    from omega.libp2p_federation import (
        make_local_gpt_reasoning_handler, register_protocol,
    )
    from omega.libp2p_discovery import (
        find_gpt_providers, gpt_provider_content_id,
        save_gpt_provider_candidates,
    )

    values = dict(os.environ if env is None else env)
    from libp2p.kad_dht.kad_dht import DHTMode, KadDHT
    from libp2p.tools.anyio_service import background_trio_service
    from libp2p.tools.utils import info_from_p2p_addr

    host, adapter, identity_key, admission = build_runtime(env=values)
    listen_addresses = _listen_addresses(values.get("IAO_LIBP2P_LISTEN_ADDRESSES"))
    bootstrap_addresses = _bootstrap_addresses(values.get("IAO_LIBP2P_BOOTSTRAP_PEERS"))
    network_id = _network_id(values.get("IAO_NETWORK_ID"))
    addresses = [Multiaddr(item) for item in listen_addresses]
    callback = make_local_gpt_reasoning_handler(adapter)
    compute_opt_in = _compute_opt_in(values)
    register_protocol(
        host, identity_key, list(CAPABILITIES),
        consent=True, local_compute_opt_in=compute_opt_in,
        reasoning_handler=callback, admission_registry=admission,
    )
    async with host.run(listen_addrs=addresses):
        # Public addresses were installed as BasicHost.announce_addrs before
        # startup, so get_addrs() and DHT signed records advertise only the
        # validated operator-supplied addresses, never wildcard bind addresses.
        connected = 0
        for address in bootstrap_addresses:
            try:
                peer_info = info_from_p2p_addr(Multiaddr(address))
                host.get_peerstore().add_addrs(peer_info.peer_id, peer_info.addrs, 3600)
                with trio.fail_after(8):
                    await host.connect(peer_info)
                connected += 1
            except Exception:
                continue

        # Run Kademlia in SERVER mode on the same persistent host that serves
        # authenticated GPT streams. Discovery remains inventory only: no
        # discovered peer is admitted or granted compute by this operation.
        dht_state = (
            Path(values.get("IAO_STATE_DIR", "/var/lib/iao")).expanduser()
            / "federation" / "kad-dht"
        )
        dht_state.mkdir(parents=True, exist_ok=True)
        dht = KadDHT(
            host, DHTMode.SERVER, enable_random_walk=True,
            persist_dir=str(dht_state),
        )
        from omega.libp2p_dht_store import install_durable_dht_stores
        install_durable_dht_stores(dht)
        # Seed the routing table with the bootstrappers we actually connected
        # to; DHT service startup alone does not populate this table.
        for peer_id in host.get_peerstore().peer_ids():
            try:
                await dht.routing_table.add_peer(peer_id)
            except Exception:
                continue
        async with background_trio_service(dht):
            if connected:
                try:
                    await dht.refresh_routing_table()
                except Exception:
                    pass
            provider_key = gpt_provider_content_id(network_id)
            candidate_inventory = p2p_state / "gpt-provider-candidates.json"
            last_provider_announcement = 0.0
            # Without an operator-asserted public dialable address, remain in
            # the DHT but do not publish a GPT provider record that may contain
            # an unusable wildcard/NAT address.
            while True:
                now = trio.current_time()
                if announce_addresses and (
                    not last_provider_announcement
                    or now - last_provider_announcement >= 4 * 60 * 60
                ):
                    try:
                        if await dht.provide(provider_key):
                            last_provider_announcement = now
                    except Exception:
                        # Retry on the next maintenance cycle; never report
                        # discovery as successful merely because the daemon runs.
                        pass
                try:
                    with trio.fail_after(20):
                        candidates = await find_gpt_providers(
                            dht, network_id, limit=64,
                        )
                    local_peer_id = host.get_id().pretty()
                    candidates = [
                        item for item in candidates
                        if item.get("peer_id") != local_peer_id
                    ]
                    save_gpt_provider_candidates(candidates, candidate_inventory)
                except Exception:
                    # Keep the GPT listener alive; stale inventories expire
                    # independently and cannot authenticate or admit peers.
                    pass
                await trio.sleep(300)
                try:
                    await dht.refresh_routing_table()
                except Exception:
                    # Keep the GPT listener alive; discovery can recover later.
                    continue


def main() -> None:
    import trio
    trio.run(serve)


if __name__ == "__main__":
    main()
