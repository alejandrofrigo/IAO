"""Opt-in, persistent libp2p GPT-serving node for IAOGPT.

This daemon is deliberately separate from the outbound-only DHT discovery
worker. It listens for authenticated peers only when the local operator sets
IAO_LIBP2P_CONSENT=true and selects a direct local model adapter.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

TRUTHY = {"1", "true", "yes", "on"}
CAPABILITIES = ("edge.resource.offer", "llm.reasoning")


def _enabled(value: str | None) -> bool:
    return isinstance(value, str) and value.strip().lower() in TRUTHY


def _listen_addresses(value: str | None) -> list[str]:
    raw = value or "/ip4/0.0.0.0/tcp/4001"
    addresses = [item.strip() for item in raw.split(",") if item.strip()]
    if not addresses or len(addresses) > 8:
        raise ValueError("P2P_LISTEN_ADDRESSES_INVALID")
    if any(not item.startswith("/") or len(item) > 512 for item in addresses):
        raise ValueError("P2P_LISTEN_ADDRESSES_INVALID")
    return addresses


def build_runtime(*, env: dict[str, str] | None = None) -> tuple[Any, Any, Any, list[str]]:
    """Construct host, local adapter, signed identity and admission registry."""
    values = dict(os.environ if env is None else env)
    if not _enabled(values.get("IAO_LIBP2P_CONSENT")):
        raise RuntimeError("P2P_LOCAL_CONSENT_REQUIRED")

    from libp2p import new_host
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
    host = new_host(key_pair=transport_key)
    admission = EdgeAdmissionRegistry(state / "edge-admission.sqlite3")
    return host, model_adapter, identity_key, admission


async def serve(*, env: dict[str, str] | None = None) -> None:
    """Run a persistent inbound libp2p listener until process shutdown."""
    import trio
    from multiaddr import Multiaddr
    from omega.libp2p_federation import (
        make_local_gpt_reasoning_handler, register_protocol,
    )

    values = dict(os.environ if env is None else env)
    host, adapter, identity_key, admission = build_runtime(env=values)
    addresses = [Multiaddr(item) for item in _listen_addresses(
        values.get("IAO_LIBP2P_LISTEN_ADDRESSES")
    )]
    callback = make_local_gpt_reasoning_handler(adapter)
    register_protocol(
        host, identity_key, list(CAPABILITIES),
        consent=True, reasoning_handler=callback,
        admission_registry=admission,
    )
    async with host.run(listen_addrs=addresses):
        # The host owns the listener and authenticated stream handler for the
        # lifetime of this process. No remote code execution is registered.
        await trio.sleep_forever()


def main() -> None:
    import trio
    trio.run(serve)


if __name__ == "__main__":
    main()
