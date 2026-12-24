"""Bounded, consent-gated source-loss detection and independent shard recovery.

All state is peer-local. This module never consults GitHub, a coordinator,
a hosted registry, or a central service. Failed dials are treated as source
loss only after a real bounded connection attempt to a known peer address.
"""
from __future__ import annotations

from typing import Any


def select_independent_recovery_candidates(
    verified_peers: dict[str, dict[str, Any]],
    discovered: dict[str, tuple[Any, dict[str, Any]]],
    ledger: Any,
    *,
    requester_peer_id: str,
    source_peer_id: str,
) -> list[tuple[str, Any]]:
    """Return live, bilaterally admitted fetch peers excluding both endpoints."""
    selected: list[tuple[str, Any]] = []
    for peer_id, report in verified_peers.items():
        if peer_id in {requester_peer_id, source_peer_id} or peer_id not in discovered:
            continue
        if "edge.shard.fetch" not in report.get("negotiated_capabilities", []):
            continue
        try:
            ledger.require_admitted(peer_id, "edge.shard.fetch")
        except (KeyError, TypeError, ValueError):
            continue
        selected.append((peer_id, discovered[peer_id][0]))
    return selected


async def run_independent_recovery_cycle(
    host: Any,
    key: Any,
    ledger: Any,
    registry: Any,
    proof_store: Any,
    verified_peers: dict[str, dict[str, Any]],
    discovered: dict[str, tuple[Any, dict[str, Any]]],
    *,
    requester_peer_id: str,
    consent: bool,
    max_manifests: int = 4,
    max_attempts: int = 2,
    dial_timeout_seconds: int = 8,
) -> dict[str, Any]:
    """Detect unreachable replica sources, fetch from another admitted peer,
    verify signed bytes, and persist them in the local encrypted shard store.
    Work is bounded and exceptions are isolated per shard so the main cycle
    continues.
    """
    import trio
    from multiaddr import Multiaddr
    from libp2p.tools.utils import info_from_p2p_addr

    result = {
        "enabled": bool(consent and registry is not None),
        "source_loss_observations": 0,
        "recovery_attempts": 0,
        "recovered_shards_persisted": 0,
        "failures": 0,
        "blocked": [],
    }
    if not result["enabled"]:
        result["status"] = "DISABLED_LOCAL_CONSENT_OR_STORAGE_REQUIRED"
        return result

    from omega.independent_peer_recovery_transport import (
        recover_shard_from_independent_peer,
    )

    local_connections = getattr(host.get_network(), "connections", {})
    connected = {
        str(peer_id) for peer_id, conns in local_connections.items() if conns
    } if isinstance(local_connections, dict) else set()

    attempts = 0
    for item in registry.recovery_inventory(limit=max_manifests):
        if attempts >= max_attempts:
            break
        manifest_id = item["manifest_id"]
        try:
            manifest = registry.get_manifest(manifest_id)
            locations = registry.locations(manifest_id)
        except (KeyError, OSError, ValueError):
            result["failures"] += 1
            continue

        for shard_index in range(int(manifest["shard_count"])):
            if attempts >= max_attempts:
                break
            if any(
                loc["shard_index"] == shard_index
                and loc["peer_id"] == requester_peer_id
                and loc["status"] == "LOCAL_AVAILABLE"
                for loc in locations
            ):
                continue
            sources = [
                loc for loc in locations
                if loc["shard_index"] == shard_index
                and loc["status"] == "AVAILABLE"
                and loc["peer_id"] != requester_peer_id
            ]
            for source in sources:
                source_peer_id = source["peer_id"]
                if source_peer_id in connected:
                    continue
                # No address means no observation: absence of data is not proof
                # that a peer is offline.
                source_entry = discovered.get(source_peer_id)
                source_peer_obj = source_entry[0] if source_entry else next(
                    (peer for peer in host.get_peerstore().peer_ids()
                     if str(peer) == source_peer_id),
                    None,
                )
                if source_peer_obj is None:
                    result["blocked"].append("SOURCE_ADDRESS_NOT_DISCOVERED")
                    continue
                addresses = list(host.get_peerstore().addrs(source_peer_obj))
                if not addresses:
                    result["blocked"].append("SOURCE_ADDRESS_UNAVAILABLE")
                    continue
                source_reachable = False
                for address in addresses[:4]:
                    try:
                        info = info_from_p2p_addr(Multiaddr(str(address)))
                        with trio.fail_after(dial_timeout_seconds):
                            await host.connect(info)
                        source_reachable = True
                        connected.add(source_peer_id)
                        break
                    except Exception:
                        continue
                if source_reachable:
                    continue

                # A real bounded dial failed for a peer with a previously
                # receipt-verified shard location: this is the source-loss
                # observation bound into the signed recovery challenge.
                result["source_loss_observations"] += 1
                registry.mark_unavailable(manifest_id, shard_index, source_peer_id)
                candidates = select_independent_recovery_candidates(
                    verified_peers, discovered, ledger,
                    requester_peer_id=requester_peer_id,
                    source_peer_id=source_peer_id,
                )
                for responder_peer_id, responder_peer in candidates:
                    if attempts >= max_attempts:
                        break
                    attempts += 1
                    result["recovery_attempts"] += 1
                    try:
                        with trio.fail_after(25):
                            recovered = await recover_shard_from_independent_peer(
                                host, responder_peer, key, ledger,
                                requester_peer_id=requester_peer_id,
                                source_peer_id=source_peer_id,
                                manifest=manifest, shard_index=shard_index,
                                proof_store=proof_store,
                                source_unreachable_observed=True,
                                consent=consent,
                            )
                        # The recovered manifest author may be different
                        # from both the requester and the storage peer. Verify
                        # its own Ed25519 signature while relying on the already
                        # admitted responder for the scoped fetch authorization.
                        manifest_signer = manifest.get("signing_public_key")
                        if not isinstance(manifest_signer, str):
                            raise ValueError("EDGE_MANIFEST_SIGNER_MISSING")
                        try:
                            expected_manifest_signer = bytes.fromhex(manifest_signer)
                        except ValueError as exc:
                            raise ValueError("EDGE_MANIFEST_SIGNER_INVALID") from exc
                        registry.store_local_replica(
                            manifest, shard_index, recovered["ciphertext"],
                            local_peer_id=requester_peer_id,
                            expected_signer=expected_manifest_signer,
                        )
                        result["recovered_shards_persisted"] += 1
                        break
                    except Exception:
                        result["failures"] += 1
                break

    result["status"] = (
        "RECOVERY_PERSISTED" if result["recovered_shards_persisted"]
        else "SOURCE_LOSS_OBSERVED_NO_RECOVERY"
        if result["source_loss_observations"]
        else "NO_SOURCE_LOSS_OBSERVED"
    )
    return result
