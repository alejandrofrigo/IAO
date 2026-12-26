"""Decentralized IAOGPT peer discovery through Kademlia provider records.

Provider announcements are discovery hints only. They never establish identity,
membership, consent, capabilities, message exchange, or replication.
"""
from __future__ import annotations

import hashlib
from typing import Any, Callable

_PROVIDER_NAMESPACE = b"IAOGPT_FEDERATION_PEER_PROVIDER_V1"


def federation_provider_key() -> bytes:
    """Return a deterministic SHA-256 multihash for the federation namespace."""
    digest = hashlib.sha256(_PROVIDER_NAMESPACE).digest()
    return b"\x12\x20" + digest


def federation_provider_lookup_key() -> str:
    """Return the multihash hex form accepted by py-libp2p find_providers()."""
    return federation_provider_key().hex()


def records_from_providers(
    providers: Any,
    *,
    peer_record_factory: Callable[[Any, Any], dict[str, Any] | None],
    limit: int = 64,
) -> list[dict[str, Any]]:
    """Convert untrusted DHT provider results into bounded dial candidates."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 256:
        raise ValueError("FEDERATION_PROVIDER_LIMIT_INVALID")
    if not isinstance(providers, (list, tuple)):
        return []
    records: dict[str, dict[str, Any]] = {}
    for provider in providers[:limit]:
        peer_id = getattr(provider, "peer_id", None)
        addrs = getattr(provider, "addrs", None)
        if peer_id is None or not isinstance(addrs, (list, tuple)):
            continue
        try:
            record = peer_record_factory(peer_id, addrs)
        except Exception:
            continue
        if not isinstance(record, dict):
            continue
        candidate_id = record.get("peer_id")
        multiaddrs = record.get("multiaddrs")
        if (
            not isinstance(candidate_id, str)
            or not candidate_id
            or not isinstance(multiaddrs, list)
            or not multiaddrs
        ):
            continue
        records[candidate_id] = {
            **record,
            "source": "iaogpt_kademlia_provider_record",
            "status": "DISCOVERED_UNVERIFIED",
            "discovery_proof": "KAD_GET_PROVIDERS_UNTRUSTED_HINT_REQUIRES_SIGNED_IAOGPT_HANDSHAKE",
            "granted_capabilities": [],
        }
    return [records[key] for key in sorted(records)]
