"""Build bounded refresh batches for previously admitted independent peers.

The local registry is only a reconnect hint. Every refresh still performs the
live signed bilateral admission handshake before membership or capabilities
remain active.
"""
from __future__ import annotations

from typing import Any

MAX_REFRESH_PEERS = 256
MAX_REFRESH_ADDRESSES = 16


def build_admission_refresh_batch(
    discovered_records: Any,
    persisted_records: Any,
    *,
    limit: int = MAX_REFRESH_PEERS,
) -> list[dict[str, Any]]:
    """Merge fresh DHT observations and persisted admitted peers by PeerID.

    Fresh discovery wins source attribution, while persisted peers are retained
    even when absent from the current DHT routing table so their bilateral
    consent leases can be actively renewed. No record is admitted by this
    function; callers must run the signed admission protocol.
    """
    if (isinstance(limit, bool) or not isinstance(limit, int)
            or not 1 <= limit <= MAX_REFRESH_PEERS):
        raise ValueError("ADMISSION_REFRESH_LIMIT_INVALID")

    merged: dict[str, dict[str, Any]] = {}
    for records, source in (
        (discovered_records, "public_dht"),
        (persisted_records, "persisted_independent_peer_registry"),
    ):
        if not isinstance(records, (list, tuple)):
            continue
        for record in records:
            if not isinstance(record, dict):
                continue
            peer_id = record.get("peer_id")
            addresses = record.get("multiaddrs")
            if (not isinstance(peer_id, str) or not 20 <= len(peer_id) <= 120
                    or not isinstance(addresses, list)):
                continue
            clean = {
                address for address in addresses
                if isinstance(address, str) and address.startswith("/")
                and len(address) <= 512
                and all(32 < ord(char) < 127 for char in address)
                and f"/p2p/{peer_id}" in address
            }
            if not clean:
                continue
            item = merged.get(peer_id)
            if item is None:
                item = {"peer_id": peer_id, "multiaddrs": [], "source": source}
                merged[peer_id] = item
            item["multiaddrs"] = sorted(set(item["multiaddrs"]) | clean)[
                :MAX_REFRESH_ADDRESSES
            ]
    return [
        item for _peer_id, item in sorted(merged.items())
        if item["multiaddrs"]
    ][:limit]
