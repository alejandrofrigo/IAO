"""Peer-to-peer-only onion address helpers for IAOGPT.

Onion addresses are exchanged as signed peer records over GossipSub and DHT.
This module deliberately contains no HTTP(S) directory client or feed parser.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

ONION_HOST_RE = re.compile(r"^[a-z2-7]{56}\\.onion$", re.ASCII)


def build_onion_peer_multiaddr(
    onion_hostname: str, peer_id: str, *, port: int = 4001,
) -> str:
    """Build a peer-bound v3 onion multiaddr for a signed peer record."""
    if not isinstance(onion_hostname, str) or not ONION_HOST_RE.fullmatch(onion_hostname):
        raise ValueError("ONION_HOSTNAME_INVALID")
    if (
        not isinstance(peer_id, str) or not 16 <= len(peer_id) <= 128
        or not re.fullmatch(r"[A-Za-z0-9]+", peer_id, re.ASCII)
    ):
        raise ValueError("ONION_PEER_ID_INVALID")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("ONION_PEER_PORT_INVALID")
    return f"/onion3/{onion_hostname[:-6]}:{port}/p2p/{peer_id}"


def build_peer_record_listen_addresses(
    listen_addresses: list[str], onion_hostname: str | None, peer_id: str,
    *, onion_port: int = 4001,
) -> list[str]:
    """Preserve reachable addresses and reserve a signed slot for the onion route."""
    result: list[str] = []
    address_limit = 15 if onion_hostname else 16
    for address in listen_addresses:
        if (
            isinstance(address, str) and address.startswith("/")
            and len(address) <= 512 and address not in result
        ):
            result.append(address)
        if len(result) >= address_limit:
            break
    if onion_hostname:
        onion_address = build_onion_peer_multiaddr(
            onion_hostname, peer_id, port=onion_port,
        )
        if onion_address not in result:
            result.append(onion_address)
    return result[:16]


def fetch_onion_peer_feed(
    config_path: str | Path,
    *,
    socks_host: str | None = None,
    socks_port: int | None = None,
) -> dict[str, Any]:
    """Deprecated compatibility API: external directory fetching is disabled."""
    del config_path, socks_host, socks_port
    return {
        "enabled": False,
        "status": "P2P_ONLY_NO_HTTP_DIRECTORY",
        "feeds_configured": 0,
        "feeds_fetched": 0,
        "records_seen": 0,
        "records_verified": 0,
        "records_rejected": 0,
        "candidates": [],
        "errors": [],
    }
