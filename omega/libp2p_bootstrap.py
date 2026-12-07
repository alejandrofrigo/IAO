"""Resilient bootstrap hints and reconnectable peer inventory for libp2p."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from omega.libp2p_discovery import DEFAULT_BOOTSTRAP
from omega.libp2p_federation import is_public_dialable_multiaddr

MAX_BOOTSTRAP_HINTS = 16
MAX_CACHED_PEERS = 250
MAX_ADDRESSES_PER_PEER = 8


def bootstrap_addresses(raw: str | None = None) -> list[str]:
    """Read operator-supplied independent seeds; defaults are replaceable hints."""
    values = []
    if isinstance(raw, str) and raw.strip():
        values = [item.strip() for item in raw.replace("\n", ";").split(";")]
    else:
        values = list(DEFAULT_BOOTSTRAP)
    result = []
    for value in values:
        if (isinstance(value, str) and value.startswith("/")
                and "/p2p/" in value and len(value) <= 512
                and all(32 < ord(char) < 127 for char in value)
                and value not in result):
            result.append(value)
        if len(result) >= MAX_BOOTSTRAP_HINTS:
            break
    return result


def cached_peer_multiaddrs(registry_path: str | Path) -> list[tuple[str, str]]:
    """Return validated (peer ID, dialable multiaddr) pairs from local cache."""
    path = Path(registry_path)
    if path.is_symlink() or not path.is_file():
        return []
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if (not isinstance(payload, dict) or payload.get("schema") != 1
            or not isinstance(payload.get("peers"), dict)):
        return []
    result: list[tuple[str, str]] = []
    for peer_id, record in list(payload["peers"].items())[:MAX_CACHED_PEERS]:
        if (not isinstance(peer_id, str) or not 20 <= len(peer_id) <= 120
                or not isinstance(record, dict)
                or record.get("peer_id") != peer_id
                or not isinstance(record.get("multiaddrs"), list)):
            continue
        for address in record["multiaddrs"][:MAX_ADDRESSES_PER_PEER]:
            if not is_public_dialable_multiaddr(address):
                continue
            dial = address.rstrip("/") + "/p2p/" + peer_id
            result.append((peer_id, dial))
    return result
