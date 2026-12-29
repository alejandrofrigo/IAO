"""Disabled legacy HTTP/Nostr/IPFS federation autojoin pipeline.

The sovereign federation runtime is the native libp2p peer process. This
compatibility entrypoint does not query hosted directories, Nostr relays,
local HTTP IPFS APIs, or HTTPS peer endpoints and cannot enroll participants.
"""
from __future__ import annotations

DISABLED_REASON = "LEGACY_HTTP_NOSTR_IPFS_AUTOJOIN_DISABLED_P2P_ONLY"


def run_discovery():
    return []


def run_cycle(dry_run=False, discover=True):
    del dry_run, discover
    return {"status": "PERMANENTLY_DISABLED_P2P_ONLY",
            "discovery": {"candidates_added": 0},
            "enrolled": 0, "failed": 0}


def main() -> int:
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
