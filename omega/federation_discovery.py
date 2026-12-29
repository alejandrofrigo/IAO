"""Disabled legacy GitHub/HTTPS federation discovery.

The only sovereign membership discovery path is the native IAOGPT application
DHT and signed peer exchange inside the libp2p peer runtime. This compatibility
module performs no network access and starts no background thread.
"""
from __future__ import annotations

DISABLED_REASON = "LEGACY_GITHUB_DISCOVERY_DISABLED_P2P_ONLY"


def discover_once(state_dir):
    del state_dir
    return {"status": "PERMANENTLY_DISABLED_P2P_ONLY", "queries": 0,
            "repositories": 0, "errors": 0}


def run_forever(state_dir):
    del state_dir
    raise RuntimeError(DISABLED_REASON)


def start_federation_discovery(state_dir):
    del state_dir
    return False


if __name__ == "__main__":
    raise SystemExit(2)
