"""Disabled legacy HTTPS peer-gossip supervisor.

The sovereign runtime uses signed GossipSub messages and the IAOGPT
application DHT. This historical supervisor's HTTPS registries, endpoint
audits and HTTPS gossip are permanently excluded from membership discovery.
"""
from __future__ import annotations

DEFAULT_INTERVAL_SECONDS = 900
DISABLED_REASON = "LEGACY_HTTPS_GOSSIP_DISABLED_USE_LIBP2P_GOSSIP"


class PeerGossipSupervisor:
    def __init__(self, state_dir, source_urls=None, **_kwargs):
        self.state_dir = state_dir
        self.source_urls = source_urls or {}

    def run_once(self):
        return {"status": "PERMANENTLY_DISABLED_P2P_ONLY",
                "transport": "LIBP2P_GOSSIPSUB_ONLY",
                "legacyHttpsDiscoveredPeers": 0,
                "legacyHttpsAuditedPeers": 0,
                "legacyHttpsVerifiedPeers": 0,
                "legacyHttpsGossipSent": 0}

    def run_forever(self):
        raise RuntimeError(DISABLED_REASON)


def main() -> int:
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
