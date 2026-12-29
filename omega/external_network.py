"""Disabled legacy multi-source network inventory worker.

GitHub, HTTPS, and onion HTTP directories are not federation discovery
infrastructure. The canonical peer runtime owns discovery through the IAOGPT
application DHT and signed GossipSub peer exchange. This module is retained
only as a fail-closed compatibility boundary.
"""
from __future__ import annotations

DISABLED_REASON = "LEGACY_EXTERNAL_NETWORK_WORKER_DISABLED_P2P_RUNTIME_OWNS_DISCOVERY"


class ExternalNetwork:
    def __init__(self, *_args, **_kwargs):
        pass

    def run_once(self):
        return {"status": "PERMANENTLY_DISABLED_P2P_ONLY",
                "sources": 0, "candidates": 0}

    def inventory_snapshot(self):
        return {"status": "PERMANENTLY_DISABLED_P2P_ONLY",
                "members": [], "candidates": []}


def build_network(state_dir=None, fed_node=None):
    del state_dir, fed_node
    return ExternalNetwork()


def start_external_network(state_dir=None, fed_node=None):
    del state_dir, fed_node
    return False
