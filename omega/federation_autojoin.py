"""Disabled legacy HTTP/Tor endpoint autojoin adapter.

Automatic membership admission is implemented only by the native libp2p
runtime, with fresh bilateral Ed25519 consent and locally scoped capabilities.
This compatibility module never fetches HTTPS/onion publications or posts
remote challenges.
"""
from __future__ import annotations

DISABLED_REASON = "LEGACY_HTTP_AUTOJOIN_DISABLED_USE_LIBP2P_ADMISSION"


def run_cycle(fed_node, state_dir):
    del fed_node, state_dir
    return {"status": "PERMANENTLY_DISABLED_P2P_ONLY",
            "discovered": 0, "admitted": 0, "rejected": 0}


def start_federation_autojoin(fed_node, state_dir):
    del fed_node, state_dir
    return False
