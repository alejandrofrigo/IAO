"""Disabled legacy HTTPS federation agent.

Federation identity, discovery and admission are handled by the native libp2p
peer runtime. No URL-based endpoint probing or HTTP challenge is permitted.
"""
from __future__ import annotations

DISABLED_REASON = "LEGACY_HTTPS_FEDERATION_AGENT_DISABLED_P2P_ONLY"


def load_nodes() -> dict:
    return {"status": "DISABLED_BY_SOVEREIGN_POLICY", "nodes": [], "ignored": 0}


def verify_node(_node: dict) -> dict:
    return {"verdict": "REJECTED", "reason": DISABLED_REASON,
            "transport": "LIBP2P_ONLY"}


def run_once() -> dict:
    return {"status": "PERMANENTLY_DISABLED_P2P_ONLY",
            "checked": 0, "verified": 0, "enrolled": 0}


def main() -> int:
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
