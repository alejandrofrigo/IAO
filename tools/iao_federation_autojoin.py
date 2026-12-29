"""Disabled legacy HTTP-feed autojoin CLI.

The canonical federation runtime is the native libp2p peer process. This
compatibility entrypoint does not read endpoint feeds, query HTTPS, or enroll
peers outside the signed bilateral P2P admission protocol.
"""
from __future__ import annotations

DISABLED_REASON = "LEGACY_HTTP_AUTOJOIN_DISABLED_USE_LIBP2P_ADMISSION"


def run_p2p_discovery():
    return {"status": "DISABLED_BY_SOVEREIGN_POLICY",
            "enrollment_performed": False, "capabilities_granted": []}


def run_once():
    return {"status": "PERMANENTLY_DISABLED_P2P_ONLY",
            "automatic_enrollment_performed": False, "enrolled": 0,
            "failed": 0, "discovery": run_p2p_discovery()}


def main() -> int:
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
