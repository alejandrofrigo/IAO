"""Disabled legacy authorized-HTTPS-feed discovery worker.

Candidate feeds are not part of sovereign discovery. Native IAOGPT DHT and
signed peer exchange are the only membership discovery inputs.
"""
from __future__ import annotations

DISABLED_REASON = "CENTRAL_DISCOVERY_FEEDS_DISABLED_P2P_ONLY"


def read_config():
    return {"interval_seconds": 0, "feeds": []}


def validate_feed(_feed):
    return None


def fetch_feed(_url):
    raise RuntimeError(DISABLED_REASON)


def cycle():
    return {"status": "PERMANENTLY_DISABLED_P2P_ONLY",
            "active_authorized_feeds": 0, "new_candidates": 0,
            "errors": 0, "candidate_total": 0, "results": []}


def status():
    return cycle()


def run_loop():
    raise RuntimeError(DISABLED_REASON)


def main() -> int:
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
