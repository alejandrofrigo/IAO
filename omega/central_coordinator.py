"""Disabled legacy coordinator entrypoint.

IAOGPT has no central coordinator or central control plane. Federation authority,
discovery, scheduling, state and recovery belong to authenticated peers only.
This compatibility module deliberately starts no process, inspects no host
process table, and launches or supervises no worker.
"""

from __future__ import annotations


DISABLED_REASON = "CENTRAL_COORDINATOR_FORBIDDEN_DECENTRALIZED_ONLY"


def main() -> int:
    """Fail closed; autonomous peer workers retain their independent lifecycles."""
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
