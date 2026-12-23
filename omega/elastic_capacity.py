"""Elastic local capacity policy for decentralized peer participation.

Budgets scale with the resources visible to each operator-owned node. Optional
environment overrides can only reduce the computed budget; no global peer-count
ceiling or provider-controlled quota is imposed.
"""
from __future__ import annotations

import os
from pathlib import Path


def _available_memory_bytes() -> int:
    """Return an estimate of memory available to this process, portably."""
    try:
        for line in Path("/proc/meminfo").read_text(encoding="ascii").splitlines():
            if line.startswith("MemAvailable:"):
                return max(1, int(line.split()[1]) * 1024)
    except (OSError, ValueError, IndexError):
        pass
    try:
        pages = int(os.sysconf("SC_PHYS_PAGES"))
        page_size = int(os.sysconf("SC_PAGE_SIZE"))
        if pages > 0 and page_size > 0:
            # Conservative fallback when the OS does not expose free memory.
            return max(1, pages * page_size // 4)
    except (AttributeError, OSError, ValueError):
        pass
    return 512 * 1024 * 1024


def _cpu_count() -> int:
    return max(1, os.cpu_count() or 1)


def _lower_operator_override(name: str, computed: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return computed
    try:
        requested = int(raw)
    except ValueError:
        return computed
    if requested <= 0:
        return computed
    return min(computed, requested)


def peer_capacity() -> int:
    """Compute a per-node peer inventory budget from local RAM and CPU."""
    memory_units = _available_memory_bytes() // (64 * 1024 * 1024)
    computed = max(16, memory_units * 64 + _cpu_count() * 32)
    return _lower_operator_override("IAO_LOCAL_PEER_CAPACITY", computed)


def handshake_capacity() -> int:
    """Scale handshake work to local CPU while remaining below peer capacity."""
    computed = max(4, _cpu_count() * 4)
    return min(peer_capacity(), _lower_operator_override(
        "IAO_LOCAL_HANDSHAKE_CAPACITY", computed
    ))
