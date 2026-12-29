"""Disabled compatibility facade for retired GitHub/HTTP federation feeds.

Federation candidates are discovered through authenticated peer-to-peer
transports only. Repository-hosted evidence is not a live network directory.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any


def import_public_feed(
    inbox: Any,
    cursor_path: str | Path,
    *,
    url: str | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Never fetch or import candidates from GitHub or arbitrary HTTP sources."""
    del inbox, cursor_path, url, now
    return {"status": "PERMANENTLY_DISABLED_P2P_ONLY", "observed": 0}
