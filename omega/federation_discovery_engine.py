"""Legacy HTTP/GitHub discovery adapter — disabled by sovereign federation policy.

Federation membership discovery is exclusively peer-to-peer. This compatibility
module intentionally performs no HTTP requests and never treats arbitrary API
endpoints or repository manifests as federation peers. Use omega.libp2p_discovery
and the signed bilateral admission protocol instead.
"""

from __future__ import annotations

from typing import Any


class DiscoveryEngine:
    """Fail-closed compatibility facade for removed centralized discovery."""

    def __init__(self) -> None:
        self.memory: dict[str, dict[str, Any]] = {}

    def _load_memory_remote(self) -> dict[str, dict[str, Any]]:
        """Remote GitHub-backed discovery memory is prohibited."""
        return {}

    def _save_memory_remote(self) -> bool:
        """Never write federation state to a source-code forge."""
        return False

    def _discover_from_public_apis(self) -> list[str]:
        """Public HTTP APIs are not federation peers or discovery authorities."""
        return []

    def hunt_new_nodes(self) -> int:
        """No HTTP scanning or automatic assimilation is permitted."""
        return len(self.memory)

    def get_active_nodes(self) -> dict[str, dict[str, Any]]:
        """Return local compatibility entries only; never global membership."""
        return {
            key: value.copy()
            for key, value in self.memory.items()
            if value.get("status") == "active"
        }


discovery = DiscoveryEngine()
