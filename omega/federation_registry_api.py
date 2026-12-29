"""Deprecated HTTP registry — blocked by the sovereign P2P-only policy.

An HTTP endpoint response cannot establish a libp2p peer identity, bilateral
consent, federation membership, or a durable replica. This module remains only
as a fail-closed compatibility surface while callers are migrated.
"""

from __future__ import annotations


class FederationRegistry:
    def register_external_node(self, url: str, name: str, capability: str) -> str:
        """Reject centralized URL registration without making a network request."""
        return "REJECTED:CENTRALIZED_HTTP_REGISTRY_FORBIDDEN_USE_LIBP2P_BILATERAL_ADMISSION"


registry = FederationRegistry()
