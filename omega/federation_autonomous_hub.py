"""Disabled legacy central search/delegation hub.

IAOGPT has no global autonomous hub, hosted search API dependency, or central
delegator. Task selection and execution belong to peer-local policy and the
federated task protocol.
"""
from __future__ import annotations

DISABLED_REASON = "CENTRAL_AUTONOMOUS_HUB_FORBIDDEN_P2P_ONLY"


class AutonomousHub:
    def delegate(self, prompt: str) -> str:
        del prompt
        raise RuntimeError(DISABLED_REASON)


hub = AutonomousHub()
