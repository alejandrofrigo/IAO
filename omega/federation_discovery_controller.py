"""Disabled legacy HTTPS candidate validator.

HTTPS endpoint candidates are not federation peers. Discovery and transport
authentication are performed by the native libp2p application DHT and bilateral
signed admission protocol.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Mapping


@dataclass
class Candidate:
    identifier: str
    url: str
    capabilities: List[str]
    state: str = "rejected"
    details: str | None = "CENTRAL_HTTPS_DISCOVERY_DISABLED_P2P_ONLY"

    def as_dict(self) -> Mapping[str, object]:
        return {"identifier": self.identifier, "url": self.url,
                "capabilities": self.capabilities, "state": self.state,
                "details": self.details}


def discover_and_validate(source_path: str) -> List[Candidate]:
    del source_path
    return []
