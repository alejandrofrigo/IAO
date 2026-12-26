"""Role-neutral contract for the symmetric IAOGPT peer mesh.

Roles describe per-operation behavior, never rank or permanent authority.
A node may initiate and respond, publish and subscribe, and source and receive
replicas concurrently. Resource-serving roles remain separately consent-gated.
"""
from __future__ import annotations

OPERATIONAL_ROLES = (
    "INITIATOR",
    "RESPONDER",
    "PUBLISHER",
    "SUBSCRIBER",
    "REPLICA_SOURCE",
    "REPLICA_TARGET",
)


def symmetric_mesh_contract() -> dict[str, object]:
    """Return the invariant advertised for every bilaterally admitted peer."""
    return {
        "topology": "SYMMETRIC_MESH",
        "authority": "NONE",
        "permanent_primary": False,
        "permanent_secondary": False,
        "operational_roles": list(OPERATIONAL_ROLES),
        "role_assignment": "PER_OPERATION",
        "bootstrap_authority": False,
        "relay_authority": False,
        "capability_grants_require_bilateral_consent": True,
    }


def validate_symmetric_mesh_contract(value: object) -> bool:
    """Reject role metadata that introduces hierarchy or a mandatory authority."""
    if not isinstance(value, dict):
        return False
    return (
        value.get("topology") == "SYMMETRIC_MESH"
        and value.get("authority") == "NONE"
        and value.get("permanent_primary") is False
        and value.get("permanent_secondary") is False
        and value.get("role_assignment") == "PER_OPERATION"
        and value.get("bootstrap_authority") is False
        and value.get("relay_authority") is False
        and value.get("capability_grants_require_bilateral_consent") is True
        and set(value.get("operational_roles", [])) == set(OPERATIONAL_ROLES)
    )
