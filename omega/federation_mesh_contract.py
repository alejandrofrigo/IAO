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


# A bounded peer degree limits routing concentration. This is a local safety
# policy, not proof of globally vertex-disjoint paths or independent operators.
MAX_OVERLAY_DEGREE = 32
MIN_OVERLAY_DEGREE = 4


def overlay_dial_budget(
    connections: object, *, peer_capacity: int,
    max_degree: int = MAX_OVERLAY_DEGREE,
) -> dict[str, object]:
    """Return fail-closed new-dial slots under a per-peer degree ceiling."""
    if (isinstance(max_degree, bool) or not isinstance(max_degree, int)
            or max_degree < MIN_OVERLAY_DEGREE):
        raise ValueError("OVERLAY_MAX_DEGREE_INVALID")
    if isinstance(peer_capacity, bool) or not isinstance(peer_capacity, int):
        raise ValueError("OVERLAY_PEER_CAPACITY_INVALID")
    degree_limit = min(max_degree, max(MIN_OVERLAY_DEGREE, peer_capacity))
    if isinstance(connections, dict):
        peer_ids = {str(peer_id) for peer_id in connections}
    elif isinstance(connections, (list, tuple, set, frozenset)):
        peer_ids = {str(peer_id) for peer_id in connections}
    else:
        return {
            "status": "CONNECTION_INVENTORY_UNAVAILABLE",
            "current_degree": None,
            "max_degree": degree_limit,
            "available_dial_slots": 0,
            "new_dials_allowed": False,
        }
    return {
        "status": "BOUNDED",
        "current_degree": len(peer_ids),
        "max_degree": degree_limit,
        "available_dial_slots": max(0, degree_limit - len(peer_ids)),
        "new_dials_allowed": len(peer_ids) < degree_limit,
    }
