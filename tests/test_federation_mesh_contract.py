from omega.federation_mesh_contract import (
    OPERATIONAL_ROLES,
    symmetric_mesh_contract,
    validate_symmetric_mesh_contract,
)


def test_mesh_has_no_permanent_primary_or_secondary():
    contract = symmetric_mesh_contract()
    assert contract["topology"] == "SYMMETRIC_MESH"
    assert contract["authority"] == "NONE"
    assert contract["permanent_primary"] is False
    assert contract["permanent_secondary"] is False
    assert contract["bootstrap_authority"] is False
    assert contract["relay_authority"] is False
    assert validate_symmetric_mesh_contract(contract)


def test_each_peer_can_hold_both_sides_of_each_operation():
    roles = set(symmetric_mesh_contract()["operational_roles"])
    assert roles == set(OPERATIONAL_ROLES)
    assert {"INITIATOR", "RESPONDER"} <= roles
    assert {"PUBLISHER", "SUBSCRIBER"} <= roles
    assert {"REPLICA_SOURCE", "REPLICA_TARGET"} <= roles


def test_mesh_contract_rejects_hierarchical_or_central_authority():
    contract = symmetric_mesh_contract()
    contract["permanent_primary"] = True
    assert not validate_symmetric_mesh_contract(contract)

    contract = symmetric_mesh_contract()
    contract["bootstrap_authority"] = True
    assert not validate_symmetric_mesh_contract(contract)


def test_overlay_dial_budget_caps_new_connections_and_tracks_existing_peers():
    from omega.federation_mesh_contract import overlay_dial_budget

    budget = overlay_dial_budget(
        {"peer-a": [object()], "peer-b": [object()]}, peer_capacity=128,
    )
    assert budget == {
        "status": "BOUNDED",
        "current_degree": 2,
        "max_degree": 32,
        "available_dial_slots": 30,
        "new_dials_allowed": True,
    }
    full = overlay_dial_budget({f"peer-{i}": [] for i in range(32)}, peer_capacity=128)
    assert full["available_dial_slots"] == 0
    assert full["new_dials_allowed"] is False


def test_overlay_dial_budget_fails_closed_when_connection_inventory_is_unknown():
    from omega.federation_mesh_contract import overlay_dial_budget

    budget = overlay_dial_budget(None, peer_capacity=128)
    assert budget["status"] == "CONNECTION_INVENTORY_UNAVAILABLE"
    assert budget["available_dial_slots"] == 0
    assert budget["new_dials_allowed"] is False


def test_overlay_dial_budget_adapts_to_small_device_capacity():
    from omega.federation_mesh_contract import overlay_dial_budget

    budget = overlay_dial_budget({}, peer_capacity=8)
    assert budget["max_degree"] == 8
    assert budget["available_dial_slots"] == 8


def test_overlay_dial_budget_never_exceeds_tiny_device_capacity():
    from omega.federation_mesh_contract import overlay_dial_budget

    budget = overlay_dial_budget({}, peer_capacity=2)
    assert budget["max_degree"] == 2
    assert budget["available_dial_slots"] == 2
