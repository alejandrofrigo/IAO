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
