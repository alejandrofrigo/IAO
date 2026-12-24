from omega.libp2p_nat_traversal import (
    MAX_AUTONAT_SERVERS_PER_CYCLE,
    RELAY_DATA_BYTES,
    RELAY_DURATION_SECONDS,
    RELAY_MAX_CIRCUIT_CONNECTIONS,
    RELAY_MAX_RESERVATIONS,
    relay_policy,
)


def test_relay_hop_is_disabled_by_default_and_requires_separate_opt_in():
    policy = relay_policy()
    assert policy["allow_hop"] is False
    assert policy["local_operator_opt_in_required"] is True


def test_relay_contribution_has_bounded_resources():
    policy = relay_policy(allow_hop=True)
    assert policy["allow_hop"] is True
    assert policy["duration_seconds"] == RELAY_DURATION_SECONDS == 3600
    assert policy["data_bytes"] == RELAY_DATA_BYTES == 64 * 1024 * 1024
    assert policy["max_circuit_connections"] == RELAY_MAX_CIRCUIT_CONNECTIONS == 8
    assert policy["max_reservations"] == RELAY_MAX_RESERVATIONS == 4


def test_autonat_requires_four_independent_verdict_sources():
    assert MAX_AUTONAT_SERVERS_PER_CYCLE == 4
