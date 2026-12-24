from types import SimpleNamespace

from omega.libp2p_nat_traversal import (
    NATTraversalRuntime,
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



def test_nat_report_counts_actual_relay_reservations_without_granting_membership():
    class FakeAutoNAT:
        @staticmethod
        def get_status():
            from libp2p.host.autonat import AutoNATStatus

            return AutoNATStatus.UNKNOWN

    class FakeDiscovery:
        @staticmethod
        def get_relays():
            return ["peer-a", "peer-b"]

        @staticmethod
        def get_relay_info(peer_id):
            return SimpleNamespace(has_reservation=peer_id == "peer-a")

    runtime = NATTraversalRuntime(
        autonat=FakeAutoNAT(),
        relay_protocol=object(),
        relay_transport=SimpleNamespace(discovery=FakeDiscovery()),
        dcutr=object(),
        allow_hop=False,
    )
    report = runtime.report()
    assert report["relay_candidates_known"] == 2
    assert report["active_relay_reservations"] == 1
    assert report["circuit_relay_hop_enabled"] is False
    assert report["membership_granted_by_connectivity"] is False
