from types import SimpleNamespace

from omega.libp2p_nat_traversal import (
    NATTraversalRuntime,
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


def test_autonat_requires_two_distinct_peer_ids_and_has_no_sample_ceiling():
    import omega.libp2p_nat_traversal as nat

    assert nat.MIN_AUTONAT_SERVERS_PER_CHECK == 2
    assert not hasattr(nat, "MAX_AUTONAT_SERVERS_PER_CYCLE")


def test_autonat_checks_with_two_distinct_connected_peers(monkeypatch):
    import asyncio
    from contextlib import nullcontext

    monkeypatch.setitem(
        __import__("sys").modules, "trio",
        SimpleNamespace(fail_after=lambda _seconds: nullcontext()),
    )

    class FakeAutoNAT:
        def __init__(self):
            self.queried = []

        @staticmethod
        def get_status():
            return 0

        async def check_reachability(self, peer_ids):
            self.queried = list(peer_ids)
            return 1

    autonat = FakeAutoNAT()
    runtime = NATTraversalRuntime(
        autonat=autonat,
        relay_protocol=object(),
        relay_transport=SimpleNamespace(discovery=SimpleNamespace(
            get_relays=lambda: [], get_relay_info=lambda _peer: None,
        )),
        dcutr=object(),
        allow_hop=False,
    )
    status = asyncio.run(runtime.check_reachability(["peer-a", "peer-a", "peer-b"]))
    assert status == 1
    assert autonat.queried == ["peer-a", "peer-b"]
    assert runtime.last_checked == 2
    assert runtime.last_check_error is None


def test_autonat_queries_every_distinct_peer_above_four_without_truncation(monkeypatch):
    import asyncio
    from contextlib import nullcontext

    monkeypatch.setitem(
        __import__("sys").modules, "trio",
        SimpleNamespace(fail_after=lambda _seconds: nullcontext()),
    )

    class FakeAutoNAT:
        def __init__(self):
            self.queried = []

        @staticmethod
        def get_status():
            return 0

        async def check_reachability(self, peer_ids):
            self.queried = list(peer_ids)
            return 1

    peers = ["peer-" + str(index) for index in range(9)]
    autonat = FakeAutoNAT()
    runtime = NATTraversalRuntime(
        autonat=autonat,
        relay_protocol=object(),
        relay_transport=SimpleNamespace(discovery=SimpleNamespace(
            get_relays=lambda: [], get_relay_info=lambda _peer: None,
        )),
        dcutr=object(),
        allow_hop=False,
    )
    status = asyncio.run(runtime.check_reachability(peers))
    assert status == 1
    assert autonat.queried == peers
    assert runtime.last_checked == len(peers)
    assert runtime.last_check_error is None

def test_autonat_does_not_claim_reachability_from_one_peer(monkeypatch):
    import asyncio
    from contextlib import nullcontext

    monkeypatch.setitem(
        __import__("sys").modules, "trio",
        SimpleNamespace(fail_after=lambda _seconds: nullcontext()),
    )

    class FakeAutoNAT:
        @staticmethod
        def get_status():
            return 0

        async def check_reachability(self, _peer_ids):
            raise AssertionError("must not query below the independent-peer threshold")

    runtime = NATTraversalRuntime(
        autonat=FakeAutoNAT(),
        relay_protocol=object(),
        relay_transport=SimpleNamespace(discovery=SimpleNamespace(
            get_relays=lambda: [], get_relay_info=lambda _peer: None,
        )),
        dcutr=object(),
        allow_hop=False,
    )
    status = asyncio.run(runtime.check_reachability(["peer-a", "peer-a"]))
    assert status == 0
    assert runtime.last_checked == 0
    assert runtime.last_check_error == "AUTONAT_NEEDS_TWO_DISTINCT_CONNECTED_PEERS"



def test_nat_report_counts_actual_relay_reservations_without_granting_membership():
    class FakeAutoNAT:
        @staticmethod
        def get_status():
            return 0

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
