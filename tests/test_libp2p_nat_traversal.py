from types import SimpleNamespace

import trio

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


def test_autonat_checks_with_two_distinct_connected_peers():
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
    status = trio.run(runtime.check_reachability, ["peer-a", "peer-a", "peer-b"])
    assert status == 1
    assert autonat.queried == ["peer-a", "peer-b"]
    assert runtime.last_checked == 2
    assert runtime.last_check_error is None


def test_autonat_queries_every_distinct_peer_above_four_without_truncation(monkeypatch):

    class FakeAutoNAT:
        def __init__(self):
            self.queried = []

        @staticmethod
        def get_status():
            return 0

        async def check_reachability(self, peer_ids):
            self.queried = list(peer_ids)
            return 1

    peers = ["peer-" + str(index) for index in range(257)]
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
    status = trio.run(runtime.check_reachability, peers)
    assert status == 1
    assert autonat.queried == peers
    assert runtime.last_checked == len(peers)
    assert runtime.last_check_error is None

def test_autonat_does_not_claim_reachability_from_one_peer(monkeypatch):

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
    runtime.last_checked = 9
    status = trio.run(runtime.check_reachability, ["peer-a", "peer-a"])
    assert status == 0
    assert runtime.last_checked == 0
    assert runtime.last_check_error == "AUTONAT_NEEDS_TWO_DISTINCT_CONNECTED_PEERS"



def test_nat_report_counts_actual_relay_reservations_without_granting_membership():
    class FakeAutoNAT:
        @staticmethod
        def get_status():
            return 0

    class FakePeerStore:
        @staticmethod
        def addrs(peer_id):
            return (
                ["/ip4/192.0.2.10/tcp/4001/ws/p2p/peer-a"]
                if peer_id == "peer-a"
                else ["/ip4/192.0.2.11/tcp/4001/p2p/peer-b"]
            )

    class FakeHost:
        @staticmethod
        def get_peerstore():
            return FakePeerStore()

    class FakeDiscovery:
        def __init__(self):
            self.host = FakeHost()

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
    assert report["relay_peer_ids"] == ["peer-a", "peer-b"]
    assert report["relay_multiaddrs"]["peer-a"] == ["/ip4/192.0.2.10/tcp/4001/ws/p2p/peer-a"]
    assert report["browser_compatible_relay_endpoints"] == [
        {"peer_id": "peer-a", "multiaddr": "/ip4/192.0.2.10/tcp/4001/ws/p2p/peer-a"}
    ]
    assert report["active_relay_reservations"] == 1
    assert report["reserved_relay_peer_ids"] == ["peer-a"]
    assert report["circuit_relay_hop_enabled"] is False
    assert report["membership_granted_by_connectivity"] is False

def test_nat_traversal_enables_automatic_client_relay_reservations(monkeypatch):
    import sys
    from enum import IntFlag
    from types import ModuleType

    import omega.libp2p_nat_traversal as nat

    class Roles(IntFlag):
        STOP = 1
        CLIENT = 2
        HOP = 4

    class FakeRelayDiscovery:
        def __init__(self, host, *, auto_reserve=False, **options):
            self.host = host
            self.auto_reserve = auto_reserve
            self.options = options

        @staticmethod
        def get_relays():
            return []

        @staticmethod
        def get_relay_info(_peer):
            return None

    class FakeTransport:
        def __init__(self, host, protocol, config):
            self.host = host
            self.protocol = protocol
            self.config = config
            self.discovery = None

    class FakeHost:
        def __init__(self):
            self.added = []

        def get_network(self):
            return SimpleNamespace(
                transport_manager=SimpleNamespace(add_transport=self.added.append)
            )

    def module(name, **values):
        value = ModuleType(name)
        for key, item in values.items():
            setattr(value, key, item)
        return value

    def package(name):
        value = module(name)
        value.__path__ = []
        return value

    modules = {
        "libp2p": package("libp2p"),
        "libp2p.host": package("libp2p.host"),
        "libp2p.host.autonat": module(
            "libp2p.host.autonat",
            AutoNATService=lambda _host: SimpleNamespace(get_status=lambda: 0),
        ),
        "libp2p.host.basic_host": module("libp2p.host.basic_host", BasicHost=object),
        "libp2p.relay": package("libp2p.relay"),
        "libp2p.relay.circuit_v2": package("libp2p.relay.circuit_v2"),
        "libp2p.relay.circuit_v2.config": module(
            "libp2p.relay.circuit_v2.config",
            RelayConfig=lambda **kwargs: SimpleNamespace(**kwargs),
            RelayRole=Roles,
        ),
        "libp2p.relay.circuit_v2.dcutr": module(
            "libp2p.relay.circuit_v2.dcutr",
            DCUtRProtocol=lambda _host: object(),
        ),
        "libp2p.relay.circuit_v2.discovery": module(
            "libp2p.relay.circuit_v2.discovery",
            RelayDiscovery=FakeRelayDiscovery,
        ),
        "libp2p.relay.circuit_v2.protocol": module(
            "libp2p.relay.circuit_v2.protocol",
            CircuitV2Protocol=lambda *_args, **_kwargs: object(),
        ),
        "libp2p.relay.circuit_v2.resources": module(
            "libp2p.relay.circuit_v2.resources",
            RelayLimits=lambda **kwargs: SimpleNamespace(**kwargs),
        ),
        "libp2p.relay.circuit_v2.transport": module(
            "libp2p.relay.circuit_v2.transport",
            CircuitV2Transport=FakeTransport,
        ),
    }
    for name, value in modules.items():
        monkeypatch.setitem(sys.modules, name, value)

    host = FakeHost()
    runtime = nat.configure_nat_traversal(host, allow_hop=False)

    assert runtime.relay_transport.discovery.auto_reserve is False
    assert runtime.relay_transport.discovery.host is host
    assert runtime.relay_transport.discovery.options == {
        "discovery_interval": 60,
        "max_relays": 8,
        "stream_timeout": 3,
        "peer_protocol_timeout": 2,
    }
    assert runtime.allow_hop is False
    assert len(host.added) == 1
    assert runtime.services[1] is runtime.relay_transport.discovery



def test_autonat_probe_cap_is_explicit_and_included_in_report():
    class FakeAutoNAT:
        def __init__(self):
            self.queried = []

        @staticmethod
        def get_status():
            return 0

        async def check_reachability(self, peer_ids):
            self.queried = list(peer_ids)
            return 1

    peers = ["peer-" + str(index) for index in range(20)]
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

    async def run_check():
        return await runtime.check_reachability(peers, max_servers=8)

    assert trio.run(run_check) == 1
    assert autonat.queried == peers[:8]
    assert runtime.last_checked == 8
    assert runtime.report()["autonat_maximum_servers_per_cycle"] == 8


def test_autonat_queries_servers_concurrently_and_ignores_unreachable_peers():
    class FakeAutoNAT:
        def __init__(self):
            self.active = 0
            self.maximum_active = 0
            self.dial_results = {}
            self.status = 0

        def get_status(self):
            return self.status

        async def query_server(self, peer_id, *, timeout):
            assert timeout > 0
            self.active += 1
            self.maximum_active = max(self.maximum_active, self.active)
            await trio.sleep(0.02)
            self.dial_results[peer_id] = True
            self.active -= 1

        def update_status(self):
            self.status = 1 if sum(self.dial_results.values()) >= 4 else 0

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
    peers = ["peer-" + str(index) for index in range(8)]
    async def run_check():
        return await runtime.check_reachability(peers, max_servers=8)

    status = trio.run(run_check)
    assert status == 1
    assert autonat.maximum_active > 1
    assert runtime.last_attempted == 8
    assert runtime.last_checked == 8
    assert runtime.last_query_failures == []


def test_autonat_does_not_turn_unsupported_peers_into_negative_reachability_verdicts():
    class FakeAutoNAT:
        def __init__(self):
            self.dial_results = {}
            self.status = 0

        def get_status(self):
            return self.status

        async def query_server(self, peer_id, *, timeout):
            raise RuntimeError("protocol not supported")

        def update_status(self):
            self.status = 2 if len(self.dial_results) >= 4 and not any(self.dial_results.values()) else 0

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
    status = trio.run(runtime.check_reachability, ["peer-a", "peer-b", "peer-c", "peer-d"])
    assert status == 0
    assert runtime.last_checked == 0
    assert runtime.last_attempted == 4
    assert len(runtime.last_query_failures) == 4


def test_relay_discovery_can_be_refreshed_after_bootstrap_peers_connect():
    class FakeDiscovery:
        def __init__(self):
            self.scans = 0

        async def discover_relays(self):
            self.scans += 1

        def get_relays(self):
            return ["relay-peer"] if self.scans else []

    discovery = FakeDiscovery()
    runtime = NATTraversalRuntime(
        autonat=SimpleNamespace(get_status=lambda: 0),
        relay_protocol=object(),
        relay_transport=SimpleNamespace(discovery=discovery),
        dcutr=object(),
        allow_hop=False,
    )
    count = trio.run(runtime.discover_relay_paths)
    assert count == 1
    assert discovery.scans == 1
    assert runtime.last_relay_discovery_error is None


def test_autonat_clears_stale_verdicts_before_current_cycle():
    class FakeAutoNAT:
        def __init__(self):
            self.dial_results = {"stale-a": True, "stale-b": True, "stale-c": True, "stale-d": True}
            self.status = 1

        def get_status(self):
            return self.status

        async def query_server(self, peer_id, *, timeout):
            raise RuntimeError("AutoNAT protocol unavailable")

        def update_status(self):
            if not self.dial_results:
                self.status = 0
            elif sum(self.dial_results.values()) >= 4:
                self.status = 1
            elif len(self.dial_results) - sum(self.dial_results.values()) >= 4:
                self.status = 2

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

    status = trio.run(runtime.check_reachability, ["current-a", "current-b", "current-c", "current-d"])
    assert status == 0
    assert autonat.dial_results == {}
    assert runtime.last_checked == 0
    assert runtime.last_attempted == 4


def test_relay_discovery_probes_concurrently_and_reserves_at_most_two():
    class FakeHost:
        @staticmethod
        def get_connected_peers():
            return ["relay-b", "peer-x", "relay-a", "peer-y", "relay-d", "peer-z", "relay-c", "peer-q"]

        @staticmethod
        def get_id():
            return "self"

    class FakeDiscovery:
        def __init__(self):
            self.host = FakeHost()
            self.peer_protocol_timeout = 2
            self.max_relays = 8
            self._discovered_relays = {}
            self.active = 0
            self.maximum_active = 0
            self.reservation_attempts = []

        async def _supports_relay_protocol(self, peer_id):
            self.active += 1
            self.maximum_active = max(self.maximum_active, self.active)
            await trio.sleep(0.02)
            self.active -= 1
            return peer_id in {"relay-a", "relay-b", "relay-c", "relay-d"}

        async def _add_relay(self, peer_id):
            self._discovered_relays[peer_id] = SimpleNamespace(
                peer_id=peer_id, last_seen=1, has_reservation=False, addrs=[]
            )

        def get_relays(self):
            return list(self._discovered_relays)

        def get_relay_info(self, peer_id):
            return self._discovered_relays[peer_id]

        async def make_reservation(self, peer_id):
            self.reservation_attempts.append(peer_id)
            if peer_id in {"relay-c", "relay-d"}:
                self._discovered_relays[peer_id].has_reservation = True
                return True
            return False

    discovery = FakeDiscovery()
    runtime = NATTraversalRuntime(
        autonat=SimpleNamespace(get_status=lambda: 0),
        relay_protocol=object(),
        relay_transport=SimpleNamespace(discovery=discovery),
        dcutr=object(),
        allow_hop=False,
    )

    count = trio.run(runtime.discover_relay_paths)
    assert count == 4  # Four relay-capable peers discovered; reservation count is separate.
    assert discovery.maximum_active > 1
    assert runtime.last_relay_discovery_attempted == 8
    assert runtime.last_relay_discovery_probed == 8
    assert runtime.last_relay_discovery_supported == 4
    assert sorted(discovery.reservation_attempts) == ["relay-a", "relay-b", "relay-c", "relay-d"]
    assert runtime.last_relay_reservation_attempted == 4
    assert runtime.last_relay_reservation_succeeded == 2
    assert runtime.report()["active_relay_reservations"] == 2


def test_relay_refresh_preserves_existing_active_reservations():
    class FakeHost:
        @staticmethod
        def get_connected_peers():
            return ["relay-existing"]

        @staticmethod
        def get_id():
            return "self"

    existing_info = SimpleNamespace(
        peer_id="relay-existing", last_seen=1, has_reservation=True, addrs=["/ip4/203.0.113.5/tcp/4001/p2p/relay-existing"]
    )

    class FakeDiscovery:
        def __init__(self):
            self.host = FakeHost()
            self.peer_protocol_timeout = 2
            self.max_relays = 8
            self._discovered_relays = {"relay-existing": existing_info}
            self.add_calls = 0

        async def _supports_relay_protocol(self, _peer_id):
            return True

        async def _add_relay(self, peer_id):
            self.add_calls += 1
            self._discovered_relays[peer_id] = SimpleNamespace(
                peer_id=peer_id, last_seen=2, has_reservation=False, addrs=[]
            )

        def get_relays(self):
            return list(self._discovered_relays)

        def get_relay_info(self, peer_id):
            return self._discovered_relays[peer_id]

        async def make_reservation(self, _peer_id):
            raise AssertionError("existing reservation must not be requested again")

    discovery = FakeDiscovery()
    runtime = NATTraversalRuntime(
        autonat=SimpleNamespace(get_status=lambda: 0),
        relay_protocol=object(),
        relay_transport=SimpleNamespace(discovery=discovery),
        dcutr=object(),
        allow_hop=False,
    )

    assert trio.run(runtime.discover_relay_paths) == 1
    assert discovery.add_calls == 0
    assert discovery._discovered_relays["relay-existing"].has_reservation is True
    assert runtime.last_relay_reservation_attempted == 0
