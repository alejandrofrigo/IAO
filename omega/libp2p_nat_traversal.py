"""Optional libp2p NAT traversal services for independently operated IAOGPT peers.

AutoNAT, Circuit Relay v2 and DCUtR are connectivity aids only. They never
authenticate IAOGPT application identity, grant membership, or grant storage,
compute, or execution capabilities.
"""
from __future__ import annotations

try:
    import trio as _TRIO
except ImportError:  # Keep the optional P2P module importable without libp2p extras.
    _TRIO = None

from dataclasses import dataclass, field
from typing import Any, cast


def _trio_runtime():
    """Resolve Trio lazily while retaining the imported module across test doubles."""
    if _TRIO is not None:
        return _TRIO
    import importlib
    return importlib.import_module("trio")

RELAY_DURATION_SECONDS = 3600
RELAY_DATA_BYTES = 64 * 1024 * 1024
RELAY_MAX_CIRCUIT_CONNECTIONS = 8
RELAY_MAX_RESERVATIONS = 4
MIN_AUTONAT_SERVERS_PER_CHECK = 2
AUTONAT_CHECK_TIMEOUT_SECONDS = 20.0
AUTONAT_QUERY_TIMEOUT_SECONDS = 10.0
RELAY_DISCOVERY_CHECK_TIMEOUT_SECONDS = 15.0
RELAY_DISCOVERY_CONCURRENCY = 16
RELAY_RESERVATIONS_PER_CYCLE = 2
RELAY_RESERVATION_CANDIDATES_PER_CYCLE = 8
RELAY_RESERVATION_TIMEOUT_SECONDS = 8.0


def relay_policy(*, allow_hop: bool = False) -> dict[str, Any]:
    """Return bounded relay policy; serving as a relay requires separate opt-in."""
    return {
        "allow_hop": bool(allow_hop),
        "duration_seconds": RELAY_DURATION_SECONDS,
        "data_bytes": RELAY_DATA_BYTES,
        "max_circuit_connections": RELAY_MAX_CIRCUIT_CONNECTIONS,
        "max_reservations": RELAY_MAX_RESERVATIONS,
        "local_operator_opt_in_required": True,
        "local_operator_opt_in_required_for_hop": True,
    }


@dataclass
class NATTraversalRuntime:
    """Live libp2p NAT services attached to one persistent host."""

    autonat: Any
    relay_protocol: Any
    relay_transport: Any
    dcutr: Any
    allow_hop: bool
    last_checked: int = 0
    last_check_error: str | None = None
    last_maximum_servers_per_cycle: int | None = None
    last_attempted: int = 0
    last_query_failures: list[str] = field(default_factory=list)
    last_relay_discovery_error: str | None = None
    last_relay_discovery_attempted: int = 0
    last_relay_discovery_probed: int = 0
    last_relay_discovery_supported: int = 0
    last_relay_discovery_failures: list[str] = field(default_factory=list)
    last_relay_reservation_attempted: int = 0
    last_relay_reservation_succeeded: int = 0
    last_relay_reservation_failures: list[str] = field(default_factory=list)

    @property
    def services(self) -> tuple[Any, Any, Any]:
        """Background services; AutoNAT registers its stream handler on construction."""
        return (self.relay_protocol, self.relay_transport.discovery, self.dcutr)

    async def check_reachability(
        self, peer_ids: list[Any], *, max_servers: int | None = None
    ) -> int:
        trio = _trio_runtime()
        """Ask distinct connected PeerIDs for AutoNAT dial-back verdicts.

        At least two distinct authenticated PeerIDs are required. PeerID uniqueness
        does not prove separate operators or administrative independence; AutoNAT
        remains connectivity telemetry only.
        """
        if max_servers is not None and (
            isinstance(max_servers, bool) or not isinstance(max_servers, int) or max_servers < 1
        ):
            raise ValueError("AUTONAT_MAX_SERVERS_INVALID")
        self.last_maximum_servers_per_cycle = max_servers
        self.last_checked = 0
        self.last_attempted = 0
        self.last_query_failures = []
        unique: list[Any] = []
        seen: set[str] = set()
        for peer_id in peer_ids:
            key = str(peer_id)
            if not key or key in seen:
                continue
            seen.add(key)
            unique.append(peer_id)
        if max_servers is not None:
            unique = unique[:max_servers]
        if len(unique) < MIN_AUTONAT_SERVERS_PER_CHECK:
            self.last_checked = 0
            self.last_check_error = "AUTONAT_NEEDS_TWO_DISTINCT_CONNECTED_PEERS"
            return self.autonat.get_status()
        self.last_attempted = len(unique)
        query_server = getattr(self.autonat, "query_server", None)
        update_status = getattr(self.autonat, "update_status", None)
        if callable(query_server) and callable(update_status):
            # AutoNATService retains verdicts between calls. Clear the previous
            # cycle and reset its status so disconnected or unsupported peers
            # cannot keep an old PUBLIC/PRIVATE result alive.
            dial_results = getattr(self.autonat, "dial_results", None)
            if isinstance(dial_results, dict):
                dial_results.clear()
            current_status = getattr(self.autonat, "status", 0)
            self.autonat.status = getattr(type(current_status), "UNKNOWN", 0)
            # py-libp2p's check_reachability queries servers sequentially. Its
            # per-server default timeout is 30s, so a bounded 8-peer probe
            # would otherwise exceed the entire CI/runtime discovery cycle.
            # Query independently connected peers concurrently and count only
            # actual AutoNAT responses; unsupported/unreachable peers are not
            # treated as a negative reachability verdict.
            responded: list[Any] = []

            async def query(peer_id: Any) -> None:
                try:
                    await query_server(peer_id, timeout=AUTONAT_QUERY_TIMEOUT_SECONDS)
                    responded.append(peer_id)
                except Exception as exc:
                    self.last_query_failures.append(
                        f"{str(peer_id)}:{type(exc).__name__}"[:160]
                    )
                    results = getattr(self.autonat, "dial_results", None)
                    if isinstance(results, dict):
                        results.pop(peer_id, None)

            try:
                with trio.fail_after(AUTONAT_CHECK_TIMEOUT_SECONDS):
                    async with trio.open_nursery() as nursery:
                        for peer_id in unique:
                            nursery.start_soon(query, peer_id)
                update_status()
                self.last_checked = len(responded)
                self.last_check_error = (
                    f"AUTONAT_PARTIAL_QUERY_FAILURES:{len(self.last_query_failures)}"
                    if self.last_query_failures else None
                )
                return self.autonat.get_status()
            except Exception as exc:
                self.last_checked = len(responded)
                self.last_check_error = f"{type(exc).__name__}:{exc}"[:160]
                try:
                    update_status()
                except Exception:
                    pass
                return self.autonat.get_status()

        # Compatibility path for small test doubles and alternate AutoNAT
        # implementations exposing only the aggregate API.
        try:
            with trio.fail_after(AUTONAT_CHECK_TIMEOUT_SECONDS):
                status = await self.autonat.check_reachability(unique)
            self.last_checked = len(unique)
            self.last_check_error = None
            return status
        except Exception as exc:
            self.last_check_error = f"{type(exc).__name__}:{exc}"[:160]
            return self.autonat.get_status()

    async def discover_relay_paths(self) -> int:
        trio = _trio_runtime()
        """Probe connected peers concurrently, then reserve a bounded relay set.

        The stock RelayDiscovery.run() starts before bootstrap dials and its
        built-in scan is sequential. The pinned py-libp2p 0.8.3 discovery API
        exposes protocol-probe and add-relay methods; use them concurrently
        after DHT connections exist, then reserve at most two relays. HOP stays
        disabled: this node is a relay client, not a relay operator.
        """
        self.last_relay_discovery_error = None
        self.last_relay_discovery_attempted = 0
        self.last_relay_discovery_probed = 0
        self.last_relay_discovery_supported = 0
        self.last_relay_discovery_failures = []
        self.last_relay_reservation_attempted = 0
        self.last_relay_reservation_succeeded = 0
        self.last_relay_reservation_failures = []
        discovery = getattr(self.relay_transport, "discovery", None)
        get_relays = getattr(discovery, "get_relays", None)
        host = getattr(discovery, "host", None)
        connected_peers = getattr(host, "get_connected_peers", None)
        supports = getattr(discovery, "_supports_relay_protocol", None)
        add_relay = getattr(discovery, "_add_relay", None)
        make_reservation = getattr(discovery, "make_reservation", None)
        if not callable(get_relays):
            self.last_relay_discovery_error = "RELAY_DISCOVERY_API_UNAVAILABLE"
            return 0

        # Compatibility path for a RelayDiscovery implementation without the
        # pinned 0.8.3 concurrent-probe methods.
        if not all(callable(value) for value in (connected_peers, supports, add_relay)):
            discover = getattr(discovery, "discover_relays", None)
            if not callable(discover):
                self.last_relay_discovery_error = "RELAY_DISCOVERY_API_UNAVAILABLE"
                return 0
            try:
                with trio.fail_after(RELAY_DISCOVERY_CHECK_TIMEOUT_SECONDS):
                    await discover()
                self.last_relay_discovery_error = None
                return len(get_relays())
            except Exception as exc:
                self.last_relay_discovery_error = f"{type(exc).__name__}:{exc}"[:160]
                return len(get_relays())

        peers = list(connected_peers())
        local_peer = host.get_id() if callable(getattr(host, "get_id", None)) else None
        peers = [peer for peer in peers if peer != local_peer]
        self.last_relay_discovery_attempted = len(peers)
        self.last_relay_discovery_probed = 0
        self.last_relay_discovery_supported = 0
        self.last_relay_discovery_failures = []
        self.last_relay_reservation_attempted = 0
        self.last_relay_reservation_succeeded = 0
        self.last_relay_reservation_failures = []
        peer_timeout = max(1, int(getattr(discovery, "peer_protocol_timeout", 2)))
        semaphore = trio.Semaphore(RELAY_DISCOVERY_CONCURRENCY)

        async def probe(peer_id: Any) -> None:
            async with semaphore:
                try:
                    with trio.move_on_after(peer_timeout) as scope:
                        supported = await supports(peer_id)
                    if scope.cancelled_caught:
                        self.last_relay_discovery_failures.append(
                            f"{str(peer_id)}:PROTOCOL_PROBE_TIMEOUT"[:160]
                        )
                        return
                    self.last_relay_discovery_probed += 1
                    if supported:
                        existing = getattr(discovery, "_discovered_relays", None)
                        if isinstance(existing, dict) and peer_id in existing:
                            self.last_relay_discovery_supported += 1
                            return
                        await add_relay(peer_id)
                        self.last_relay_discovery_supported += 1
                except Exception as exc:
                    self.last_relay_discovery_failures.append(
                        f"{str(peer_id)}:{type(exc).__name__}"[:160]
                    )

        try:
            with trio.fail_after(RELAY_DISCOVERY_CHECK_TIMEOUT_SECONDS):
                async with trio.open_nursery() as nursery:
                    for peer_id in peers:
                        nursery.start_soon(probe, peer_id)
        except Exception as exc:
            self.last_relay_discovery_error = f"{type(exc).__name__}:{exc}"[:160]

        # Keep the discovery table bounded even when many public peers offer
        # Circuit Relay v2. RelayInfo is owned by the pinned py-libp2p service.
        discovered = getattr(discovery, "_discovered_relays", None)
        maximum = max(1, int(getattr(discovery, "max_relays", 8)))
        if isinstance(discovered, dict) and len(discovered) > maximum:
            ordered = sorted(
                discovered.items(),
                key=lambda item: (
                    bool(getattr(item[1], "has_reservation", False)),
                    getattr(item[1], "last_seen", 0),
                ),
                reverse=True,
            )
            for peer_id, _info in ordered[maximum:]:
                discovered.pop(peer_id, None)

        relays = list(get_relays())
        # A public AutoNAT verdict does not need a relay reservation. For
        # PRIVATE or UNKNOWN, reserve at most two independent candidates.
        if self.autonat.get_status() != 1 and callable(make_reservation):
            pending = []
            get_info = getattr(discovery, "get_relay_info", None)
            for peer_id in relays:
                info = get_info(peer_id) if callable(get_info) else None
                if not bool(getattr(info, "has_reservation", False)):
                    pending.append(peer_id)
            pending.sort(
                key=lambda peer_id: (
                    -float(getattr(get_info(peer_id), "last_seen", 0) or 0),
                    str(peer_id),
                )
            )
            candidates = pending[:RELAY_RESERVATION_CANDIDATES_PER_CYCLE]

            async def reserve(peer_id: Any) -> None:
                try:
                    with trio.move_on_after(RELAY_RESERVATION_TIMEOUT_SECONDS) as scope:
                        reserved = await make_reservation(peer_id)
                    if scope.cancelled_caught:
                        self.last_relay_reservation_failures.append(
                            f"{str(peer_id)}:RESERVATION_TIMEOUT"[:160]
                        )
                    elif reserved:
                        self.last_relay_reservation_succeeded += 1
                    else:
                        self.last_relay_reservation_failures.append(
                            f"{str(peer_id)}:RESERVATION_REJECTED"[:160]
                        )
                except Exception as exc:
                    self.last_relay_reservation_failures.append(
                        f"{str(peer_id)}:{type(exc).__name__}"[:160]
                    )

            # Public relay peers often advertise HOP support while their
            # reservation slots are full. Try bounded pairs until two slots
            # are actually reserved, rather than giving up after the first
            # two candidates. The successful reservation count stays capped.
            for offset in range(0, len(candidates), RELAY_RESERVATIONS_PER_CYCLE):
                if self.last_relay_reservation_succeeded >= RELAY_RESERVATIONS_PER_CYCLE:
                    break
                selected = candidates[offset:offset + RELAY_RESERVATIONS_PER_CYCLE]
                self.last_relay_reservation_attempted += len(selected)
                with trio.move_on_after(RELAY_RESERVATION_TIMEOUT_SECONDS + 1):
                    async with trio.open_nursery() as nursery:
                        for peer_id in selected:
                            nursery.start_soon(reserve, peer_id)

        relays = list(get_relays())
        if self.last_relay_discovery_failures:
            self.last_relay_discovery_error = (
                f"RELAY_DISCOVERY_PARTIAL_FAILURES:{len(self.last_relay_discovery_failures)}"
            )
        elif not relays:
            self.last_relay_discovery_error = "RELAY_DISCOVERY_NO_CANDIDATES"
        elif self.last_relay_reservation_attempted and not self.last_relay_reservation_succeeded:
            self.last_relay_discovery_error = "RELAY_RESERVATION_UNAVAILABLE"
        elif self.last_relay_discovery_error is None:
            self.last_relay_discovery_error = None
        return len(relays)

    def report(self) -> dict[str, Any]:
        """Return measured status without inferring reachability from a local bind."""
        # AutoNAT v1 status values are stable wire-level integers:
        # UNKNOWN=0, PUBLIC=1, PRIVATE=2. Avoid importing the optional P2P
        # dependency in read-only report consumers and standard-library tests.
        status_value = self.autonat.get_status()
        status_name = {
            1: "PUBLIC_VERIFIED_BY_AUTONAT",
            2: "PRIVATE_OR_FIREWALLED",
            0: "UNKNOWN",
        }.get(status_value, "UNKNOWN")
        relay_peer_ids: list[str] = []
        reserved_peer_ids: list[str] = []
        relay_count = 0
        reservations = 0
        relay_multiaddrs: dict[str, list[str]] = {}
        browser_compatible_relay_endpoints: list[dict[str, str]] = []
        try:
            relays = self.relay_transport.discovery.get_relays()
            relay_infos = {
                peer_id: self.relay_transport.discovery.get_relay_info(peer_id)
                for peer_id in relays
            }
            relay_peer_ids = sorted(str(peer_id) for peer_id in relays)
            reserved_peer_ids = sorted(
                str(peer_id)
                for peer_id, info in relay_infos.items()
                if bool(getattr(info, "has_reservation", False))
            )
            discovery_host = getattr(self.relay_transport.discovery, "host", None)
            get_peerstore = getattr(discovery_host, "get_peerstore", None)
            peerstore = get_peerstore() if callable(get_peerstore) else None
            peerstore_addrs = getattr(peerstore, "addrs", None)
            relay_multiaddrs = {}
            for peer_id, info in relay_infos.items():
                addrs = None
                if callable(peerstore_addrs):
                    try:
                        addrs = peerstore_addrs(peer_id)
                    except Exception:
                        addrs = None
                if addrs is None:
                    addrs = getattr(info, "addrs", None) or []
                relay_multiaddrs[str(peer_id)] = sorted(str(addr) for addr in addrs)
            browser_compatible_relay_endpoints = sorted(
                (
                    {"peer_id": peer_id, "multiaddr": addr}
                    for peer_id, addrs in relay_multiaddrs.items()
                    for addr in addrs
                    if any(token in addr for token in ("/ws", "/wss", "/webtransport"))
                ),
                key=lambda item: (item["peer_id"], item["multiaddr"]),
            )
            relay_count = len(relays)
            reservations = len(reserved_peer_ids)
        except Exception:
            relay_peer_ids = []
            reserved_peer_ids = []
            relay_count = 0
            reservations = 0
        return {
            "enabled": True,
            "autonat_status": status_name,
            "autonat_servers_queried_this_cycle": self.last_checked,
            "autonat_servers_attempted_this_cycle": self.last_attempted,
            "autonat_query_failures": self.last_query_failures,
            "autonat_minimum_distinct_peer_ids": MIN_AUTONAT_SERVERS_PER_CHECK,
            "autonat_maximum_servers_per_cycle": self.last_maximum_servers_per_cycle,
            "autonat_error": self.last_check_error,
            "relay_discovery_enabled": True,
            "relay_discovery_error": self.last_relay_discovery_error,
            "relay_discovery_peers_attempted": self.last_relay_discovery_attempted,
            "relay_discovery_peers_probed": self.last_relay_discovery_probed,
            "relay_discovery_peers_supporting_circuit_v2": self.last_relay_discovery_supported,
            "relay_discovery_failures": self.last_relay_discovery_failures,
            "relay_reservations_attempted_this_cycle": self.last_relay_reservation_attempted,
            "relay_reservations_succeeded_this_cycle": self.last_relay_reservation_succeeded,
            "relay_reservation_failures": self.last_relay_reservation_failures,
            "relay_candidates_known": relay_count,
            "relay_peer_ids": relay_peer_ids if relay_count else [],
            "relay_multiaddrs": relay_multiaddrs if relay_count else {},
            "browser_compatible_relay_endpoints": browser_compatible_relay_endpoints if relay_count else [],
            "active_relay_reservations": reservations,
            "reserved_relay_peer_ids": reserved_peer_ids if reservations else [],
            "circuit_relay_client_enabled": True,
            "circuit_relay_stop_enabled": True,
            "circuit_relay_hop_enabled": self.allow_hop,
            "dcutr_hole_punching_enabled": True,
            "relay_policy": relay_policy(allow_hop=self.allow_hop),
            "membership_granted_by_connectivity": False,
            "public_reachability_inferred_from_bind": False,
        }


def configure_nat_traversal(host: Any, *, allow_hop: bool = False) -> NATTraversalRuntime:
    """Attach AutoNAT, Circuit Relay v2 and DCUtR to an existing py-libp2p host.

    Relay HOP is disabled unless the local operator separately opts in. Every
    peer remains responsible for its own resource contribution and consent.
    """
    from libp2p.host.autonat import AutoNATService
    from libp2p.host.basic_host import BasicHost
    from libp2p.relay.circuit_v2.config import RelayConfig, RelayRole
    from libp2p.relay.circuit_v2.dcutr import DCUtRProtocol
    from libp2p.relay.circuit_v2.discovery import RelayDiscovery
    from libp2p.relay.circuit_v2.protocol import (
        CircuitV2Protocol,
    )
    from libp2p.relay.circuit_v2.resources import RelayLimits
    from libp2p.relay.circuit_v2.transport import CircuitV2Transport

    limits = RelayLimits(
        duration=RELAY_DURATION_SECONDS,
        data=RELAY_DATA_BYTES,
        max_circuit_conns=RELAY_MAX_CIRCUIT_CONNECTIONS,
        max_reservations=RELAY_MAX_RESERVATIONS,
    )
    roles = RelayRole.STOP | RelayRole.CLIENT
    if allow_hop:
        roles |= RelayRole.HOP
    config = RelayConfig(roles=roles, limits=limits)
    # CircuitV2Protocol.run() owns handler registration. In particular it
    # must not expose the HOP handler when allow_hop is false.
    relay_protocol = CircuitV2Protocol(host, limits=limits, allow_hop=allow_hop)
    autonat = AutoNATService(cast(BasicHost, host))
    dcutr = DCUtRProtocol(host)
    relay_transport = CircuitV2Transport(host, relay_protocol, config)
    # Discovery alone is insufficient for inbound reachability: reserve a
    # relay slot and keep it refreshed so the peer can advertise a circuit
    # address to remote dialers. This is a client action and does not enable HOP.
    discovery = RelayDiscovery(
        host,
        auto_reserve=False,
        discovery_interval=60,
        max_relays=8,
        stream_timeout=3,
        peer_protocol_timeout=2,
    )
    relay_transport.discovery = discovery
    network = host.get_network()
    transport_manager = getattr(network, "transport_manager", None)
    if transport_manager is None or not callable(getattr(transport_manager, "add_transport", None)):
        raise RuntimeError("P2P_RELAY_TRANSPORT_REGISTRATION_UNAVAILABLE")
    transport_manager.add_transport(relay_transport)
    return NATTraversalRuntime(
        autonat=autonat,
        relay_protocol=relay_protocol,
        relay_transport=relay_transport,
        dcutr=dcutr,
        allow_hop=allow_hop,
    )
