"""Outbound-only libp2p Kademlia discovery for IAO.

Discovered peers are inventory records only. This module never executes peer
code, grants capabilities, or enrolls peers into the HTTP federation.
"""
from __future__ import annotations

import ipaddress
import json
import os
import stat
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from omega.elastic_capacity import peer_capacity
from typing import Any

from omega.libp2p_dial_diagnostics import classify_dial_failure

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BOOTSTRAP = (
    "/dnsaddr/sg1.bootstrap.libp2p.io/p2p/QmcZf59bWwK5XFi76CZX8cbJ4BhTzzA3gU1ZjYZcYW3dwt",
    "/dnsaddr/sv15.bootstrap.libp2p.io/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN",
    "/dnsaddr/am6.bootstrap.libp2p.io/p2p/QmbLHAnMoJPWSCR5Zhtx6BHJX9KiKNN6tpvbUcqanj75Nb",
    "/dnsaddr/ny5.bootstrap.libp2p.io/p2p/QmQCU2EcMqAqQPR2i9bChDtGNJchTbq5TbXJJ16u19uLTa",
    "/dnsaddr/va1.bootstrap.libp2p.io/p2p/12D3KooWKnDdG3iXw9eTFijk3EWSunZcFi54Zka4wmtqtt6rPxc8",
)
MAX_BOOTSTRAP = 8
MAX_PEERS = 250
CONNECT_TIMEOUT = 8.0
DISCOVERY_TIMEOUT = 30.0


def local_federation_consent_enabled() -> bool:
    """Require an explicit local opt-in before sending federation handshakes."""
    value = os.environ.get("IAO_LIBP2P_FEDERATION_CONSENT", "").strip().lower()
    return value in {"1", "true", "yes", "on"}

def build_multi_transport_listen_multiaddrs(
    port: int, *, websocket_port: int | None = None,
) -> list[str]:
    """Build portable TCP, QUIC and WebSocket listeners for py-libp2p.

    TCP and QUIC share the numeric port on separate transports. WebSocket
    uses a distinct TCP port. Experimental WebRTC/WebTransport and relay
    transports are deliberately not advertised by this stable profile.
    """
    if isinstance(port, bool) or not isinstance(port, int) or not 1024 <= port <= 65535:
        raise ValueError("P2P_LISTEN_PORT_INVALID")
    ws_port = port + 1 if websocket_port is None else websocket_port
    if (isinstance(ws_port, bool) or not isinstance(ws_port, int)
            or not 1024 <= ws_port <= 65535 or ws_port == port):
        raise ValueError("P2P_WEBSOCKET_PORT_INVALID")
    return [
        f"/ip4/0.0.0.0/tcp/{port}",
        f"/ip4/0.0.0.0/udp/{port}/quic-v1",
        f"/ip4/0.0.0.0/tcp/{ws_port}/ws",
    ]


DEFAULT_BOOTSTRAP_PEER_IDS = {
    address.rsplit("/p2p/", 1)[1]
    for address in DEFAULT_BOOTSTRAP
    if "/p2p/" in address
}


def is_default_bootstrap_peer(peer_id: Any) -> bool:
    """Identify public first-contact peers that must not count as recovery peers."""
    return isinstance(peer_id, str) and peer_id in DEFAULT_BOOTSTRAP_PEER_IDS


def bootstrap_fallback_addresses(
    persisted_peer_connections: int, addresses: Any
) -> list[str]:
    """Return bootstrap addresses only when no known independent peer reconnects."""
    if persisted_peer_connections > 0:
        return []
    return list(addresses) if isinstance(addresses, (list, tuple)) else []


def _secure_identity_file(path: str | Path) -> None:
    """Enforce private permissions without following a symlink."""
    target = Path(path)
    if not hasattr(os, "O_NOFOLLOW"):
        raise RuntimeError("P2P_NOFOLLOW_UNSUPPORTED")
    flags = os.O_RDONLY | os.O_NOFOLLOW
    try:
        fd = os.open(target, flags)
    except OSError as exc:
        raise RuntimeError("P2P_IDENTITY_PATH_REFUSED") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise RuntimeError("P2P_IDENTITY_PATH_REFUSED")
        os.fchmod(fd, 0o600)
        if stat.S_IMODE(os.fstat(fd).st_mode) != 0o600:
            raise RuntimeError("P2P_IDENTITY_PERMISSION_HARDENING_FAILED")
    except OSError as exc:
        raise RuntimeError("P2P_IDENTITY_PERMISSION_HARDENING_FAILED") from exc
    finally:
        os.close(fd)


def _load_or_create_identity(path, create_identity_from_seed, load_identity, save_identity):
    """Create the persistent identity atomically; concurrent starters converge."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists() or target.is_symlink():
        _secure_identity_file(target)
        return load_identity(target)

    import secrets


    key_pair = create_identity_from_seed(secrets.token_bytes(32))
    fd, temp_name = tempfile.mkstemp(
        prefix=".peer-identity-", suffix=".tmp", dir=str(target.parent)
    )
    try:
        os.fchmod(fd, 0o600)
        os.close(fd)
        fd = -1
        temp_path = Path(temp_name)
        save_identity(key_pair, temp_path)
        _secure_identity_file(temp_path)
        try:
            # Hard-link creation is atomic and never overwrites an existing key.
            os.link(temp_path, target)
            created = True
        except FileExistsError:
            created = False
        if created:
            _secure_identity_file(target)
            return key_pair
        _secure_identity_file(target)
        return load_identity(target)
    finally:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass


def _state_dir() -> Path:
    configured = os.environ.get("IAO_STATE_DIR")
    return Path(configured).expanduser() / "federation" / "libp2p" if configured else Path.home() / ".iao" / "federation" / "libp2p"


def resolve_dnsaddr_bootstrap_addresses(values: Any, *, resolver=None, max_depth: int = 4) -> list[str]:
    """Expand public DNSADDR first-contact records into dialable TCP multiaddrs.

    DNS is used only to obtain replaceable routes. The expected PeerID remains
    embedded in each returned multiaddr and libp2p authenticates it on connect.
    """
    if not isinstance(values, (list, tuple)):
        return []
    if resolver is None:
        import dns.resolver
        resolver = dns.resolver.resolve

    expanded: list[str] = []
    queue: list[tuple[str, int]] = [(value, 0) for value in values if isinstance(value, str)]
    seen: set[str] = set()
    while queue and len(expanded) < MAX_BOOTSTRAP * 8:
        address, depth = queue.pop(0)
        if address in seen:
            continue
        seen.add(address)
        if not address.startswith("/dnsaddr/"):
            if "/tcp/" in address and "/p2p/" in address and address not in expanded:
                expanded.append(address)
            continue
        if depth >= max_depth:
            continue
        parts = address.strip("/").split("/")
        try:
            host_index = parts.index("dnsaddr") + 1
            host = parts[host_index]
            peer_id = parts[parts.index("p2p") + 1]
        except (ValueError, IndexError):
            continue
        try:
            records = resolver(f"_dnsaddr.{host}", "TXT", lifetime=5.0)
        except Exception:
            continue
        for record in records:
            raw = str(record).strip('"').replace('" "', "")
            if not raw.startswith("dnsaddr="):
                continue
            candidate = raw[len("dnsaddr="):]
            if not candidate.startswith("/") or len(candidate) > 512:
                continue
            if "/p2p/" not in candidate:
                candidate = candidate.rstrip("/") + "/p2p/" + peer_id
            elif candidate.rsplit("/p2p/", 1)[1] != peer_id:
                continue
            if candidate.startswith("/dnsaddr/"):
                queue.append((candidate, depth + 1))
            elif "/tcp/" in candidate and candidate not in expanded:
                expanded.append(candidate)
    return expanded


def resolve_tcp_dns_multiaddr(address: Any, *, resolver=None) -> list[str]:
    """Resolve DNS TCP multiaddrs to IP literals before entering libp2p's Trio dialer.

    The current py-libp2p TCP-only host cannot dial WSS addresses. Resolving DNS
    here also avoids relying on the optional Trio DNS backend inside the dialer.
    """
    import socket

    if not isinstance(address, str) or not address.startswith("/") or len(address) > 512:
        return []
    parts = address.strip("/").split("/")
    if "ws" in parts or "wss" in parts or "tcp" not in parts or "p2p" not in parts:
        return []
    try:
        tcp_index = parts.index("tcp")
        port = int(parts[tcp_index + 1])
        dns_index = next(i for i, part in enumerate(parts) if part in {"dns4", "dns6"})
        host = parts[dns_index + 1]
        family = socket.AF_INET if parts[dns_index] == "dns4" else socket.AF_INET6
    except (ValueError, IndexError, StopIteration):
        return [address] if "ip4" in parts or "ip6" in parts else []
    lookup = resolver or socket.getaddrinfo
    try:
        answers = lookup(host, port, family, socket.SOCK_STREAM)
    except OSError:
        return []
    results = []
    for answer in answers:
        ip = answer[4][0]
        protocol = "ip4" if family == socket.AF_INET else "ip6"
        resolved = list(parts)
        resolved[dns_index:dns_index + 2] = [protocol, ip]
        candidate = "/" + "/".join(resolved)
        if candidate not in results:
            results.append(candidate)
    return results[:4]


def _validate_bootstrap(values: Any) -> list[str]:
    if not isinstance(values, (list, tuple)):
        return list(DEFAULT_BOOTSTRAP)
    result = []
    for value in values[:MAX_BOOTSTRAP]:
        if (
            isinstance(value, str)
            and value.startswith("/")
            and len(value) <= 512
            and all(32 < ord(char) < 127 for char in value)
            and "/p2p/" in value
            and value not in result
        ):
            result.append(value)
    return result


def _dial_failure_counts(outcomes: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for outcome in outcomes:
        failure = outcome.get("failure_class")
        if isinstance(failure, str):
            counts[failure] = counts.get(failure, 0) + 1
    return dict(sorted(counts.items()))


def tcp_candidate_addresses(
    multiaddrs: Any, *, peer_id: str | None = None
) -> list[str]:
    """Return bounded direct TCP addresses bound to the discovered PeerID.

    Some DHT peerstore entries contain a transport address without the trailing
    /p2p component. Bind those addresses to the routing-table PeerID before
    dialing; reject an address that already names a different PeerID.
    """
    if not isinstance(multiaddrs, (list, tuple)):
        return []
    valid_peer_id = (
        isinstance(peer_id, str)
        and 20 <= len(peer_id) <= 120
        and all(32 < ord(char) < 127 and char != "/" for char in peer_id)
    )
    result = []
    for address in multiaddrs:
        if (not isinstance(address, str) or not address.startswith("/")
                or "/tcp/" not in address or "/udp/" in address
                or "/quic" in address or "/ws/" in address or "/wss/" in address
                or len(address) > 512
                or not all(32 < ord(char) < 127 for char in address)):
            continue
        if "/p2p/" in address:
            if address.count("/p2p/") != 1:
                continue
            advertised_peer_id = address.rsplit("/p2p/", 1)[1]
            if valid_peer_id and advertised_peer_id != peer_id:
                continue
            candidate = address
        elif valid_peer_id:
            candidate = address.rstrip("/") + "/p2p/" + peer_id
        else:
            continue
        if candidate not in result:
            result.append(candidate)
    return sorted(result, key=_tcp_candidate_priority)[:4]


def multi_transport_candidate_addresses(
    multiaddrs: Any, *, peer_id: str | None = None,
) -> list[str]:
    """Return bounded, peer-bound routes supported by the stable Python host."""
    if not isinstance(multiaddrs, (list, tuple)):
        return []
    valid_peer = (isinstance(peer_id, str) and 20 <= len(peer_id) <= 120
                  and all(32 < ord(char) < 127 and char != "/" for char in peer_id))
    candidates: list[tuple[int, str]] = []
    for address in multiaddrs[:16]:
        if (not isinstance(address, str) or not address.startswith("/")
                or address.endswith("/") or len(address) > 512
                or not all(32 < ord(char) < 127 for char in address)):
            continue
        family = classify_multiaddr_transport(address)
        priority = {"quic": 0, "tcp": 1, "websocket": 2, "circuit_relay": 3}.get(family)
        if priority is None:
            continue
        parts = address.strip("/").split("/")
        if family == "circuit_relay":
            # Circuit addresses bind two identities: the relay PeerID and the
            # destination PeerID. Never collapse or substitute either one.
            if not valid_peer or parts.count("p2p-circuit") != 1:
                continue
            circuit_index = parts.index("p2p-circuit")
            if (circuit_index < 2 or parts[circuit_index - 2] != "p2p"
                    or not parts[circuit_index - 1]):
                continue
            if parts.count("p2p") == 1 and circuit_index == len(parts) - 1:
                candidate = address.rstrip("/") + "/p2p/" + peer_id
            elif (parts.count("p2p") == 2
                    and parts[circuit_index + 1:] == ["p2p", peer_id]):
                candidate = address
            else:
                continue
            if candidate.count("/p2p/") != 2:
                continue
        elif "p2p" in parts:
            if len(parts) < 2 or parts.count("p2p") != 1 or parts[-2] != "p2p" or not parts[-1]:
                continue
            if valid_peer and parts[-1] != peer_id:
                continue
            candidate = address
        elif valid_peer:
            candidate = address.rstrip("/") + "/p2p/" + peer_id
        else:
            continue
        if family == "tcp" and ("/tcp/" not in candidate or "/udp/" in candidate):
            continue
        if family == "quic" and not ("/udp/" in candidate and "/quic-v1" in candidate):
            continue
        if family == "websocket" and not ("/tcp/" in candidate and
                ("/ws/" in candidate or candidate.endswith("/ws") or
                 "/wss/" in candidate or candidate.endswith("/wss"))):
            continue
        if family == "circuit_relay" and "/p2p-circuit/" not in candidate:
            continue
        # DHT addresses are untrusted input. Never probe private, loopback,
        # link-local, malformed, or peer-ID-conflicting destinations.
        from omega.libp2p_federation import is_public_dialable_multiaddr

        if not is_public_dialable_multiaddr(candidate, expected_peer_id=peer_id):
            continue
        if candidate not in [value for _, value in candidates]:
            candidates.append((priority, candidate))
    ordered = [value for _, value in sorted(candidates, key=lambda item: (item[0], item[1]))]
    # Preserve at least one relay fallback when a peer advertises one, even
    # when its DHT record contains many direct addresses.
    relay_routes = [value for priority, value in sorted(candidates, key=lambda item: (item[0], item[1]))
                    if priority == 3]
    direct_routes = [value for priority, value in sorted(candidates, key=lambda item: (item[0], item[1]))
                     if priority < 3]
    if relay_routes and len(direct_routes) >= 8:
        return direct_routes[:7] + relay_routes[:1]
    return ordered[:8]


def select_multi_transport_probe_candidates(
    peers: Any, *, limit: int = 32,
) -> list[tuple[str, list[str]]]:
    """Select a bounded sample with per-peer fallback across enabled transports."""
    if (not isinstance(peers, (list, tuple)) or isinstance(limit, bool)
            or not isinstance(limit, int)):
        return []
    budget = min(max(limit, 0), 32)
    if budget == 0:
        return []
    selected: list[tuple[str, list[str]]] = []
    seen: set[str] = set()
    for record in peers[:peer_capacity()]:
        if not isinstance(record, dict):
            continue
        peer_id = record.get("peer_id")
        if not isinstance(peer_id, str) or peer_id in seen:
            continue
        seen.add(peer_id)
        routes = multi_transport_candidate_addresses(record.get("multiaddrs"), peer_id=peer_id)
        if routes:
            selected.append((peer_id, routes))
            if len(selected) >= budget:
                break
    return selected


def _tcp_candidate_priority(address: str) -> int:
    """Prefer globally routable IPs, then DNS routes, over local-only addresses."""
    parts = address.strip("/").split("/")
    for protocol in ("ip4", "ip6", "dns4", "dns6", "dns"):
        if protocol not in parts:
            continue
        host = parts[parts.index(protocol) + 1]
        if protocol.startswith("dns"):
            return 1
        try:
            parsed = ipaddress.ip_address(host)
        except ValueError:
            return 2
        return 0 if parsed.is_global else 2
    return 2


def select_tcp_probe_candidates(
    peers: Any, *, limit: int = 32
) -> list[tuple[str, str]]:
    """Select one TCP route per PeerID before spending the budget on alternatives."""
    if not isinstance(peers, (list, tuple)) or not isinstance(limit, int) or isinstance(limit, bool):
        return []
    budget = min(max(limit, 0), 32)
    if budget == 0:
        return []
    routes: list[tuple[str, list[str]]] = []
    seen_peers: set[str] = set()
    for record in peers[:peer_capacity()]:
        if not isinstance(record, dict):
            continue
        peer_id = record.get("peer_id")
        if not isinstance(peer_id, str) or peer_id in seen_peers:
            continue
        seen_peers.add(peer_id)
        addresses = tcp_candidate_addresses(record.get("multiaddrs"), peer_id=peer_id)
        if addresses:
            routes.append((peer_id, addresses))
    selected: list[tuple[str, str]] = [
        (peer_id, addresses[0]) for peer_id, addresses in routes
    ][:budget]
    if len(selected) < budget:
        for address_index in range(1, 4):
            for peer_id, addresses in routes:
                if len(selected) >= budget:
                    break
                if len(addresses) > address_index:
                    selected.append((peer_id, addresses[address_index]))
            if len(selected) >= budget:
                break
    return selected



def classify_multiaddr_transport(address: Any) -> str:
    """Classify an advertised multiaddr without claiming that its transport is dialable."""
    if (not isinstance(address, str) or not address.startswith("/")
            or len(address) > 512 or any(ord(char) <= 32 or ord(char) >= 127 for char in address)):
        return "invalid"
    parts = set(address.strip("/").split("/"))
    if "p2p-circuit" in parts:
        return "circuit_relay"
    if "onion3" in parts:
        return "tor_onion"
    if "quic-v1" in parts or "quic" in parts:
        return "quic"
    if "webtransport" in parts:
        return "webtransport"
    if "webrtc-direct" in parts:
        return "webrtc_direct"
    if "ws" in parts or "wss" in parts:
        return "websocket"
    if "tcp" in parts:
        return "tcp"
    if "udp" in parts:
        return "udp_other"
    return "other"


def summarize_transport_addresses(peers: Any) -> dict[str, int]:
    """Count unique advertised addresses by syntax-level transport family."""
    counts: dict[str, int] = {}
    if not isinstance(peers, (list, tuple)):
        return counts
    seen: set[str] = set()
    for peer in peers[:peer_capacity()]:
        if not isinstance(peer, dict):
            continue
        addresses = peer.get("multiaddrs")
        if not isinstance(addresses, (list, tuple)):
            continue
        for address in addresses[:16]:
            if not isinstance(address, str) or address in seen:
                continue
            seen.add(address)
            family = classify_multiaddr_transport(address)
            counts[family] = counts.get(family, 0) + 1
    return dict(sorted(counts.items()))


def _peer_record(peer_id: Any, addrs: Any) -> dict[str, Any] | None:
    try:
        pretty = peer_id.pretty()
    except Exception:
        return None
    if not isinstance(pretty, str) or not 20 <= len(pretty) <= 120:
        return None
    multiaddrs = []
    if isinstance(addrs, (list, tuple)):
        for addr in addrs[:16]:
            # A peer may advertise an address that is syntactically present in
            # the peerstore but cannot be rendered (for example wildcard SNI
            # in a libp2p.direct multiaddr). Isolate that record and continue:
            # one malformed address must not hide valid alternatives.
            try:
                value = str(addr)
            except (TypeError, ValueError, UnicodeError):
                continue
            except Exception:
                continue
            if value.startswith("/") and len(value) <= 512 and all(
                32 < ord(char) < 127 for char in value
            ):
                multiaddrs.append(value)
    if not multiaddrs:
        return None
    return {
        "peer_id": pretty,
        "multiaddrs": sorted(set(multiaddrs)),
        "source": "libp2p_kad_dht",
        "status": "DISCOVERED_UNVERIFIED",
        "granted_capabilities": [],
    }


async def discover_peers(
    bootstrap_addrs: Any = None,
    *,
    timeout: float = DISCOVERY_TIMEOUT,
    federation_node: Any | None = None,
    enable_nat_traversal: bool = False,
) -> dict[str, Any]:
    """Discover Kademlia routing-table peers as an outbound-only DHT client."""
    import trio
    from contextlib import AsyncExitStack
    from multiaddr import Multiaddr
    from libp2p import new_host
    from libp2p.identity_utils import (
        create_identity_from_seed,
        load_identity,
        save_identity,
    )
    from libp2p.kad_dht.kad_dht import DHTMode, KadDHT
    from libp2p.tools.anyio_service import background_trio_service
    from libp2p.tools.utils import info_from_p2p_addr
    import secrets

    state = _state_dir()
    state.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(state, 0o700)
    except OSError:
        pass
    identity_path = state / "peer-identity.key"
    key_pair = _load_or_create_identity(
        identity_path, create_identity_from_seed, load_identity, save_identity
    )


    addresses = _validate_bootstrap(bootstrap_addrs)
    resolved_routes = resolve_dnsaddr_bootstrap_addresses(addresses)
    dialable_bootstrap_addresses = []
    for route in resolved_routes:
        for dialable in resolve_tcp_dns_multiaddr(route):
            if dialable not in dialable_bootstrap_addresses:
                dialable_bootstrap_addresses.append(dialable)
    dialable_bootstrap_addresses = dialable_bootstrap_addresses[:MAX_BOOTSTRAP * 8]
    persisted_peers = [
        record for record in load_persisted_peers(state_dir=state)
        if not is_default_bootstrap_peer(record["peer_id"])
    ]

    host = new_host(key_pair=key_pair, enable_tcp=True, enable_quic=True, enable_websocket=True)
    if not isinstance(enable_nat_traversal, bool):
        raise ValueError("P2P_NAT_TRAVERSAL_FLAG_INVALID")
    nat_traversal = None
    nat_traversal_error = None
    if enable_nat_traversal:
        try:
            from omega.libp2p_nat_traversal import configure_nat_traversal
            # Client reservations are allowed; this probe never offers HOP.
            nat_traversal = configure_nat_traversal(host, allow_hop=False)
        except Exception as exc:
            nat_traversal_error = str(type(exc).__name__) + ":" + str(exc)[:120]
    nat_services_started = 0
    nat_traversal_report: dict[str, Any] = {
        "enabled": False,
        "status": "NOT_REQUESTED" if not enable_nat_traversal else "UNAVAILABLE",
        "runtime_error": nat_traversal_error,
        "membership_granted_by_connectivity": False,
    }
    discovered: dict[str, dict[str, Any]] = {}
    persisted_connected = 0
    bootstrap_connected = 0
    dial_outcomes: list[dict[str, Any]] = []
    candidates: list[tuple[str, str]] = []
    verified_connections: list[dict[str, Any]] = []
    federation_attestations: list[dict[str, Any]] = []
    connection_failures = 0
    unsupported_transports = 0
    async with host.run(listen_addrs=[]), AsyncExitStack() as service_stack:
        if nat_traversal is not None:
            for nat_service in nat_traversal.services:
                try:
                    await service_stack.enter_async_context(
                        background_trio_service(nat_service)
                    )
                    nat_services_started += 1
                except Exception as exc:
                    nat_traversal_error = str(type(exc).__name__) + ":" + str(exc)[:120]
        # Recover from locally persisted non-bootstrap peers before any
        # first-contact infrastructure is considered.
        for record in persisted_peers:
            for address in record["multiaddrs"]:
                try:
                    peer_info = info_from_p2p_addr(Multiaddr(address))
                    if peer_info.peer_id.pretty() != record["peer_id"]:
                        dial_outcomes.append({"peer_id": record["peer_id"], "multiaddr": address,
                                              "phase": "peer_id_binding", "status": "failed",
                                              "failure_class": "peer_id_mismatch"})
                        continue
                    host.get_peerstore().add_addrs(peer_info.peer_id, peer_info.addrs, 3600)
                    with trio.fail_after(CONNECT_TIMEOUT):
                        await host.connect(peer_info)
                    persisted_connected += 1
                    dial_outcomes.append({"peer_id": record["peer_id"], "multiaddr": address,
                                          "phase": "persisted_peer_dial", "status": "connected",
                                          "failure_class": None})
                    break
                except Exception as exc:
                    dial_outcomes.append({"peer_id": record["peer_id"], "multiaddr": address,
                                          **classify_dial_failure(exc, phase="persisted_peer_dial")})
                    continue

        # Bootstrap is a fallback, not a permanent dependency.
        fallback_addresses = bootstrap_fallback_addresses(persisted_connected, dialable_bootstrap_addresses)
        if fallback_addresses:
            for address in fallback_addresses:
                try:
                    peer_info = info_from_p2p_addr(Multiaddr(address))
                    host.get_peerstore().add_addrs(peer_info.peer_id, peer_info.addrs, 3600)
                    with trio.fail_after(CONNECT_TIMEOUT):
                        await host.connect(peer_info)
                    bootstrap_connected += 1
                    dial_outcomes.append({"peer_id": peer_info.peer_id.pretty(), "multiaddr": address,
                                          "phase": "bootstrap_dial", "status": "connected",
                                          "failure_class": None})
                except Exception as exc:
                    dial_outcomes.append({"multiaddr": address,
                                          **classify_dial_failure(exc, phase="bootstrap_dial")})
                    continue

        connected = persisted_connected + bootstrap_connected
        if connected:
            dht = KadDHT(host, DHTMode.CLIENT, enable_random_walk=True)
            with trio.fail_after(timeout):
                async with background_trio_service(dht):
                    try:
                        await dht.refresh_routing_table()
                    except Exception as exc:
                        dial_outcomes.append({
                            **classify_dial_failure(exc, phase="dht_routing_refresh"),
                        })
                    for bucket in dht.routing_table.buckets:
                        for peer_id in bucket.peer_ids():
                            if len(discovered) >= peer_capacity():
                                break
                            record = _peer_record(
                                peer_id, host.get_peerstore().addrs(peer_id)
                            )
                            if record:
                                discovered[record["peer_id"]] = record
                    await trio.sleep(0.2)

                    # Dial a bounded sample while the host is still running.
                    # Host.connect authenticates the remote PeerID; it does not
                    # grant capabilities or exchange application data.
                    for peer_id, record in discovered.items():
                        advertised_addrs = record.get("multiaddrs", [])
                        supported = set(multi_transport_candidate_addresses(
                            advertised_addrs, peer_id=peer_id,
                        ))
                        for advertised in advertised_addrs:
                            family = classify_multiaddr_transport(advertised)
                            normalized = (
                                advertised if "/p2p/" in advertised
                                else advertised.rstrip("/") + "/p2p/" + peer_id
                            ) if isinstance(advertised, str) else ""
                            if normalized in supported:
                                continue
                            if len(dial_outcomes) < 256:
                                failure_class = (
                                    "invalid_multiaddr" if family in {"tcp", "quic", "websocket"}
                                    else "unsupported_transport"
                                )
                                dial_outcomes.append({"peer_id": peer_id, "multiaddr": advertised,
                                                      "phase": "transport_filter", "status": "not_attempted",
                                                      "failure_class": failure_class,
                                                      "transport": family})
                            if family not in {"tcp", "quic", "websocket"}:
                                unsupported_transports += 1

                    # Probe distinct identities first. For each selected peer,
                    # fall back across enabled transports before declaring failure.
                    candidates = select_multi_transport_probe_candidates(
                        list(discovered.values()), limit=32
                    )
                    semaphore = trio.Semaphore(8)
                    connection_probe_attempted = 0

                    async def probe_peer(peer_id: str, routes: list[str]) -> None:
                        nonlocal connection_failures, connection_probe_attempted
                        async with semaphore:
                            for candidate in routes:
                                connection_probe_attempted += 1
                                try:
                                    info = info_from_p2p_addr(Multiaddr(candidate))
                                    if info.peer_id.pretty() != peer_id:
                                        raise ValueError("MULTIADDR_PEER_ID_MISMATCH")
                                    host.get_peerstore().add_addrs(info.peer_id, info.addrs, 300)
                                    with trio.fail_after(min(5.0, CONNECT_TIMEOUT)):
                                        await host.connect(info)
                                    verified_connections.append({
                                        "peer_id": peer_id,
                                        "multiaddr": candidate,
                                        "verification": "LIBP2P_AUTHENTICATED_CONNECTION",
                                    })
                                    if federation_node is not None:
                                        try:
                                            from base64 import b64encode
                                            from omega.libp2p_federation import open_verified_stream
                                            local_consent = local_federation_consent_enabled()
                                            if local_consent:
                                                stream, attestation = await open_verified_stream(
                                                    host, info.peer_id, federation_node.key,
                                                    sorted(federation_node.served), consent=True,
                                                )
                                                try:
                                                    if attestation.get("libp2p_peer_id") != peer_id:
                                                        raise ValueError("P2P_TRANSPORT_IDENTITY_MISMATCH")
                                                    public_hex = attestation.get("public_key")
                                                    public_raw = bytes.fromhex(public_hex)
                                                    if len(public_raw) != 32:
                                                        raise ValueError("P2P_PUBLIC_KEY_INVALID")
                                                    remote_node_id = attestation.get("node_id")
                                                    lease_seconds = int(attestation.get("lease_seconds", 300))
                                                    if attestation.get("consent") is not True:
                                                        raise ValueError("P2P_REMOTE_CONSENT_MISSING")
                                                    federation_node.enroll(
                                                        {
                                                            "peer_id": remote_node_id,
                                                            "pubkey": b64encode(public_raw).decode("ascii"),
                                                            "capabilities": attestation.get("capabilities", []),
                                                            "lease_expires_at": time.time() + min(max(lease_seconds, 60), 86400),
                                                            "rate_limit_per_min": 30,
                                                        },
                                                        granted_capabilities=[],
                                                        audit_actor="federation-protocol:libp2p-consent",
                                                    )
                                                    federation_attestations.append({
                                                        "libp2p_peer_id": peer_id,
                                                        "node_id": remote_node_id,
                                                        "status": "ADMITTED_BASIC",
                                                        "granted_capabilities": [],
                                                        "protocol": "libp2p_federation_v1",
                                                    })
                                                finally:
                                                    try:
                                                        await stream.close()
                                                    except Exception:
                                                        pass
                                        except Exception as handshake_error:
                                            dial_outcomes.append({
                                                "peer_id": peer_id,
                                                "phase": "iao_federation_handshake",
                                                "status": "rejected",
                                                "failure_class": type(handshake_error).__name__,
                                            })
                                    dial_outcomes.append({"peer_id": peer_id, "multiaddr": candidate,
                                                          "phase": "candidate_dial", "status": "connected",
                                                          "failure_class": None,
                                                          "transport": classify_multiaddr_transport(candidate)})
                                    break
                                except Exception as exc:
                                    connection_failures += 1
                                    dial_outcomes.append({"peer_id": peer_id, "multiaddr": candidate,
                                                          **classify_dial_failure(exc, phase="candidate_dial"),
                                                          "transport": classify_multiaddr_transport(candidate)})
                    async with trio.open_nursery() as nursery:
                        for peer_id, routes in candidates:
                            nursery.start_soon(probe_peer, peer_id, routes)

        if nat_traversal is not None:
            # The RelayDiscovery background service starts before bootstrap
            # dials, so its initial scan may see zero peers. Re-scan now that
            # DHT candidates have been connected and authenticated.
            try:
                await nat_traversal.discover_relay_paths()
            except Exception as exc:
                nat_traversal.last_relay_discovery_error = (
                    str(type(exc).__name__) + ":" + str(exc)[:120]
                )
            try:
                live_connections = host.get_network().connections
                nat_servers = list(live_connections.keys()) if isinstance(live_connections, dict) else []
                await nat_traversal.check_reachability(nat_servers, max_servers=8)
            except Exception as exc:
                nat_traversal.last_check_error = str(type(exc).__name__) + ":" + str(exc)[:120]
            nat_traversal_report = {
                **nat_traversal.report(),
                "runtime_error": nat_traversal_error,
                "services_started": nat_services_started,
                "services_expected": len(nat_traversal.services),
            }

    transport_address_counts = summarize_transport_addresses(list(discovered.values()))
    non_tcp_transport_addresses = sum(
        count for family, count in transport_address_counts.items() if family != "tcp"
    )
    result = {
        "status": "DISCOVERY_COMPLETED" if connected else "BOOTSTRAP_UNAVAILABLE",
        "mode": "CLIENT",
        "connected_bootstrappers": bootstrap_connected,
        "persisted_peer_connections": persisted_connected,
        "bootstrap_attempted": bool(fallback_addresses),
        "bootstrap_mode": (
            "PEER_RECOVERY" if persisted_connected
            else "FIRST_CONTACT" if bootstrap_connected
            else "NO_PEER_PATH"
        ),
        "routing_peers_discovered": len(discovered),
        "connection_probe_attempted": connection_probe_attempted if connected else 0,
        "authenticated_connections": len(verified_connections) if connected else 0,
        "authenticated_unique_peers": len({
            item["peer_id"] for item in verified_connections
        }) if connected else 0,
        "federation_authenticated_peers": len(federation_attestations),
        "federation_admitted_peers": len(federation_attestations),
        "federation_attestations": federation_attestations,
        "connection_probe_failures": connection_failures if connected else 0,
        "unsupported_transport_addresses": unsupported_transports if connected else 0,
        "transport_address_counts": transport_address_counts,
        "non_tcp_transport_addresses": non_tcp_transport_addresses,
        "probe_transport_scope": "TCP_QUIC_WEBSOCKET",
        "nat_traversal": nat_traversal_report,
        "verified_connections": sorted(
            verified_connections, key=lambda item: (item["peer_id"], item["multiaddr"])
        ) if connected else [],
        "dial_outcomes": dial_outcomes[:256],
        "dial_failure_classes": _dial_failure_counts(dial_outcomes),
        "peers": list(discovered.values()),
        "enrollment_performed": False,
        "capabilities_granted": [],
        "remote_code_executed": False,
    }
    result["persisted_new_peers"] = persist_discovered_peers(
        result["peers"], state_dir=state
    )
    return result


def persist_discovered_peers(peers: Any, *, state_dir: str | Path | None = None) -> int:
    """Persist unverified DHT peers separately from HTTP federation candidates."""
    state = Path(state_dir) if state_dir is not None else _state_dir()
    state.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(state, 0o700)
    except OSError:
        pass
    path = state / "peers.json"
    if path.is_symlink():
        raise RuntimeError("P2P_REGISTRY_SYMLINK_REFUSED")
    data = {"schema": 1, "peers": {}}
    if path.exists():
        if not path.is_file():
            raise RuntimeError("P2P_REGISTRY_PATH_REFUSED")
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if (not isinstance(loaded, dict) or loaded.get("schema") != 1
                    or not isinstance(loaded.get("peers"), dict)
                    or len(loaded["peers"]) > peer_capacity() * 4):
                raise ValueError("INVALID_SCHEMA")
            data = loaded
        except Exception as exc:
            raise RuntimeError("P2P_REGISTRY_INVALID_FAIL_CLOSED") from exc
    records = data["peers"]
    added = 0
    now = datetime.now(timezone.utc).isoformat()
    if not isinstance(peers, (list, tuple)):
        return 0
    for item in peers[:peer_capacity()]:
        if not isinstance(item, dict):
            continue
        peer_id, addrs = item.get("peer_id"), item.get("multiaddrs")
        if (not isinstance(peer_id, str) or not 20 <= len(peer_id) <= 120
                or not isinstance(addrs, list) or not addrs or len(addrs) > 16
                or any(not isinstance(addr, str) or not addr.startswith("/")
                       or len(addr) > 512 or not all(32 < ord(c) < 127 for c in addr)
                       for addr in addrs)):
            continue
        previous = records.get(peer_id, {})
        records[peer_id] = {
            "peer_id": peer_id, "multiaddrs": sorted(set(addrs)),
            "source": "libp2p_kad_dht", "status": "DISCOVERED_UNVERIFIED",
            "granted_capabilities": [],
            "first_seen": previous.get("first_seen", now), "last_seen": now,
        }
        if not previous:
            added += 1
    ordered = sorted(records.values(), key=lambda x: x.get("last_seen", ""), reverse=True)[:peer_capacity()]
    payload = {"schema": 1, "peers": {x["peer_id"]: x for x in ordered}}
    fd, temporary = tempfile.mkstemp(prefix=".peers-", dir=str(state))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(payload, stream, sort_keys=True, separators=(",", ":"))
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return added


async def connect_discovered_peers(
    host: Any,
    peers: Any,
    *,
    info_from_p2p_addr,
    multiaddr_factory,
    address_validator,
    limit: int,
    cursor: int = 0,
    timeout: float = CONNECT_TIMEOUT,
    local_peer_id: str | None = None,
) -> dict[str, Any]:
    """Maintain bounded outbound transport connections to rotating public DHT peers.

    A successful transport dial is connectivity only: it never authenticates an
    IAOGPT application identity, admits a federation member, or grants a capability.
    Those transitions remain in the signed bilateral admission protocol.
    """
    import trio

    if (isinstance(limit, bool) or not isinstance(limit, int) or limit < 0
            or isinstance(cursor, bool) or not isinstance(cursor, int)
            or not isinstance(timeout, (int, float)) or timeout <= 0):
        raise ValueError("P2P_CONNECTION_CYCLE_BOUNDS_INVALID")
    if not isinstance(peers, (list, tuple)) or not peers or limit == 0:
        return {
            "attempted": 0, "connected": 0, "failed": 0,
            "peer_ids": [], "next_cursor": 0,
        }

    start = cursor % len(peers)
    count = min(limit, len(peers))
    batch = list(peers[start:]) + list(peers[:start])
    batch = batch[:count]
    attempted = 0
    failed = 0
    connected: list[str] = []
    for record in batch:
        if not isinstance(record, dict):
            continue
        peer_id = record.get("peer_id")
        addresses = record.get("multiaddrs")
        if (not isinstance(peer_id, str) or not peer_id
                or peer_id == local_peer_id
                or not isinstance(addresses, list)):
            continue
        for address in addresses[:16]:
            if not address_validator(address, expected_peer_id=peer_id):
                continue
            attempted += 1
            try:
                info = info_from_p2p_addr(multiaddr_factory(address))
                if str(info.peer_id) != peer_id:
                    failed += 1
                    continue
                host.get_peerstore().add_addrs(info.peer_id, info.addrs, 3600)
                with trio.fail_after(float(timeout)):
                    await host.connect(info)
                connected.append(peer_id)
                break
            except Exception:
                failed += 1
    return {
        "attempted": attempted,
        "connected": len(connected),
        "failed": failed,
        "peer_ids": connected,
        "next_cursor": (start + count) % len(peers),
    }


def discover_sync(
    bootstrap_addrs: Any = None, *, timeout: float = DISCOVERY_TIMEOUT,
    federation_node: Any | None = None,
    enable_nat_traversal: bool = False,
) -> dict[str, Any]:
    """Synchronous entry point for the autonomous coordinator."""
    import trio

    async def _run_discovery() -> dict[str, Any]:
        return await discover_peers(
            bootstrap_addrs, timeout=timeout, federation_node=federation_node,
            enable_nat_traversal=enable_nat_traversal,
        )

    return trio.run(_run_discovery)


def load_persisted_peers(*, state_dir: str | Path | None = None) -> list[dict[str, Any]]:
    """Load bounded, previously discovered peer addresses for bootstrap-free recovery."""
    state = Path(state_dir) if state_dir is not None else _state_dir()
    path = state / "peers.json"
    if path.is_symlink() or not path.is_file():
        return []
    try:
        if path.stat().st_size > 1_000_000:
            return []
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if (not isinstance(document, dict) or document.get("schema") != 1
            or not isinstance(document.get("peers"), dict)):
        return []
    result = []
    for peer_id, item in list(document["peers"].items())[:peer_capacity()]:
        if (not isinstance(peer_id, str) or not 20 <= len(peer_id) <= 120
                or not isinstance(item, dict) or item.get("peer_id") != peer_id):
            continue
        addresses = item.get("multiaddrs")
        if not isinstance(addresses, list):
            continue
        clean = [
            address for address in addresses[:16]
            if isinstance(address, str) and address.startswith("/")
            and len(address) <= 512 and all(32 < ord(char) < 127 for char in address)
            and "/p2p/" in address
        ]
        if clean:
            result.append({"peer_id": peer_id, "multiaddrs": sorted(set(clean))})
    return result
