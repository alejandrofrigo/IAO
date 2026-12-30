from pathlib import Path

import pytest

from omega.libp2p_discovery import build_multi_transport_listen_multiaddrs


def test_multi_transport_listener_profile_includes_tcp_quic_and_websocket():
    assert build_multi_transport_listen_multiaddrs(4001) == [
        "/ip4/0.0.0.0/tcp/4001",
        "/ip4/0.0.0.0/udp/4001/quic-v1",
        "/ip4/0.0.0.0/tcp/4002/ws",
    ]


def test_multi_transport_listener_profile_accepts_explicit_websocket_port():
    assert build_multi_transport_listen_multiaddrs(
        4010, websocket_port=4012,
    )[-1] == "/ip4/0.0.0.0/tcp/4012/ws"


@pytest.mark.parametrize(
    ("port", "websocket_port", "error"),
    [
        (1023, None, "P2P_LISTEN_PORT_INVALID"),
        (65536, None, "P2P_LISTEN_PORT_INVALID"),
        (4001, 4001, "P2P_WEBSOCKET_PORT_INVALID"),
        (4001, 65536, "P2P_WEBSOCKET_PORT_INVALID"),
        (4001, True, "P2P_WEBSOCKET_PORT_INVALID"),
    ],
)
def test_multi_transport_listener_profile_rejects_invalid_ports(
    port, websocket_port, error,
):
    with pytest.raises(ValueError, match=error):
        build_multi_transport_listen_multiaddrs(
            port, websocket_port=websocket_port,
        )


def test_discovery_and_persistent_daemon_enable_available_stable_transports():
    root = Path(__file__).resolve().parents[1]
    discovery = (root / "omega" / "libp2p_discovery.py").read_text(encoding="utf-8")
    daemon = (root / "tools" / "iao_libp2p_federation_node.py").read_text(encoding="utf-8")
    assert "enable_tcp=True, enable_quic=True, enable_websocket=True" in discovery
    assert "enable_quic=True" in daemon
    assert "build_multi_transport_listen_multiaddrs" in daemon
    assert "listen_addrs=listen_addrs" in daemon


def test_standalone_compose_exposes_tcp_quic_and_websocket_ports():
    root = Path(__file__).resolve().parents[1]
    compose = (root / "compose.peer-runtime.yaml").read_text(encoding="utf-8")
    assert ':4001:4001/tcp\"' in compose
    assert ':4001:4001/udp\"' in compose
    assert ':4002:4002/tcp\"' in compose


def test_tor_is_an_optional_profile_and_does_not_gate_the_peer_daemon():
    root = Path(__file__).resolve().parents[1]
    compose = (root / "compose.peer-runtime.yaml").read_text(encoding="utf-8")
    tor_service = compose.split("  peer-tor:\\n", 1)[1].split("\\n  p2p-node:", 1)[0]
    p2p_service = compose.split("  p2p-node:\\n", 1)[1].split("\\n  # Optional sidecar", 1)[0]
    assert 'profiles: ["tor"]' in tor_service
    assert "depends_on:" not in p2p_service or "peer-tor" not in p2p_service.split("depends_on:", 1)[1]


def test_github_discovery_is_disabled_in_the_default_network_profile():
    import json
    root = Path(__file__).resolve().parents[1]
    config = json.loads((root / "config" / "network-discovery.json").read_text(encoding="utf-8"))
    assert config["github"]["enabled"] is False
    assert config["libp2p"]["enabled"] is True
