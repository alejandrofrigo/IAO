from __future__ import annotations

from pathlib import Path

import tools.iao_peer_runtime as peer_runtime


def test_preflight_reports_ready_only_after_local_prerequisites(monkeypatch, tmp_path):
    monkeypatch.setattr(peer_runtime, "_module_available", lambda _name: True)
    monkeypatch.setattr(peer_runtime, "_port_available", lambda *_args: True)
    monkeypatch.setattr(peer_runtime.sys, "version_info", (3, 12, 0))
    report = peer_runtime.preflight(tmp_path / "peer-state", 4001)
    assert report["status"] == "READY_TO_START"
    assert report["checks"]["state_write_read"] is True
    assert report["public_reachability"] == "NOT_VERIFIED"
    assert report["federation_membership"] == "NOT_ESTABLISHED"
    assert report["central_coordinator_required"] is False


def test_preflight_blocks_missing_dependencies_and_busy_port(monkeypatch, tmp_path):
    monkeypatch.setattr(peer_runtime, "_module_available", lambda name: name != "libp2p")
    monkeypatch.setattr(peer_runtime, "_port_available", lambda *_args: False)
    monkeypatch.setattr(peer_runtime.sys, "version_info", (3, 12, 0))
    report = peer_runtime.preflight(tmp_path / "peer-state", 4001)
    assert report["status"] == "BLOCKED_LOCAL_PREREQUISITES"
    assert report["checks"]["dependencies"]["libp2p"] is False
    assert report["checks"]["listen_port_available"] is False


def test_preflight_rejects_symlink_state_directory(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "state-link"
    link.symlink_to(target, target_is_directory=True)
    report = peer_runtime.preflight(link, 4001)
    assert report["status"] == "BLOCKED_LOCAL_PREREQUISITES"
    assert report["checks"]["state_directory"] is False
    assert report["checks"]["state_error"] == "STATE_DIRECTORY_MUST_NOT_BE_SYMLINK"


def test_invalid_port_never_reports_ready(monkeypatch, tmp_path):
    monkeypatch.setattr(peer_runtime, "_module_available", lambda _name: True)
    monkeypatch.setattr(peer_runtime.sys, "version_info", (3, 12, 0))
    report = peer_runtime.preflight(tmp_path / "peer-state", 70000)
    assert report["status"] == "BLOCKED_LOCAL_PREREQUISITES"
    assert report["checks"]["port_error"] == "LISTEN_PORT_INVALID"

def test_preflight_requires_tcp_quic_and_websocket_listeners(monkeypatch, tmp_path):
    monkeypatch.setattr(peer_runtime, "_module_available", lambda _name: True)
    monkeypatch.setattr(peer_runtime, "_port_available", lambda port, *_args: port != 4002)
    monkeypatch.setattr(peer_runtime.sys, "version_info", (3, 12, 0))
    report = peer_runtime.preflight(tmp_path / "peer-state", 4001, 4002)
    assert report["status"] == "BLOCKED_LOCAL_PREREQUISITES"
    assert report["checks"]["listen_port_available"] is True
    assert report["checks"]["quic_udp_port_available"] is True
    assert report["checks"]["websocket_port_available"] is False


def test_preflight_rejects_conflicting_websocket_port(monkeypatch, tmp_path):
    monkeypatch.setattr(peer_runtime, "_module_available", lambda _name: True)
    monkeypatch.setattr(peer_runtime, "_port_available", lambda *_args: True)
    monkeypatch.setattr(peer_runtime.sys, "version_info", (3, 12, 0))
    report = peer_runtime.preflight(tmp_path / "peer-state", 4001, 4001)
    assert report["status"] == "BLOCKED_LOCAL_PREREQUISITES"
    assert report["checks"]["websocket_port_error"] == "WEBSOCKET_LISTEN_PORT_INVALID"


def test_genesis_solo_initializes_offline_with_zero_peers_and_reuses_peer_identity(tmp_path):
    first = peer_runtime.initialize_local_genesis(tmp_path / "peer-state")
    second = peer_runtime.initialize_local_genesis(tmp_path / "peer-state")
    assert first == second
    assert first["body"]["peer_count"] == 0
    assert first["body"]["bootstrap_required"] is False
    assert (tmp_path / "peer-state" / "genesis.json").is_file()
    assert (tmp_path / "peer-state" / "federation-node-ed25519.key").is_file()


def test_genesis_solo_cli_is_an_offline_mode():
    import inspect
    source = inspect.getsource(peer_runtime.main)
    assert '"--genesis-only"' in source
    assert "initialize_local_genesis(args.state_dir)" in source
    assert '"network_started": False' in source
