from __future__ import annotations

from pathlib import Path

import tools.iao_peer_runtime as peer_runtime


def test_preflight_reports_ready_only_after_local_prerequisites(monkeypatch, tmp_path):
    monkeypatch.setattr(peer_runtime, "_module_available", lambda _name: True)
    monkeypatch.setattr(peer_runtime, "_port_available", lambda _port: True)
    monkeypatch.setattr(peer_runtime.sys, "version_info", (3, 12, 0))
    report = peer_runtime.preflight(tmp_path / "peer-state", 4001)
    assert report["status"] == "READY_TO_START"
    assert report["checks"]["state_write_read"] is True
    assert report["public_reachability"] == "NOT_VERIFIED"
    assert report["federation_membership"] == "NOT_ESTABLISHED"
    assert report["central_coordinator_required"] is False


def test_preflight_blocks_missing_dependencies_and_busy_port(monkeypatch, tmp_path):
    monkeypatch.setattr(peer_runtime, "_module_available", lambda name: name != "libp2p")
    monkeypatch.setattr(peer_runtime, "_port_available", lambda _port: False)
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
