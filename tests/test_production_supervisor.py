from __future__ import annotations

from pathlib import Path

from omega.production_supervisor import _state_dir


def test_supervisor_uses_explicit_api_state_dir(monkeypatch, tmp_path):
    expected = tmp_path / "shared"
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("IAO_STATE_DIR", str(expected))
    monkeypatch.setenv("OMEGA_STATE_DIR", str(tmp_path / "legacy"))
    assert _state_dir() == expected


def test_supervisor_production_default_is_render_disk_mount(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("IAO_STATE_DIR", raising=False)
    monkeypatch.delenv("OMEGA_STATE_DIR", raising=False)
    assert _state_dir() == Path("/var/data/iao")


def test_supervisor_development_default_is_local_state(monkeypatch):
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.delenv("IAO_STATE_DIR", raising=False)
    monkeypatch.delenv("OMEGA_STATE_DIR", raising=False)
    assert _state_dir() == Path(".state")
