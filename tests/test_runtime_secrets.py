from __future__ import annotations

import os

import pytest

from omega.runtime_secrets import RuntimeSecretError, ensure_runtime_secrets


def test_runtime_secrets_are_generated_once_and_survive_restart(tmp_path):
    env = {"APP_ENV": "production"}
    first = ensure_runtime_secrets(tmp_path / "state", env)
    token = env["OMEGA_TOKEN_KEY"]
    audit = env["AUDIT_HMAC_KEY"]

    assert first["state"] == "READY"
    assert len(token) >= 32
    assert len(audit) >= 32
    assert token != audit

    restarted_env = {"APP_ENV": "production"}
    second = ensure_runtime_secrets(tmp_path / "state", restarted_env)
    assert second["state"] == "READY"
    assert restarted_env["OMEGA_TOKEN_KEY"] == token
    assert restarted_env["AUDIT_HMAC_KEY"] == audit


def test_runtime_secrets_use_owner_only_permissions(tmp_path):
    env = {"APP_ENV": "production"}
    ensure_runtime_secrets(tmp_path / "state", env)
    secret_dir = tmp_path / "state" / "secrets"
    assert os.stat(secret_dir).st_mode & 0o777 == 0o700
    for name in ("omega-token.key", "audit-hmac.key"):
        assert os.stat(secret_dir / name).st_mode & 0o777 == 0o600


def test_configured_environment_secrets_are_not_written_to_disk(tmp_path):
    env = {
        "APP_ENV": "production",
        "OMEGA_TOKEN_KEY": "t" * 48,
        "AUDIT_HMAC_KEY": "a" * 48,
    }
    ensure_runtime_secrets(tmp_path / "state", env)
    assert not (tmp_path / "state" / "secrets" / "omega-token.key").exists()
    assert not (tmp_path / "state" / "secrets" / "audit-hmac.key").exists()


def test_short_configured_secret_fails_closed(tmp_path):
    env = {"APP_ENV": "production", "OMEGA_TOKEN_KEY": "short"}
    with pytest.raises(RuntimeSecretError, match="OMEGA_TOKEN_KEY_MISSING_OR_TOO_SHORT"):
        ensure_runtime_secrets(tmp_path / "state", env)


def test_symlinked_secret_is_rejected(tmp_path):
    state = tmp_path / "state"
    secret_dir = state / "secrets"
    secret_dir.mkdir(parents=True)
    target = tmp_path / "attacker-controlled.key"
    target.write_text("x" * 48)
    (secret_dir / "omega-token.key").symlink_to(target)
    env = {"APP_ENV": "production"}
    with pytest.raises(RuntimeSecretError, match="RUNTIME_SECRET_SYMLINK_REFUSED"):
        ensure_runtime_secrets(state, env)
