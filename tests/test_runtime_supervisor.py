from __future__ import annotations

from omega import runtime_supervisor


def test_production_worker_requires_shared_state_and_durable_secrets(monkeypatch, tmp_path):
    state = tmp_path / "persistent" / "iao"
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("OMEGA_TOKEN_KEY", "t" * 32)
    monkeypatch.setenv("AUDIT_HMAC_KEY", "a" * 32)
    monkeypatch.setenv("IAO_STATE_DIR", str(state))
    monkeypatch.setenv("OMEGA_STATE_DIR", str(state))
    assert runtime_supervisor._worker_configuration_valid() == (True, "CONFIGURED")


def test_worker_is_blocked_when_api_and_worker_state_are_not_shared(monkeypatch, tmp_path):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("OMEGA_TOKEN_KEY", "t" * 32)
    monkeypatch.setenv("AUDIT_HMAC_KEY", "a" * 32)
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path / "api"))
    monkeypatch.setenv("OMEGA_STATE_DIR", str(tmp_path / "worker"))
    assert runtime_supervisor._worker_configuration_valid() == (
        False, "API_AND_WORKER_STATE_DIR_MISMATCH"
    )


def test_production_worker_requires_strong_authentication_keys(monkeypatch, tmp_path):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("OMEGA_TOKEN_KEY", "short")
    monkeypatch.setenv("AUDIT_HMAC_KEY", "a" * 32)
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("OMEGA_STATE_DIR", str(tmp_path / "state"))
    assert runtime_supervisor._worker_configuration_valid() == (
        False, "OMEGA_TOKEN_KEY_MISSING_OR_TOO_SHORT"
    )


def test_api_health_url_uses_local_port(monkeypatch):
    monkeypatch.setenv("PORT", "9182")
    monkeypatch.setenv("IAO_SUPERVISOR_HEALTH_HOST", "127.0.0.1")
    assert runtime_supervisor._api_url() == "http://127.0.0.1:9182/health/live"


def test_worker_restart_backoff_grows_and_is_bounded():
    assert [runtime_supervisor._next_restart_delay(n) for n in range(1, 6)] == [
        2.0, 4.0, 8.0, 16.0, 32.0,
    ]
    assert runtime_supervisor._next_restart_delay(20, maximum=10.0) == 10.0


def test_worker_restart_backoff_rejects_invalid_policy():
    import pytest

    with pytest.raises(ValueError, match="INVALID_RESTART_BACKOFF"):
        runtime_supervisor._next_restart_delay(0)
    with pytest.raises(ValueError, match="INVALID_RESTART_BACKOFF"):
        runtime_supervisor._next_restart_delay(1, base=4.0, maximum=2.0)


def test_supervisor_logs_redact_secrets_and_control_characters(capsys):
    runtime_supervisor._log(
        "TEST",
        api_token="private-token",
        reason="provider failed\\nAuthorization: Bearer hidden-value",
        status="healthy",
    )
    output = capsys.readouterr().out
    assert "private-token" not in output
    assert "hidden-value" not in output
    assert "[REDACTED]" in output
    assert "\\n" not in output
    assert "status=healthy" in output


def test_peer_gossip_restart_backoff_uses_bounded_shared_policy():
    delays = [runtime_supervisor._next_restart_delay(n, maximum=12.0) for n in range(1, 6)]
    assert delays == [2.0, 4.0, 8.0, 12.0, 12.0]
