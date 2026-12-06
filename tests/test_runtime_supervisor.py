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


def test_worker_is_blocked_when_state_directory_is_not_writable(monkeypatch, tmp_path):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("OMEGA_TOKEN_KEY", "t" * 32)
    monkeypatch.setenv("AUDIT_HMAC_KEY", "a" * 32)
    state = tmp_path / "state-file"
    state.write_text("not a directory", encoding="utf-8")
    monkeypatch.setenv("IAO_STATE_DIR", str(state))
    monkeypatch.setenv("OMEGA_STATE_DIR", str(state))
    assert runtime_supervisor._worker_configuration_valid() == (
        False, "STATE_DIR_NOT_DIRECTORY"
    )


def test_supervisor_logs_redact_sensitive_fields(capsys):
    runtime_supervisor._log("TEST", api_key="super-secret", note="line\\nvalue")
    output = capsys.readouterr().out
    assert "super-secret" not in output
    assert "api_key=<redacted>" in output
    assert "line value" in output
