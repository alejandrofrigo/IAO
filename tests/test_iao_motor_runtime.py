from pathlib import Path

from tools import iao_watchdog


ROOT = Path(__file__).resolve().parents[1]


def test_watchdog_observe_mode_does_not_attempt_local_recovery(monkeypatch):
    messages = []
    monkeypatch.setattr(iao_watchdog, "healthy", lambda: False)
    monkeypatch.setattr(iao_watchdog, "log", messages.append)

    assert iao_watchdog.observe_remote_once() is False
    assert messages == [
        "HEALTH=FAIL remote_api action=observe_only_no_local_restart"
    ]


def test_watchdog_observe_mode_reports_remote_health(monkeypatch):
    messages = []
    monkeypatch.setattr(iao_watchdog, "healthy", lambda: True)
    monkeypatch.setattr(iao_watchdog, "log", messages.append)

    assert iao_watchdog.observe_remote_once() is True
    assert messages == ["HEALTH=PASS remote_api=200 action=observe_only"]


def test_production_compose_runs_five_motors_with_persistent_state():
    compose = (ROOT / "compose.production.yaml").read_text(encoding="utf-8")
    assert 'command: ["python", "tools/iao_five_motor_supervisor.py", "start"]' in compose
    assert "IAO_NODE_NETWORK_CONFIG: /var/lib/iao/node-network/node-network.json" in compose
    assert "IAO_NODE_NETWORK_DATA: /var/lib/iao/node-network" in compose
    assert "IAO_WATCHDOG_MODE: observe" in compose
    assert "IAO_WATCHDOG_URL: http://127.0.0.1:8080/health/live" in compose
    assert "- iao-state:/var/lib/iao" in compose
    assert "- iao-motor-state:/app/.state" in compose
    assert "- iao-logs:/app/logs" in compose
    assert "IAOGPT_MOTOR_STATE_VOLUME" in compose
    assert "IAOGPT_LOGS_VOLUME" in compose
    assert "- iao-state:/app/.state" not in compose
    assert "- iao-state:/app/logs" not in compose
    assert "condition: service_healthy" in compose


def test_worker_image_contains_motor_entrypoints():
    dockerfile = (ROOT / "Dockerfile.worker").read_text(encoding="utf-8")
    assert "COPY tools ./tools" in dockerfile


def test_production_motor_container_restart_policy_is_bounded():
    import re

    compose = (ROOT / "compose.production.yaml").read_text(encoding="utf-8")
    match = re.search(r"(?ms)^  motors:\\r?\\n(.*?)(?=^  worker:)", compose)
    assert match is not None
    motor_block = match.group(1)
    assert 'restart: "on-failure:3"' in motor_block
    assert "restart: unless-stopped" not in motor_block
