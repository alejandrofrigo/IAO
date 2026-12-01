import time
from unittest.mock import patch

from apps.api import main as api_main
from omega.store import Store


class _FakeModel:
    provider = "guardian-test"

    def chat(self, _messages):
        raise AssertionError("patched worker must not call the model")


class _FakeService:
    def __init__(self, store):
        self.store = store
        self.model = _FakeModel()


class _CrashOnceWorker:
    calls = 0

    def __init__(self, queue, model, worker_id, lease_seconds, heartbeat_callback):
        self.heartbeat_callback = heartbeat_callback

    def run_once(self):
        type(self).calls += 1
        if type(self).calls == 1:
            raise SystemExit("simulated worker-thread crash")
        self.heartbeat_callback()
        return False


def test_cognitive_guardian_restarts_dead_child_within_budget(tmp_path):
    store = Store(tmp_path / "guardian.db", audit_key=b"x" * 32)
    _CrashOnceWorker.calls = 0
    api_main._stop_cognitive_worker(timeout=2)
    api_main._cognitive_worker_thread = None
    api_main._cognitive_worker_stop.clear()
    api_main._cognitive_worker_status = {
        "enabled": False, "running": False, "provider": "not_configured",
        "last_heartbeat_epoch": None,
    }
    try:
        with patch.dict("os.environ", {
            "IAO_COGNITIVE_WORKER_ENABLED": "true",
            "IAO_COGNITIVE_GUARDIAN_MAX_RESTARTS": "2",
            "IAO_COGNITIVE_GUARDIAN_WINDOW_SECONDS": "60",
            "IAO_COGNITIVE_POLL_SECONDS": "1",
        }), patch("omega.cognitive_runtime.CognitiveWorker", _CrashOnceWorker):
            assert api_main._start_cognitive_worker(_FakeService(store)) is True
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                if (
                    api_main._cognitive_worker_status.get("restart_count", 0) >= 1
                    and api_main._cognitive_worker_status.get("worker_running")
                ):
                    break
                time.sleep(0.05)
            assert _CrashOnceWorker.calls >= 2
            health = api_main._cognitive_worker_health()
            assert health["guardian_running"] is True
            assert health["worker_running"] is True
            assert health["restart_count"] >= 1
            assert api_main._stop_cognitive_worker(timeout=3) is True
    finally:
        api_main._stop_cognitive_worker(timeout=3)
        api_main._cognitive_worker_thread = None
        store.close()
