from __future__ import annotations

from types import SimpleNamespace

from apps.api import main as api


class FakeKernel:
    def __init__(self):
        self.stopped = False

    def status(self):
        return {"state": "ACTIVE", "watchdog_running": True}

    def stop(self, timeout=10):
        self.stopped = True
        return True


class FakeStore:
    def __init__(self):
        self.events = []

    def audit(self, *args, **kwargs):
        self.events.append((args, kwargs))


def test_fastapi_service_activates_kernel_once(monkeypatch, tmp_path):
    kernel = FakeKernel()
    store = FakeStore()
    service = SimpleNamespace(store=store)
    calls = []

    def start(state_dir, *, service):
        calls.append((state_dir, service))
        return kernel, ["interrupted-task"], str(state_dir)

    monkeypatch.setenv("IAO_AUTONOMOUS_CORE_ENABLED", "true")
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path))
    monkeypatch.setattr(api, "_autonomous_kernel", None)
    monkeypatch.setattr(api, "start_autonomous_core", getattr(api, "start_autonomous_core", None), raising=False)
    import omega.autonomous_kernel
    monkeypatch.setattr(omega.autonomous_kernel, "start_autonomous_kernel", start)

    assert api._ensure_autonomous_kernel(service) is kernel
    assert api._ensure_autonomous_kernel(service) is kernel
    assert len(calls) == 1
    assert any(event[0][1] == "AUTONOMOUS_KERNEL_ACTIVATED" for event in store.events)
    api._autonomous_kernel = None


def test_fastapi_can_disable_kernel_explicitly(monkeypatch):
    monkeypatch.setenv("IAO_AUTONOMOUS_CORE_ENABLED", "false")
    monkeypatch.setattr(api, "_autonomous_kernel", None)
    service = SimpleNamespace(store=FakeStore())
    assert api._ensure_autonomous_kernel(service) is None
