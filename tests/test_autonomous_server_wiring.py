from omega.server import start_autonomous_core


def test_runtime_starts_autonomous_core_on_supervisor_state(monkeypatch, tmp_path):
    from omega import autonomous_core

    calls = []

    class FakeCore:
        def __init__(self, state_dir):
            calls.append(("init", state_dir))

        def recover_interrupted_tasks(self):
            calls.append(("recover",))
            return ["interrupted-task"]

        def start_worker(self, interval):
            calls.append(("start", interval))

    monkeypatch.setattr(autonomous_core, "AutonomousCore", FakeCore)
    monkeypatch.setenv("IAO_AUTONOMOUS_CORE_STATE", str(tmp_path / "shared-core"))
    monkeypatch.setenv("IAO_AUTONOMOUS_CORE_INTERVAL", "12")
    monkeypatch.delenv("IAO_AUTONOMOUS_CORE_ENABLED", raising=False)

    core, recovered, state_dir = start_autonomous_core(tmp_path / "runtime")

    assert isinstance(core, FakeCore)
    assert recovered == ["interrupted-task"]
    assert state_dir == str(tmp_path / "shared-core")
    assert calls == [
        ("init", str(tmp_path / "shared-core")),
        ("recover",),
        ("start", 12.0),
    ]


def test_runtime_can_disable_autonomous_core(monkeypatch, tmp_path):
    monkeypatch.setenv("IAO_AUTONOMOUS_CORE_ENABLED", "false")
    core, recovered, state_dir = start_autonomous_core(tmp_path)

    assert core is None
    assert recovered == []
    assert state_dir is None
