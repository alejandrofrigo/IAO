from omega.server import start_autonomous_core


def test_runtime_delegates_to_autonomous_kernel(monkeypatch, tmp_path):
    from omega import autonomous_kernel

    calls = []
    expected = (object(), ["interrupted-task"], str(tmp_path / "shared-core"))

    def fake_start(state_dir, *, service=None):
        calls.append((state_dir, service))
        return expected

    monkeypatch.setattr(autonomous_kernel, "start_autonomous_kernel", fake_start)
    result = start_autonomous_core(tmp_path / "runtime")

    assert result == expected
    assert calls == [(tmp_path / "runtime", None)]


def test_runtime_can_disable_autonomous_core(monkeypatch, tmp_path):
    monkeypatch.setenv("IAO_AUTONOMOUS_CORE_ENABLED", "false")
    core, recovered, state_dir = start_autonomous_core(tmp_path)

    assert core is None
    assert recovered == []
    assert state_dir is None
