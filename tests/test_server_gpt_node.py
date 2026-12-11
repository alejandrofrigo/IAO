from __future__ import annotations

from pathlib import Path

from omega import server


def test_persistent_gpt_node_launcher_uses_api_state_and_daemon_thread(
    monkeypatch, tmp_path: Path,
):
    captured = {}

    class FakeThread:
        def __init__(self, *, target, name, daemon):
            captured.update(target=target, name=name, daemon=daemon)
            self.started = False

        def start(self):
            self.started = True

    monkeypatch.setattr(server.threading, "Thread", FakeThread)
    thread = server.start_persistent_gpt_node(tmp_path)

    assert thread.started is True
    assert captured["name"] == "iaogpt-libp2p-gpt-node"
    assert captured["daemon"] is True
    assert callable(captured["target"])
    assert server.os.environ["IAO_STATE_DIR"] == str(tmp_path.resolve())
