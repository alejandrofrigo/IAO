from __future__ import annotations

import threading

from omega.self_evolution import SelfEvolutionEngine


class StopAfterWaits:
    """Deterministic stop event: let a fixed number of cycles run."""

    def __init__(self, waits: int) -> None:
        self.waits = waits
        self.completed = 0

    def is_set(self) -> bool:
        return self.completed >= self.waits

    def wait(self, _seconds: int) -> bool:
        self.completed += 1
        return self.is_set()


def test_perpetual_engine_retries_after_cycle_failure_without_stopping(tmp_path):
    observations = {"count": 0}

    def observe():
        observations["count"] += 1
        if observations["count"] == 1:
            raise RuntimeError("temporary observation failure")
        return {"runtime": "healthy", "cycle": observations["count"]}

    engine = SelfEvolutionEngine(
        tmp_path / "state",
        observer=observe,
        planner=lambda _state: [],
        handlers={"self_check": lambda _payload: {"ok": True}},
    )

    engine.run_forever(StopAfterWaits(3), interval_seconds=1)

    assert observations["count"] == 3
    events = engine.recent_events(20)
    assert any(
        item["action_kind"] == "cycle" and item["state"] == "FAILED"
        for item in events
    )
    assert sum(
        item["action_kind"] == "observation" and item["state"] == "OBSERVED"
        for item in events
    ) == 2


def test_perpetual_engine_resumes_from_durable_history_after_restart(tmp_path):
    state_dir = tmp_path / "state"
    first = SelfEvolutionEngine(
        state_dir,
        observer=lambda: {"generation": 1},
        planner=lambda _state: [],
        handlers={"self_check": lambda _payload: {"ok": True}},
    )
    first_cycle = first.run_cycle()

    restarted = SelfEvolutionEngine(
        state_dir,
        observer=lambda: {"generation": 2},
        planner=lambda _state: [],
        handlers={"self_check": lambda _payload: {"ok": True}},
    )
    second_cycle = restarted.run_cycle()

    assert first_cycle["cycle_id"] != second_cycle["cycle_id"]
    observations = [
        item for item in restarted.recent_events(20)
        if item["action_kind"] == "observation" and item["state"] == "OBSERVED"
    ]
    assert len(observations) == 2
