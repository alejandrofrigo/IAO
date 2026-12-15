from __future__ import annotations

from omega.internet_pulse import InternetPulse


def test_any_independent_route_keeps_pulse_online() -> None:
    results = {("resolver-a", 443): False, ("resolver-b", 443): True}
    pulse = InternetPulse(
        targets=results,
        probe=lambda host, port, timeout: results[(host, port)],
    )
    snapshot = pulse.tick()
    assert snapshot.state == "ONLINE"
    assert snapshot.successful_targets == 1
    assert snapshot.total_targets == 2
    assert snapshot.sequence == 1


def test_no_reachable_route_reports_offline_not_fake_online() -> None:
    pulse = InternetPulse(
        targets=[("resolver-a", 443), ("resolver-b", 443)],
        probe=lambda host, port, timeout: False,
    )
    first = pulse.tick()
    second = pulse.tick()
    assert first.state == "OFFLINE"
    assert second.state == "OFFLINE"
    assert second.consecutive_failures == 2


def test_recovers_when_any_route_returns() -> None:
    available = False
    def probe(host: str, port: int, timeout: float) -> bool:
        return available
    pulse = InternetPulse(targets=[("probe", 443)], probe=probe)
    assert pulse.tick().state == "OFFLINE"
    available = True
    recovered = pulse.tick()
    assert recovered.state == "ONLINE"
    assert recovered.consecutive_failures == 0


def test_snapshot_is_read_only_copy_and_sequence_advances() -> None:
    pulse = InternetPulse(targets=[("probe", 443)], probe=lambda *_: True)
    pulse.tick()
    view = pulse.snapshot()
    view["state"] = "OFFLINE"
    assert pulse.snapshot()["state"] == "ONLINE"
    assert pulse.tick().sequence == 2


def test_rejects_empty_targets_and_unsafe_intervals() -> None:
    import pytest
    with pytest.raises(ValueError):
        InternetPulse(targets=[])
    with pytest.raises(ValueError):
        InternetPulse(interval_seconds=0.1)
