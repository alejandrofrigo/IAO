from omega.federation_growth_controller import FederationGrowthController


def test_zero_growth_expands_discovery_across_restart(tmp_path):
    database = tmp_path / "growth.sqlite3"
    controller = FederationGrowthController(database)

    first = controller.plan(20)
    assert first["candidate_scan_limit"] == 20
    result = controller.record_cycle(
        "cycle-1", new_members_admitted=0, peer_capacity=20,
    )
    assert result["status"] == "NO_GROWTH_EXPAND_NEXT_CYCLE_DISCOVERY"
    restarted = FederationGrowthController(database)
    plan = restarted.plan(20)
    assert plan["zero_growth_streak"] == 1
    assert plan["discovery_multiplier"] == 2
    assert plan["candidate_scan_limit"] == 40


def test_positive_growth_resets_zero_growth_streak_and_multiplier(tmp_path):
    controller = FederationGrowthController(tmp_path / "growth.sqlite3")
    controller.record_cycle("cycle-1", new_members_admitted=0, peer_capacity=10)
    controller.record_cycle("cycle-2", new_members_admitted=0, peer_capacity=10)

    result = controller.record_cycle(
        "cycle-3", new_members_admitted=1, peer_capacity=10,
    )
    assert result["status"] == "GROWTH_CONFIRMED_RESET_DISCOVERY_EXPANSION"
    state = controller.status()
    assert state["zero_growth_streak"] == 0
    assert state["discovery_multiplier"] == 1
    assert state["last_new_members"] == 1


def test_discovery_expansion_is_bounded_and_does_not_raise_handshake_budget(tmp_path):
    controller = FederationGrowthController(tmp_path / "growth.sqlite3")
    for index in range(10):
        controller.record_cycle(
            f"cycle-{index}", new_members_admitted=0, peer_capacity=1000,
        )
    plan = controller.plan(1000)
    assert plan["candidate_scan_limit"] == 256
    assert plan["connection_and_handshake_budget_unchanged"] is True
    assert plan["membership_requires_bilateral_consent"] is True
    assert plan["remote_code_execution"] is False


def test_zero_capacity_never_creates_discovery_work(tmp_path):
    controller = FederationGrowthController(tmp_path / "growth.sqlite3")
    controller.record_cycle("cycle-1", new_members_admitted=0, peer_capacity=0)
    assert controller.plan(0)["candidate_scan_limit"] == 0


def test_discovery_scan_cursor_rotates_and_survives_restart(tmp_path):
    database = tmp_path / "growth.sqlite3"
    controller = FederationGrowthController(database)
    candidates = [f"peer-{index}" for index in range(8)]

    first = controller.select_peer_ids(candidates, 3)
    assert first["peer_ids"] == ["peer-0", "peer-1", "peer-2"]
    assert first["cursor_after"] == 3

    restarted = FederationGrowthController(database)
    second = restarted.select_peer_ids(candidates, 3)
    assert second["peer_ids"] == ["peer-3", "peer-4", "peer-5"]
    assert second["cursor_before"] == 3
    third = restarted.select_peer_ids(candidates, 3)
    assert third["peer_ids"] == ["peer-6", "peer-7", "peer-0"]


def test_zero_limit_does_not_advance_discovery_cursor(tmp_path):
    controller = FederationGrowthController(tmp_path / "growth.sqlite3")
    candidates = ["peer-a", "peer-b", "peer-c"]
    controller.select_peer_ids(candidates, 2)
    before = controller.status()["discovery_cursor"]

    result = controller.select_peer_ids(candidates, 0)
    assert result["peer_ids"] == []
    assert controller.status()["discovery_cursor"] == before
