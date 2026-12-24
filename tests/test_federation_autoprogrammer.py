from omega.federation_autoprogrammer import build_admission_autoprogramming_plan


def test_autoprogrammer_scales_candidate_batch_to_backlog_and_capacity():
    plan = build_admission_autoprogramming_plan(
        {"DISCOVERED_UNVERIFIED": 20, "RETRYABLE_FAILURE": 4},
        local_consent=True, handshake_capacity=12,
    )
    assert plan["action"] == "PROCESS_DUE_ADMISSION_CANDIDATES"
    assert plan["queue_pending"] == 24
    assert plan["batch_limit"] == 12
    assert plan["membership_policy"] == "BILATERAL_ED25519_ACCEPTANCE_REQUIRED"


def test_autoprogrammer_never_claims_or_admits_without_local_consent():
    plan = build_admission_autoprogramming_plan(
        {"DISCOVERED_UNVERIFIED": 30}, local_consent=False,
        handshake_capacity=16,
    )
    assert plan["action"] == "WAIT_FOR_LOCAL_OPERATOR_CONSENT"
    assert plan["batch_limit"] == 0
    assert plan["remote_code_execution"] is False


def test_autoprogrammer_discovers_when_queue_is_empty():
    plan = build_admission_autoprogramming_plan(
        {"PROTOCOL_VERIFIED": 0, "RETRYABLE_FAILURE": 0},
        local_consent=True, handshake_capacity=8,
    )
    assert plan["action"] == "DISCOVER_AND_QUEUE_NEW_CANDIDATES"
    assert plan["batch_limit"] == 0


def test_autoprogrammer_caps_work_at_live_resource_budget_and_hard_limit():
    plan = build_admission_autoprogramming_plan(
        {"DISCOVERED_UNVERIFIED": 1000}, local_consent=True,
        handshake_capacity=100,
    )
    assert plan["batch_limit"] == 32
    low = build_admission_autoprogramming_plan(
        {"DISCOVERED_UNVERIFIED": 1000}, local_consent=True,
        handshake_capacity=3,
    )
    assert low["batch_limit"] == 3
