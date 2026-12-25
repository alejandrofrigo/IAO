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
    assert plan["action"] == "WAIT_FOR_LOCAL_ADMISSION_POLICY"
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


def test_autoprogrammer_selects_protocol_compatibility_recovery_without_code_execution():
    plan = build_admission_autoprogramming_plan(
        {"DISCOVERED_UNVERIFIED": 10, "FAILURE_PROTOCOL": 7,
         "FAILURE_TRANSPORT": 2},
        local_consent=True, handshake_capacity=12,
    )
    assert plan["recovery_focus"] == "USE_BASIC_PROTOCOL_FALLBACK_AND_RETRY"
    assert plan["dominant_failure"] == "PROTOCOL"
    assert plan["remote_code_execution"] is False


def test_autoprogrammer_reduces_pressure_when_transport_failures_dominate():
    plan = build_admission_autoprogramming_plan(
        {"RETRYABLE_FAILURE": 20, "FAILURE_TRANSPORT": 8,
         "FAILURE_PROTOCOL": 1},
        local_consent=True, handshake_capacity=12,
    )
    assert plan["recovery_focus"] == "REFRESH_DIALABLE_ADDRESSES_AND_RETRY"
    assert plan["batch_limit"] == 6


def test_autoprogrammer_never_bypasses_remote_consent_failures():
    plan = build_admission_autoprogramming_plan(
        {"RETRYABLE_FAILURE": 4, "FAILURE_CONSENT": 4},
        local_consent=True, handshake_capacity=8,
    )
    assert plan["recovery_focus"] == "HONOR_REMOTE_CONSENT_AND_BACKOFF"
    assert plan["remote_code_execution"] is False

def test_autoprogrammer_never_exceeds_zero_handshake_capacity():
    plan = build_admission_autoprogramming_plan(
        {"RETRYABLE_FAILURE": 20, "FAILURE_TRANSPORT": 8},
        local_consent=True, handshake_capacity=0,
    )
    assert plan["batch_limit"] == 0


def test_autonomous_basic_policy_can_schedule_admission_without_privileged_consent():
    # BASIC_AUTO_ADMIT is passed as local_consent by the live node; no
    # privileged operator capability approval is required for message membership.
    plan = build_admission_autoprogramming_plan(
        {"DISCOVERED_UNVERIFIED": 9}, local_consent=True, handshake_capacity=8,
    )
    assert plan["action"] == "PROCESS_DUE_ADMISSION_CANDIDATES"
    assert plan["batch_limit"] == 4
    assert plan["membership_policy"] == "BILATERAL_ED25519_ACCEPTANCE_REQUIRED"
