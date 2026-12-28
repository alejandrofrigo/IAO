from omega.peer_universe import evaluate_accreditation, normalize_candidate


def test_vehicle_can_be_candidate_without_native_iaogpt_runtime():
    car = normalize_candidate({
        "candidate_id": "vehicle-peer-1",
        "device_class": "car",
        "runtime": "automotive",
        "connectivity": "outbound_only",
        "transports": ["libp2p", "mqtt", "unknown-oem-bus"],
    })
    assert car["device_class"] == "automotive"
    assert car["connectivity"] == "outbound_only"
    assert car["transports"] == ["libp2p", "mqtt"]
    assert car["unknown_transports"] == ["unknown-oem-bus"]
    assert car["native_iaogpt_runtime_required_on_device"] is False
    assert car["integration_strategy"] == "ADAPT_TO_EXISTING_DEVICE_OR_AUTHORIZED_GATEWAY"
    assert car["membership_established"] is False
    assert car["consent_inferred"] is False


def test_unknown_future_device_and_protocol_are_preserved_as_candidates():
    candidate = normalize_candidate({
        "device_class": "unclassified-future-device",
        "transports": ["future-transport"],
    })
    assert candidate["device_class"] == "unknown"
    assert candidate["unknown_transports"] == ["future-transport"]
    assert candidate["discovery_status"] == "CANDIDATE"


def test_unknown_device_metadata_is_bounded_and_non_executable():
    candidate = normalize_candidate({
        "transports": ["x" * 200, "mqtt", "mqtt"],
    })
    assert len(candidate["unknown_transports"][0]) == 96
    assert candidate["transports"] == ["mqtt"]
    assert candidate["remote_code_execution"] is False
    assert candidate["adapter_must_be_locally_reviewed"] is True


def test_discovery_and_transport_authentication_do_not_create_membership():
    result = evaluate_accreditation({
        "discovered": True,
        "transport_reachable": True,
        "transport_identity_verified": True,
        "adapter_negotiated": True,
    })
    assert result["level"] == "PROTOCOL_NEGOTIATED"
    assert result["membership_established"] is False
    assert result["capabilities"] == []
    assert result["next_requirement"] == "bilateral_consent_verified"


def test_basic_membership_requires_bilateral_consent_and_persisted_lease():
    result = evaluate_accreditation({
        "discovered": True,
        "transport_reachable": True,
        "transport_identity_verified": True,
        "adapter_negotiated": True,
        "bilateral_consent_verified": True,
        "membership_lease_persisted": True,
    })
    assert result["level"] == "BASIC_MEMBER"
    assert result["membership_established"] is True
    assert result["capabilities"] == ["federation.message"]
    assert result["additional_capabilities_inferred"] is False


def test_later_evidence_cannot_skip_a_missing_stage():
    result = evaluate_accreditation({
        "discovered": True,
        "transport_reachable": True,
        "transport_identity_verified": True,
        "adapter_negotiated": True,
        "bilateral_consent_verified": True,
        "membership_lease_persisted": True,
        "signed_message_verified": True,
        "durable_replica_verified": True,
        "source_loss_recovery_verified": True,
    })
    assert result["level"] == "SOURCE_LOSS_RECOVERY_VERIFIED"


def test_device_without_consent_capability_is_still_passively_included():
    candidate = normalize_candidate({
        "candidate_id": "headless-sensor-17",
        "device_class": "iot",
        "can_issue_consent": False,
        "connectivity": "intermittent",
    })
    assert candidate["inventory_inclusion"] == "AUTOMATIC_PASSIVE_OBSERVATION"
    assert candidate["consent_capability"] == "DELEGATED_AUTHORITY_REQUIRED"
    assert candidate["consent_status"] == "NOT_ESTABLISHED"
    assert candidate["active_membership_eligible"] is False
    assert candidate["membership_established"] is False
    assert candidate["consent_inferred"] is False


def test_unknown_consent_capability_does_not_exclude_candidate():
    candidate = normalize_candidate({"device_class": "unknown"})
    assert candidate["inventory_inclusion"] == "AUTOMATIC_PASSIVE_OBSERVATION"
    assert candidate["consent_capability"] == "UNKNOWN"
    assert candidate["membership_established"] is False



def test_autonomous_ai_agent_can_be_classified_as_a_federation_peer_candidate():
    xandita = normalize_candidate({
        "candidate_id": "xandita-agent",
        "device_class": "ai-agent",
        "runtime": "native",
        "connectivity": "outbound_only",
        "transports": ["libp2p"],
    })
    assert xandita["device_class"] == "ai_agent"
    assert xandita["candidate_id"] == "xandita-agent"
    assert xandita["inventory_inclusion"] == "AUTOMATIC_PASSIVE_OBSERVATION"
    assert xandita["accreditation_level"] == "DISCOVERED_UNVERIFIED"
    assert xandita["membership_established"] is False
    assert xandita["consent_inferred"] is False
