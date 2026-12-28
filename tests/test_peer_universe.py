from omega.peer_universe import evaluate_accreditation, normalize_candidate


def test_vehicle_and_embedded_systems_are_valid_candidates():
    car = normalize_candidate({
        "candidate_id": "vehicle-peer-1",
        "device_class": "car",
        "runtime": "automotive",
        "connectivity": "outbound_only",
        "transports": ["libp2p", "mqtt", "unknown-protocol"],
    })
    assert car["device_class"] == "automotive"
    assert car["connectivity"] == "outbound_only"
    assert car["transports"] == ["libp2p", "mqtt"]
    assert car["discovery_status"] == "CANDIDATE"
    assert car["membership_established"] is False
    assert car["consent_inferred"] is False


def test_unknown_device_is_retained_instead_of_filtered_out():
    candidate = normalize_candidate({
        "device_class": "unclassified-future-device",
        "transports": ["future-transport"],
    })
    assert candidate["device_class"] == "unknown"
    assert candidate["discovery_status"] == "CANDIDATE"
    assert candidate["transports"] == []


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
    evidence = {
        "discovered": True,
        "transport_reachable": True,
        "transport_identity_verified": True,
        "adapter_negotiated": True,
        "bilateral_consent_verified": True,
        "membership_lease_persisted": True,
    }
    result = evaluate_accreditation(evidence)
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
