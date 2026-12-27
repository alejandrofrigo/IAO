from omega.peer_accreditation import evaluate_peer_accreditation


def _authenticated():
    return {
        "discovered": True,
        "reachable": True,
        "transport_authenticated": True,
        "identity_key_binding_verified": True,
    }


def _basic():
    return {
        **_authenticated(),
        "bilateral_consent_signed": True,
        "nonce_challenge_verified": True,
        "membership_lease_persisted": True,
    }


def test_discovery_is_credited_without_claiming_reachability_or_membership():
    result = evaluate_peer_accreditation({"discovered": True})
    assert result["level"] == "DISCOVERED"
    assert result["member"] is False
    assert result["granted_capabilities"] == []
    assert result["next_requirements"] == ["reachable"]


def test_authenticated_external_peer_gets_transport_level_without_iao_protocol():
    result = evaluate_peer_accreditation({
        **_authenticated(),
        "protocol_negotiated": False,
    })
    assert result["level"] == "TRANSPORT_AUTHENTICATED"
    assert result["member"] is False
    assert result["granted_capabilities"] == []
    assert result["protocol_negotiation_required_for_basic_membership"] is False


def test_bilateral_admission_reaches_basic_without_optional_protocol_negotiation():
    result = evaluate_peer_accreditation(_basic())
    assert result["level"] == "BASIC_MEMBER"
    assert result["member"] is True
    assert result["protocol_negotiated"] is False


def test_protocol_negotiation_is_reported_as_an_independent_facet():
    result = evaluate_peer_accreditation({
        **_basic(),
        "protocol_negotiated": True,
    })
    assert result["level"] == "BASIC_MEMBER"
    assert result["protocol_negotiated"] is True


def test_later_evidence_cannot_skip_bilateral_consent_or_membership():
    result = evaluate_peer_accreditation({
        **_authenticated(),
        "signed_application_message_verified": True,
        "durable_replica_receipt_verified": True,
    })
    assert result["level"] == "TRANSPORT_AUTHENTICATED"
    assert result["member"] is False


def test_signed_message_can_advance_basic_member_without_optional_interop():
    result = evaluate_peer_accreditation({
        **_basic(),
        "signed_application_message_verified": True,
    })
    assert result["level"] == "SIGNED_MESSAGE_VERIFIED"
    assert result["member"] is True
    assert result["protocol_negotiated"] is False


def test_capabilities_require_three_way_intersection_after_basic_membership():
    evidence = {
        **_basic(),
        "remote_signed_capabilities": ["federation.message", "edge.shard.store"],
        "local_signed_capabilities": ["federation.message", "edge.shard.store"],
    }
    result = evaluate_peer_accreditation(
        evidence, locally_allowed_capabilities=["federation.message"],
    )
    assert result["level"] == "BASIC_MEMBER"
    assert result["granted_capabilities"] == ["federation.message"]


def test_invalid_verifier_evidence_is_rejected():
    import pytest

    with pytest.raises(ValueError, match="PEER_ACCREDITATION_FLAG_INVALID"):
        evaluate_peer_accreditation({"transport_authenticated": "yes"})
