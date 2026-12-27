from omega.peer_accreditation import evaluate_peer_accreditation


def test_discovery_is_credited_without_claiming_reachability_or_membership():
    result = evaluate_peer_accreditation({"discovered": True})
    assert result["level"] == "DISCOVERED"
    assert result["member"] is False
    assert result["granted_capabilities"] == []
    assert result["next_requirements"] == ["reachable"]


def test_authenticated_external_peer_gets_transport_level_even_without_iao_protocol():
    result = evaluate_peer_accreditation({
        "discovered": True,
        "reachable": True,
        "transport_authenticated": True,
        "identity_key_binding_verified": True,
        "protocol_negotiated": False,
    })
    assert result["level"] == "TRANSPORT_AUTHENTICATED"
    assert result["member"] is False
    assert result["granted_capabilities"] == []


def test_unknown_or_incompatible_protocol_does_not_block_basic_when_adapter_negotiates():
    result = evaluate_peer_accreditation({
        "discovered": True, "reachable": True,
        "transport_authenticated": True,
        "identity_key_binding_verified": True,
        "protocol_negotiated": True,
        "bilateral_consent_signed": True,
        "nonce_challenge_verified": True,
        "membership_lease_persisted": True,
    })
    assert result["level"] == "BASIC_MEMBER"
    assert result["member"] is True


def test_later_evidence_cannot_skip_bilateral_consent_or_membership():
    result = evaluate_peer_accreditation({
        "discovered": True, "reachable": True,
        "transport_authenticated": True,
        "identity_key_binding_verified": True,
        "protocol_negotiated": True,
        "signed_application_message_verified": True,
        "durable_replica_receipt_verified": True,
    })
    assert result["level"] == "PROTOCOL_NEGOTIATED"
    assert result["member"] is False


def test_capabilities_require_three_way_intersection_after_basic_membership():
    evidence = {
        "discovered": True, "reachable": True,
        "transport_authenticated": True,
        "identity_key_binding_verified": True,
        "protocol_negotiated": True,
        "bilateral_consent_signed": True,
        "nonce_challenge_verified": True,
        "membership_lease_persisted": True,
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
