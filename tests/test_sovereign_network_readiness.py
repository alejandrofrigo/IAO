from omega.sovereign_network_readiness import build_network_capability_contract


def test_discovery_candidates_are_not_promoted_to_authenticated_peers():
    report = build_network_capability_contract({
        "dht_peers_discovered": 145,
        "protocol_verified_peers": 0,
    })
    caps = report["capabilities"]
    assert caps["open_network_discovery"]["status"] == "OBSERVED"
    assert caps["authenticated_federation_peers"]["status"] == "NOT_PROVEN"
    assert report["worldwide_autonomy_proven"] is False


def test_each_runtime_capability_requires_its_own_evidence():
    report = build_network_capability_contract({
        "dht_peers_discovered": 12,
        "protocol_verified_peers": 2,
        "bilateral_admissions_completed_this_cycle": 1,
        "signed_application_receipts_verified_this_cycle": 1,
        "replication_jobs_completed_this_cycle": 1,
        "edge_replication_enabled": True,
        "local_consent_enabled": True,
        "recovered_shards_persisted_this_cycle": 1,
        "verified_source_loss_proofs": 2,
    })
    caps = report["capabilities"]
    assert caps["authenticated_federation_peers"]["status"] == "OBSERVED"
    assert caps["bilateral_opt_in_admission"]["status"] == "OBSERVED"
    assert caps["signed_application_exchange"]["status"] == "OBSERVED"
    assert caps["encrypted_persistent_replication"]["status"] == "OBSERVED"
    assert caps["independent_source_loss_recovery"]["status"] == "PROOF_INGESTED"
    assert caps["worldwide_decentralized_mesh"]["status"] == "NOT_PROVEN"
    assert report["worldwide_autonomy_proven"] is False


def test_missing_or_malformed_counters_fail_closed():
    report = build_network_capability_contract({
        "dht_peers_discovered": True,
        "protocol_verified_peers": "99",
        "signed_application_receipts_verified_this_cycle": -4,
        "replication_jobs_completed_this_cycle": 3,
        "edge_replication_enabled": True,
        "local_consent_enabled": False,
    })
    caps = report["capabilities"]
    assert caps["open_network_discovery"]["status"] == "NOT_OBSERVED"
    assert caps["authenticated_federation_peers"]["status"] == "NOT_PROVEN"
    assert caps["encrypted_persistent_replication"]["status"] == "NOT_PROVEN"
    assert report["worldwide_autonomy_proven"] is False


def test_third_party_resources_are_always_consent_gated():
    report = build_network_capability_contract({})
    assert report["third_party_resources_require_signed_revocable_consent"] is True
    assert report["central_authority_required"] is False
    assert report["cloudflare_required"] is False
