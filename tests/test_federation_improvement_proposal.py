from __future__ import annotations
import pytest
from scripts.build_federation_improvement_proposal import build_proposal, render_markdown


def evidence(**metrics):
    return {
        "schema": "iaogpt.federation-evidence-inbox.v1",
        "source": {"run_id": "123", "commit_sha": "abc", "conclusion": "success"},
        "observation": {"routing_peers_discovered": 0, "persisted_new_peers": 0,
            "connected_bootstrappers": 0, "connection_probe_attempted": 0,
            "authenticated_connections": 0, "connection_probe_failures": 0,
            "unsupported_transport_addresses": 0, **metrics},
        "federation_admission": {"replication_receipts_verified": False},
    }


def test_zero_peer_observation_produces_discovery_and_replication_actions():
    proposal = build_proposal(evidence())
    keys = {item["key"] for item in proposal["proposals"]}
    assert "public-discovery-zero-peers" in keys
    assert "independent-replication-receipts" in keys
    assert proposal["decision"] == "PROPOSAL_ONLY_REQUIRES_CODE_REVIEW_AND_CI"


def test_transport_failures_are_classified():
    proposal = build_proposal(evidence(routing_peers_discovered=3,
        connection_probe_attempted=3, connection_probe_failures=2,
        unsupported_transport_addresses=1))
    assert "transport-failure-classification" in {item["key"] for item in proposal["proposals"]}


def test_authenticated_transport_does_not_claim_consent_or_membership():
    proposal = build_proposal(evidence(routing_peers_discovered=2, authenticated_connections=1))
    assert "consent-gated-federation" in {item["key"] for item in proposal["proposals"]}
    assert proposal["safety_boundary"]["peer_enrollment_performed"] is False
    assert proposal["safety_boundary"]["capabilities_granted"] is False


def test_fingerprint_is_deterministic():
    assert build_proposal(evidence(routing_peers_discovered=1))["fingerprint"] == build_proposal(
        evidence(routing_peers_discovered=1))["fingerprint"]


def test_invalid_metrics_fail_closed():
    with pytest.raises(ValueError, match="INVALID_METRIC"):
        build_proposal(evidence(routing_peers_discovered=-1))


def test_markdown_contains_review_boundary():
    markdown = render_markdown(build_proposal(evidence()))
    assert "PROPOSAL_ONLY_REQUIRES_CODE_REVIEW_AND_CI" in markdown
    assert "worldwide autonomy" in markdown.lower()
