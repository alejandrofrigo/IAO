from omega.sovereign_six_blocks import (
    BLOCK_REQUIREMENTS,
    evaluate_six_blocks,
)


def envelope(**overrides):
    value = {
        "verified": True,
        "evidence_uri": "https://example.invalid/evidence/artifact",
        "sha256": "a" * 64,
        "observed_at": "2026-12-29T12:00:00Z",
        "verifier": "independent-test-verifier",
    }
    value.update(overrides)
    return value


def complete_report():
    return {
        "evidence": {
            block: {criterion: envelope() for criterion in criteria}
            for block, criteria in BLOCK_REQUIREMENTS.items()
        }
    }


def test_empty_report_does_not_accredit_any_block():
    result = evaluate_six_blocks({})
    assert result.status == "BLOCKED_OR_UNPROVEN"
    assert result.ready_blocks == ()
    assert len(result.incomplete_blocks) == 6


def test_all_six_blocks_require_traceable_evidence():
    result = evaluate_six_blocks(complete_report())
    assert result.status == "EVIDENCE_COMPLETE_PENDING_INDEPENDENT_AUDIT"
    assert len(result.ready_blocks) == 6


def test_discovery_or_ci_boolean_alone_is_not_evidence():
    report = complete_report()
    report["evidence"]["p2p_federation"]["independent_peers"] = True
    result = evaluate_six_blocks(report)
    assert "independent_peers" in result.rejected["p2p_federation"]
    assert "p2p_federation" in result.incomplete_blocks


def test_invalid_digest_and_timestamp_are_rejected():
    report = complete_report()
    report["evidence"]["storage_replication"]["durable_replica_receipts"] = envelope(
        sha256="not-a-digest"
    )
    report["evidence"]["storage_replication"]["source_loss_recovery"] = envelope(
        observed_at="not-a-time"
    )
    result = evaluate_six_blocks(report)
    assert set(result.rejected["storage_replication"]) == {
        "durable_replica_receipts",
        "source_loss_recovery",
    }


def test_unverified_evidence_never_counts_as_ready():
    report = complete_report()
    report["evidence"]["consensus_governance"]["signed_decisions"] = envelope(
        verified=False
    )
    result = evaluate_six_blocks(report)
    assert "signed_decisions" in result.rejected["consensus_governance"]
    assert "consensus_governance" in result.incomplete_blocks


def test_timezone_naive_evidence_timestamp_is_rejected():
    report = complete_report()
    report["evidence"]["p2p_federation"]["public_reachability"] = envelope(
        observed_at="2026-12-30T08:00:00"
    )
    result = evaluate_six_blocks(report)
    assert "public_reachability" in result.rejected["p2p_federation"]
    assert "p2p_federation" in result.incomplete_blocks
