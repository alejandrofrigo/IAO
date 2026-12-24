from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_federation_handoff_downloads_the_versioned_artifact_from_its_source_run():
    handoff = (ROOT / ".github/workflows/iaogpt-discovery-federation-handoff.yml").read_text(
        encoding="utf-8"
    )
    producer = (ROOT / ".github/workflows/p2p-public-discovery-evidence.yml").read_text(
        encoding="utf-8"
    )

    assert "name: iaogpt-public-p2p-discovery-${{ github.event.workflow_run.id }}-${{ github.event.workflow_run.run_attempt }}" in handoff
    assert "pattern: iaogpt-public-p2p-discovery-*" not in handoff
    assert "run-id: ${{ github.event.workflow_run.id }}" in handoff
    assert "github-token: ${{ secrets.GITHUB_TOKEN }}" in handoff
    assert "path: artifacts/source" in handoff
    assert "artifacts/source/p2p-public-discovery.json" in handoff
    assert "name: iaogpt-public-p2p-discovery-${{ github.run_id }}-${{ github.run_attempt }}" in producer
    push_triggers = producer.split("  pull_request:", 1)[0]
    assert ".github/workflows/iaogpt-discovery-federation-handoff.yml" in push_triggers
    assert "name: iaogpt-public-p2p-discovery\n" not in handoff


def test_discovery_handoff_preserves_candidate_only_admission_boundary():
    handoff = (ROOT / ".github/workflows/iaogpt-discovery-federation-handoff.yml").read_text(
        encoding="utf-8"
    )
    assert '"status": "READY_FOR_ADMISSION_ATTEMPT"' in handoff
    assert "Candidates only." in handoff
    assert "signed consent" in handoff
