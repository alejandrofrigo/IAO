from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_public_discovery_workflow_is_ci_only_and_never_contacts_vendor_bootstrappers():
    workflow = (ROOT / ".github/workflows/p2p-public-discovery-evidence.yml").read_text(
        encoding="utf-8"
    )
    assert "workflow_dispatch:" in workflow
    assert "schedule:" not in workflow
    assert "p2p-contract-tests:" in workflow
    assert "p2p_public_discovery_smoke.py" not in workflow
    assert "Contact public libp2p DHT" not in workflow
    assert "actions/upload-artifact" not in workflow
    assert "cancel-in-progress: false" in workflow


def test_legacy_discovery_handoff_workflow_is_absent():
    assert not (ROOT / ".github/workflows/iaogpt-discovery-federation-handoff.yml").exists()
