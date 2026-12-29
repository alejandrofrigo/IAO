import json
from pathlib import Path

from tools.check_decentralized_ai_stack import MANIFEST_PATH, validate_manifest


def test_decentralized_ai_stack_manifest_is_valid():
    document = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    assert validate_manifest(document) == []


def test_centralized_service_cannot_become_mandatory():
    document = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    document["mandatory_central_services"] = ["hosted-registry"]
    assert "MANDATORY_CENTRAL_SERVICE_FORBIDDEN" in validate_manifest(document)


def test_optional_agent_protocols_do_not_become_core_requirements():
    document = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    for item in document["technologies"]:
        if item["id"] == "a2a_agent_interoperability":
            item["core_required"] = True
    assert any(
        error.startswith("OPTIONAL_INTEROP_MUST_NOT_BECOME_CORE:")
        for error in validate_manifest(document)
    )


def test_ci_evidence_cannot_be_promoted_to_live_peer_proof():
    document = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    document["external_deployment"]["independent_public_peers_verified"] = 2
    assert any(
        error.startswith("UNVERIFIED_EXTERNAL_COUNT_MUST_REMAIN_ZERO:")
        for error in validate_manifest(document)
    )


def test_manifest_path_is_repository_relative():
    assert MANIFEST_PATH == Path(__file__).resolve().parents[1] / "config" / "decentralized-ai-stack.json"


def test_partial_interop_entries_have_code_evidence_but_are_not_full_protocol_claims():
    document = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    by_id = {item["id"]: item for item in document["technologies"]}
    expected = {
        "bitswap_ipld_car",
        "a2a_agent_interoperability",
        "w3c_did_verifiable_credentials",
        "ucan_capability_delegation",
        "crdt_shared_state",
        "bft_consensus",
        "local_peer_model_inference",
    }
    partial = {
        item["id"] for item in document["technologies"]
        if item["maturity"] == "partial_in_code"
    }
    assert expected <= partial
    for tech_id in expected:
        assert by_id[tech_id]["evidence"]
        assert by_id[tech_id]["live_external_verified"] is False


def test_mcp_and_federated_learning_remain_unintegrated_candidates():
    document = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    by_id = {item["id"]: item for item in document["technologies"]}
    assert by_id["mcp_tool_interoperability"]["maturity"] == "optional_candidate"
    assert by_id["federated_learning_flower_openfl_hivemind"]["maturity"] == "optional_candidate"


def test_bft_is_core_but_not_misreported_as_complete():
    document = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    by_id = {item["id"]: item for item in document["technologies"]}
    assert by_id["bft_consensus"]["core_required"] is True
    assert by_id["bft_consensus"]["maturity"] == "partial_in_code"
    assert by_id["local_peer_model_inference"]["core_required"] is True
    assert by_id["local_peer_model_inference"]["maturity"] == "partial_in_code"
    by_id["bft_consensus"]["maturity"] = "implemented_in_code"
    assert any(
        error == "REQUIRED_PARTIAL_CORE_MATURITY_MISSTATED:bft_consensus"
        for error in validate_manifest(document)
    )




def test_independent_failure_domain_attestation_cannot_be_claimed_integrated():
    document = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    by_id = {item["id"]: item for item in document["technologies"]}
    assert by_id["independent_failure_domain_attestation"]["core_required"] is True
    assert by_id["independent_failure_domain_attestation"]["maturity"] == "not_integrated"
    by_id["independent_failure_domain_attestation"]["maturity"] = "implemented_in_code"
    assert any(
        error == "REQUIRED_NOT_INTEGRATED_CORE_MATURITY_MISSTATED:independent_failure_domain_attestation"
        for error in validate_manifest(document)
    )
def test_core_install_has_no_hosted_model_database_or_docker_dependency():
    import tomllib
    root = Path(__file__).resolve().parents[1]
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    dependencies = [item.lower() for item in project["project"]["dependencies"]]
    assert not any(any(name in item for name in ("openai", "anthropic", "google-generativeai", "psycopg", "sqlalchemy", "docker")) for item in dependencies)
    requirements = (root / "requirements.txt").read_text(encoding="utf-8").lower()
    assert "openai" not in requirements and "psycopg" not in requirements
    termux = (root / "requirements-termux.txt").read_text(encoding="utf-8").lower()
    assert "docker==" not in termux

