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


def test_all_seven_pending_capabilities_receive_internal_baseline_accreditation():
    document = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    by_id = {item["id"]: item for item in document["technologies"]}
    expected = {
        "bitswap_ipld_car",
        "a2a_agent_interoperability",
        "w3c_did_verifiable_credentials",
        "ucan_capability_delegation",
        "crdt_shared_state",
        "mcp_tool_interoperability",
        "federated_learning_flower_openfl_hivemind",
    }
    for tech_id in expected:
        item = by_id[tech_id]
        accreditation = item["internal_accreditation"]
        assert accreditation["scheme"] == "IAOGPT-INT-BASELINE-1"
        assert accreditation["status"] == "accredited"
        assert accreditation["level"] == "INTERNAL_FUNCTIONAL_BASELINE"
        assert accreditation["certificate_id"] == "IAOGPT-INT-2026-001"
        assert accreditation["evidence"]
        assert item["live_external_verified"] is False
    assert all(by_id[tech_id]["maturity"] == "partial_in_code" for tech_id in expected)


def test_federated_learning_has_executable_fedavg_evidence():
    document = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    item = next(
        item for item in document["technologies"]
        if item["id"] == "federated_learning_flower_openfl_hivemind"
    )
    assert item["maturity"] == "partial_in_code"
    assert "omega/federated_learning.py" in item["evidence"]
    assert "tests/test_federated_learning.py" in item["evidence"]


def test_internal_accreditation_cannot_be_misrepresented_as_external_operation():
    document = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    item = next(
        item for item in document["technologies"]
        if item["id"] == "mcp_tool_interoperability"
    )
    item["live_external_verified"] = True
    assert any(
        error.startswith("UNSUPPORTED_LIVE_VERIFICATION_CLAIM:")
        for error in validate_manifest(document)
    )


def test_missing_internal_accreditation_evidence_fails_closed():
    document = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    item = next(
        item for item in document["technologies"]
        if item["id"] == "a2a_agent_interoperability"
    )
    item["internal_accreditation"]["evidence"] = []
    assert any(
        error.startswith("INTERNAL_ACCREDITATION_EVIDENCE_MISSING:")
        for error in validate_manifest(document)
    )
