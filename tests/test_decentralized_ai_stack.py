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
