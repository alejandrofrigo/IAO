"""Validate IAOGPT's decentralized-AI technology inventory and sovereignty gates."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = ROOT / "config" / "decentralized-ai-stack.json"
ALLOWED_MATURITY = {
    "implemented_in_code",
    "partial_in_code",
    "not_integrated",
    "optional_candidate",
}
REQUIRED_CORE = {
    "libp2p",
    "kademlia_dht",
    "gossipsub",
    "autonat_circuit_relay_dcutr",
    "noise_quic_tls",
    "ed25519_bilateral_admission",
    "encrypted_replication_and_signed_receipts",
}
OPTIONAL_INTEROP = {
    "a2a_agent_interoperability",
    "mcp_tool_interoperability",
    "w3c_did_verifiable_credentials",
    "ucan_capability_delegation",
    "crdt_shared_state",
    "federated_learning_flower_openfl_hivemind",
}
INTERNAL_ACCREDITED_IDS = {
    "bitswap_ipld_car",
    "a2a_agent_interoperability",
    "w3c_did_verifiable_credentials",
    "ucan_capability_delegation",
    "crdt_shared_state",
    "mcp_tool_interoperability",
    "federated_learning_flower_openfl_hivemind",
}
INTERNAL_ACCREDITATION_SCHEME = "IAOGPT-INT-BASELINE-1"
INTERNAL_ACCREDITATION_CERTIFICATE = "IAOGPT-INT-2026-001"


def validate_manifest(document: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if document.get("schema_version") != 1:
        errors.append("SCHEMA_VERSION_UNSUPPORTED")
    principles = document.get("permanent_principles")
    expected_principles = {
        "decentralized", "flexible", "autonomous",
        "self_evolving", "immutable_non_regression",
    }
    if not isinstance(principles, list) or set(principles) != expected_principles:
        errors.append("PERMANENT_PRINCIPLES_MISSING_OR_CHANGED")
    if document.get("mandatory_central_services") != []:
        errors.append("MANDATORY_CENTRAL_SERVICE_FORBIDDEN")

    technologies = document.get("technologies")
    if not isinstance(technologies, list):
        return errors + ["TECHNOLOGY_LIST_INVALID"]
    by_id: dict[str, dict[str, Any]] = {}
    for item in technologies:
        if not isinstance(item, dict):
            errors.append("TECHNOLOGY_ENTRY_INVALID")
            continue
        tech_id = item.get("id")
        if not isinstance(tech_id, str) or not tech_id or tech_id in by_id:
            errors.append("TECHNOLOGY_ID_INVALID_OR_DUPLICATE")
            continue
        by_id[tech_id] = item
        if item.get("maturity") not in ALLOWED_MATURITY:
            errors.append(f"TECHNOLOGY_MATURITY_INVALID:{tech_id}")
        if item.get("centralized_dependency_required") is not False:
            errors.append(f"CENTRALIZED_DEPENDENCY_REQUIRED:{tech_id}")
        if item.get("live_external_verified") is not False:
            errors.append(f"UNSUPPORTED_LIVE_VERIFICATION_CLAIM:{tech_id}")
        if not isinstance(item.get("evidence"), list):
            errors.append(f"TECHNOLOGY_EVIDENCE_INVALID:{tech_id}")

    for tech_id in REQUIRED_CORE:
        item = by_id.get(tech_id)
        if item is None:
            errors.append(f"REQUIRED_CORE_TECHNOLOGY_MISSING:{tech_id}")
        elif item.get("core_required") is not True:
            errors.append(f"REQUIRED_CORE_TECHNOLOGY_DEMOTED:{tech_id}")
        elif item.get("maturity") != "implemented_in_code":
            errors.append(f"REQUIRED_CORE_TECHNOLOGY_NOT_IMPLEMENTED:{tech_id}")

    for tech_id in OPTIONAL_INTEROP:
        item = by_id.get(tech_id)
        if item is None:
            errors.append(f"OPTIONAL_INTEROP_TECHNOLOGY_MISSING:{tech_id}")
        elif item.get("core_required") is not False:
            errors.append(f"OPTIONAL_INTEROP_MUST_NOT_BECOME_CORE:{tech_id}")

    for tech_id in INTERNAL_ACCREDITED_IDS:
        item = by_id.get(tech_id)
        if item is None:
            errors.append(f"INTERNAL_ACCREDITATION_TECHNOLOGY_MISSING:{tech_id}")
            continue
        accreditation = item.get("internal_accreditation")
        if not isinstance(accreditation, dict):
            errors.append(f"INTERNAL_ACCREDITATION_MISSING:{tech_id}")
            continue
        if accreditation.get("scheme") != INTERNAL_ACCREDITATION_SCHEME:
            errors.append(f"INTERNAL_ACCREDITATION_SCHEME_INVALID:{tech_id}")
        if accreditation.get("status") != "accredited":
            errors.append(f"INTERNAL_ACCREDITATION_STATUS_INVALID:{tech_id}")
        if accreditation.get("level") != "INTERNAL_FUNCTIONAL_BASELINE":
            errors.append(f"INTERNAL_ACCREDITATION_LEVEL_INVALID:{tech_id}")
        if accreditation.get("certificate_id") != INTERNAL_ACCREDITATION_CERTIFICATE:
            errors.append(f"INTERNAL_ACCREDITATION_CERTIFICATE_INVALID:{tech_id}")
        if not isinstance(accreditation.get("scope"), str) or not accreditation["scope"]:
            errors.append(f"INTERNAL_ACCREDITATION_SCOPE_MISSING:{tech_id}")
        if not isinstance(accreditation.get("evidence"), list) or not accreditation["evidence"]:
            errors.append(f"INTERNAL_ACCREDITATION_EVIDENCE_MISSING:{tech_id}")
        if item.get("live_external_verified") is not False:
            errors.append(f"INTERNAL_ACCREDITATION_MUST_NOT_ASSERT_EXTERNAL_OPERATION:{tech_id}")

    deployment = document.get("external_deployment")
    if not isinstance(deployment, dict):
        errors.append("EXTERNAL_DEPLOYMENT_EVIDENCE_MISSING")
    else:
        if deployment.get("status") != "prepared_not_activated":
            errors.append("EXTERNAL_DEPLOYMENT_STATUS_UNSUPPORTED")
        for field in (
            "independent_public_peers_verified",
            "bilateral_operator_consents_verified",
        ):
            if deployment.get(field) != 0:
                errors.append(f"UNVERIFIED_EXTERNAL_COUNT_MUST_REMAIN_ZERO:{field}")
        for field in (
            "remote_durable_replication_verified",
            "source_loss_recovery_verified",
            "public_runtime_24x7_verified",
        ):
            if deployment.get(field) is not False:
                errors.append(f"UNVERIFIED_EXTERNAL_PROOF_CLAIM:{field}")
    return errors


def main() -> int:
    document = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    errors = validate_manifest(document)
    if errors:
        for error in errors:
            print(error)
        return 1
    print("IAOGPT_DECENTRALIZED_AI_STACK_VALID")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
