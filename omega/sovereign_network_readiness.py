"""Fail-closed, evidence-derived status for IAOGPT's open P2P capabilities.

This module reports what the live daemon actually observed in a cycle. It does
not turn discovery candidates into peers, configuration into runtime proof, or
CI success into evidence of a worldwide decentralized mesh.
"""
from __future__ import annotations

from typing import Any


def _count(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return 0
    return max(0, value)


def _capability(status: str, evidence: dict[str, Any], blocker: str | None = None) -> dict[str, Any]:
    result: dict[str, Any] = {"status": status, "evidence": evidence}
    if blocker:
        result["blocker"] = blocker
    return result


def build_network_capability_contract(observation: dict[str, Any]) -> dict[str, Any]:
    """Build a conservative capability matrix from one daemon cycle's counters."""
    if not isinstance(observation, dict):
        observation = {}

    discovered = _count(observation.get("dht_peers_discovered"))
    verified = _count(observation.get("protocol_verified_peers"))
    admissions = _count(observation.get("bilateral_admissions_completed_this_cycle"))
    receipts = _count(observation.get("signed_application_receipts_verified_this_cycle"))
    replication = _count(observation.get("replication_jobs_completed_this_cycle"))
    recovered = _count(observation.get("recovered_shards_persisted_this_cycle"))
    source_loss_proofs = _count(observation.get("verified_source_loss_proofs"))
    consent = observation.get("local_consent_enabled") is True
    storage = observation.get("edge_replication_enabled") is True

    interop_manifest = observation.get("interop_manifest")
    interop_negotiations = _count(observation.get("interop_negotiations_verified_this_cycle"))
    interop_ready = (
        isinstance(interop_manifest, dict)
        and interop_manifest.get("schema") == "IAOGPT_INTEROP_CAPABILITIES_V1"
        and bool(interop_manifest.get("protocols"))
        and bool(interop_manifest.get("media_types"))
    )

    capabilities = {
        "open_network_discovery": _capability(
            "OBSERVED" if discovered else "NOT_OBSERVED",
            {"dht_candidates": discovered},
            None if discovered else "NO_REACHABLE_DISCOVERY_CANDIDATES_THIS_CYCLE",
        ),
        "authenticated_federation_peers": _capability(
            "OBSERVED" if verified else "NOT_PROVEN",
            {"protocol_verified_peers": verified},
            None if verified else "NO_AUTHENTICATED_APPLICATION_PEER",
        ),
        "bilateral_opt_in_admission": _capability(
            "OBSERVED" if admissions else "NOT_OBSERVED",
            {"completed_this_cycle": admissions, "local_consent_enabled": consent},
            None if admissions else "NO_COMPLETED_BILATERAL_ADMISSION_THIS_CYCLE",
        ),
        "signed_application_exchange": _capability(
            "OBSERVED" if receipts else "NOT_OBSERVED",
            {"verified_signed_receipts_this_cycle": receipts},
            None if receipts else "NO_VERIFIED_APPLICATION_RECEIPT_THIS_CYCLE",
        ),
        "encrypted_persistent_replication": _capability(
            "OBSERVED" if replication and storage and consent else "NOT_PROVEN",
            {"healthy_replication_jobs_this_cycle": replication,
             "storage_opt_in": storage, "local_consent_enabled": consent},
            None if replication and storage and consent
            else "REQUIRES_CONSENT_STORAGE_OPT_IN_AND_HEALTHY_REMOTE_REPLICATION",
        ),
        "independent_source_loss_recovery": _capability(
            "PROOF_INGESTED" if source_loss_proofs and recovered else "NOT_PROVEN",
            {"verified_two_operator_proofs": source_loss_proofs,
             "recovered_shards_persisted_this_cycle": recovered},
            None if source_loss_proofs and recovered
            else "REQUIRES_INDEPENDENT_OPERATOR_PROOF_AND_RECOVERED_PERSISTED_SHARD",
        ),
        "cross_platform_protocol_interoperability": _capability(
            "NEGOTIATION_OBSERVED" if interop_negotiations else "LOCAL_ADAPTERS_AVAILABLE" if interop_ready else "NOT_CONFIGURED",
            {"local_adapter_manifest": interop_ready,
             "verified_remote_negotiations_this_cycle": interop_negotiations,
             "protocols": interop_manifest.get("protocols", []) if interop_ready else [],
             "transports": interop_manifest.get("transports", []) if interop_ready else [],
             "media_types": interop_manifest.get("media_types", []) if interop_ready else []},
            None if interop_negotiations else "REMOTE_PROTOCOL_NEGOTIATION_NOT_OBSERVED",
        ),
        "worldwide_decentralized_mesh": _capability(
            "NOT_PROVEN",
            {"discovery_candidates": discovered, "authenticated_peers": verified,
             "verified_source_loss_proofs": source_loss_proofs},
            "REQUIRES_INDEPENDENTLY_CONTROLLED_PUBLIC_PEERS_DURABLE_STORAGE_RESTART_AND_SOURCE_LOSS_EVIDENCE",
        ),
    }
    return {
        "schema": "IAOGPT_OPEN_P2P_CAPABILITY_CONTRACT_V1",
        "evidence_scope": "single_live_daemon_cycle",
        "capabilities": capabilities,
        "central_authority_required": False,
        "cloudflare_required": False,
        "third_party_resources_require_signed_revocable_consent": True,
        "worldwide_autonomy_proven": False,
    }
