"""Evidence gate for IAOGPT's six sovereignty blocks.

This module evaluates evidence metadata; it does not create peers, grant
membership, deploy services, verify cryptographic signatures, or prove that a
referenced artifact is genuine. Those checks belong to the producing
subsystems and their independent verifiers.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import re
from typing import Any, Mapping

BLOCK_REQUIREMENTS: dict[str, tuple[str, ...]] = {
    "p2p_federation": (
        "independent_peers",
        "authenticated_transport",
        "public_reachability",
    ),
    "identity_admission": (
        "distinct_canonical_identities",
        "bilateral_signed_consent",
        "persistent_membership",
    ),
    "storage_replication": (
        "durable_replica_receipts",
        "content_hash_verification",
        "source_loss_recovery",
    ),
    "consensus_governance": (
        "independent_quorum",
        "signed_decisions",
        "monotonic_fencing",
    ),
    "operational_autonomy": (
        "autonomous_lifecycle",
        "bounded_local_policy",
        "restart_recovery",
    ),
    "distributed_ai": (
        "independent_inference_peers",
        "verifiable_model_provenance",
        "signed_task_receipts",
        "single_provider_independence",
    ),
}

_SHA256 = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class EvidenceResult:
    status: str
    ready_blocks: tuple[str, ...]
    incomplete_blocks: tuple[str, ...]
    missing: Mapping[str, tuple[str, ...]]
    rejected: Mapping[str, tuple[str, ...]]

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": "IAOGPT_SOVEREIGN_SIX_BLOCKS_EVIDENCE_V1",
            "status": self.status,
            "ready_blocks": list(self.ready_blocks),
            "incomplete_blocks": list(self.incomplete_blocks),
            "missing": {k: list(v) for k, v in self.missing.items()},
            "rejected": {k: list(v) for k, v in self.rejected.items()},
            "blocks_total": len(BLOCK_REQUIREMENTS),
            "blocks_ready": len(self.ready_blocks),
        }


def _valid_evidence(item: Any) -> bool:
    """Require a traceable evidence envelope, not merely a truthy flag."""
    if not isinstance(item, Mapping) or item.get("verified") is not True:
        return False
    uri = item.get("evidence_uri")
    digest = item.get("sha256")
    verifier = item.get("verifier")
    observed_at = item.get("observed_at")
    if not all(isinstance(v, str) and v.strip() for v in (uri, digest, verifier, observed_at)):
        return False
    if not _SHA256.fullmatch(digest):
        return False
    try:
        parsed_timestamp = datetime.fromisoformat(observed_at.replace("Z", "+00:00"))
    except ValueError:
        return False
    # Evidence timestamps must identify an absolute instant. Naive datetimes
    # depend on the verifier's local timezone and are not reproducible.
    if parsed_timestamp.tzinfo is None or parsed_timestamp.utcoffset() is None:
        return False
    return True


def evaluate_six_blocks(report: Mapping[str, Any]) -> EvidenceResult:
    """Evaluate the six blocks without allowing discovery/CI to imply admission.

    A criterion is satisfied only by an explicitly verified evidence envelope
    containing a URI, SHA-256, observation time and verifier identity.
    Missing, malformed or unverified envelopes remain incomplete.
    """
    evidence = report.get("evidence", {}) if isinstance(report, Mapping) else {}
    if not isinstance(evidence, Mapping):
        evidence = {}

    ready: list[str] = []
    incomplete: list[str] = []
    missing: dict[str, tuple[str, ...]] = {}
    rejected: dict[str, tuple[str, ...]] = {}

    for block, criteria in BLOCK_REQUIREMENTS.items():
        block_evidence = evidence.get(block, {})
        if not isinstance(block_evidence, Mapping):
            block_evidence = {}
        absent: list[str] = []
        invalid: list[str] = []
        for criterion in criteria:
            if criterion not in block_evidence:
                absent.append(criterion)
            elif not _valid_evidence(block_evidence[criterion]):
                invalid.append(criterion)
        if absent:
            missing[block] = tuple(absent)
        if invalid:
            rejected[block] = tuple(invalid)
        if not absent and not invalid:
            ready.append(block)
        else:
            incomplete.append(block)

    if len(ready) == len(BLOCK_REQUIREMENTS):
        status = "EVIDENCE_COMPLETE_PENDING_INDEPENDENT_AUDIT"
    elif ready:
        status = "PARTIAL"
    else:
        status = "BLOCKED_OR_UNPROVEN"

    return EvidenceResult(
        status=status,
        ready_blocks=tuple(ready),
        incomplete_blocks=tuple(incomplete),
        missing=missing,
        rejected=rejected,
    )
