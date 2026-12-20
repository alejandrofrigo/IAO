"""Emit the sovereign peer-to-peer replica audit contract.

The production audit path is libp2p-only. GitHub Actions may execute this
reporting code, but a runner is not an IAOGPT peer and cannot certify replicas.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

REPORT_DIR = Path("artifacts/replica-recurring-audit")
REPORT_PATH = REPORT_DIR / "report.json"


def build_report(
    sources: dict[str, str] | None = None,
    cid: str = "",
    minimum: int = 1,
) -> dict[str, Any]:
    """Return a fail-closed report without activating centralized discovery."""
    if minimum < 1:
        raise ValueError("IAO_REPLICA_MINIMUM_SOURCES_MUST_BE_POSITIVE")
    if sources is None:
        sources = {}
    if not isinstance(sources, dict) or any(
        not isinstance(key, str) or not isinstance(value, str)
        for key, value in sources.items()
    ):
        raise ValueError("IAO_REPLICA_DISCOVERY_SOURCES_MUST_BE_JSON_OBJECT")
    if not isinstance(cid, str):
        raise ValueError("IAO_REPLICA_AUDIT_CID_MUST_BE_STRING")

    legacy_configuration_rejected = bool(sources or cid)
    return {
        "protocol": "iaogpt-recurring-replica-audit-v3",
        "result": "DECENTRALIZED_PEER_EVIDENCE_PENDING",
        "transport": "LIBP2P_PEER_FEDERATION",
        "legacy_https_adapter": "DISABLED_BY_SOVEREIGN_POLICY",
        "legacyConfigurationRejected": legacy_configuration_rejected,
        "legacyConfigurationReason": (
            "CENTRAL_HTTPS_REGISTRY_NOT_PERMITTED"
            if legacy_configuration_rejected
            else None
        ),
        "production_gate": False,
        "host_required": False,
        "discoveredPeers": 0,
        "authenticatedPeers": 0,
        "consentedPeers": 0,
        "auditedPeers": 0,
        "verifiedPeers": 0,
        "replicationVerified": False,
        "minimumIndependentPeers": minimum,
        "sourceNames": [],
        "audits": [],
        "evidenceBoundary": (
            "Only authenticated, independently operated libp2p peers can "
            "supply production replica evidence. A scheduled GitHub runner "
            "has no persistent IAOGPT peer identity and cannot certify "
            "remote storage. No HTTPS registry, Linux host, or central "
            "directory is a prerequisite or an authority."
        ),
        "requiredEvidence": [
            "distinct_persistent_libp2p_peer_identities",
            "signed_peer_handshakes",
            "explicit_replication_consent",
            "encrypted_shard_transfer",
            "signed_durable_receipt",
            "origin_loss_replica_recovery",
        ],
    }


def main() -> int:
    raw_sources = os.environ.get("IAO_REPLICA_DISCOVERY_SOURCES", "").strip()
    cid = os.environ.get("IAO_REPLICA_AUDIT_CID", "").strip()
    raw_minimum = os.environ.get("IAO_REPLICA_MINIMUM_SOURCES", "").strip()
    try:
        minimum = int(raw_minimum) if raw_minimum else 1
        sources = json.loads(raw_sources) if raw_sources else {}
        report = build_report(sources, cid, minimum)
    except Exception as exc:
        report = {
            "protocol": "iaogpt-recurring-replica-audit-v3",
            "result": "AUDIT_CONFIGURATION_OR_EXECUTION_ERROR",
            "host_required": False,
            "error": str(exc),
            "audits": [],
        }
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\\n",
        encoding="utf-8",
    )
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
