"""Run the optional HTTPS compatibility audit without making it a production prerequisite.

IAOGPT's production federation is peer-to-peer. The legacy HTTPS registry auditor
is retained as an optional adapter, but its absence must never be translated
into a Linux-host requirement or a false production deployment failure.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from omega.replica_discovery_http import recurring_audit

REPORT_DIR = Path("artifacts/replica-recurring-audit")
REPORT_PATH = REPORT_DIR / "report.json"


def build_report(sources: dict[str, str], cid: str, minimum: int = 1) -> dict[str, Any]:
    if minimum < 1:
        raise ValueError("IAO_REPLICA_MINIMUM_SOURCES_MUST_BE_POSITIVE")
    if not isinstance(sources, dict) or any(
        not isinstance(key, str) or not isinstance(value, str)
        for key, value in sources.items()
    ):
        raise ValueError("IAO_REPLICA_DISCOVERY_SOURCES_MUST_BE_JSON_OBJECT")
    if sources and not cid:
        raise ValueError("IAO_REPLICA_AUDIT_CID_REQUIRED")

    if sources:
        report = recurring_audit(sources, cid, minimum_sources=minimum)
        report["transport"] = "LEGACY_HTTPS_COMPATIBILITY"
        report["production_gate"] = False
        report["host_required"] = False
        return report

    return {
        "protocol": "iaogpt-recurring-replica-audit-v2",
        "result": "DECENTRALIZED_PEER_EVIDENCE_PENDING",
        "transport": "LIBP2P_PEER_FEDERATION",
        "legacy_https_adapter": "DISABLED_NO_CENTRAL_REGISTRY",
        "production_gate": False,
        "host_required": False,
        "discoveredPeers": 0,
        "authenticatedPeers": 0,
        "consentedPeers": 0,
        "auditedPeers": 0,
        "verifiedPeers": 0,
        "replicationVerified": False,
        "minimumIndependentSources": minimum,
        "sourceNames": [],
        "audits": [],
        "evidenceBoundary": (
            "No HTTPS registry, Linux host, or central directory is required. "
            "This scheduled runner has no persistent IAOGPT peer identity and "
            "cannot certify remote storage. A peer must publish a signed "
            "libp2p identity, explicit storage consent, a challenge-bound "
            "durability receipt, and a recovery proof before replication is "
            "counted as verified."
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
            "protocol": "iaogpt-recurring-replica-audit-v2",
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
