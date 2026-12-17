"""Run one scheduled IAOGPT replica discovery/availability/retention audit."""
from __future__ import annotations
import json
import os
from pathlib import Path
from omega.replica_discovery_http import recurring_audit

raw_sources = os.environ.get("IAO_REPLICA_DISCOVERY_SOURCES", "").strip()
cid = os.environ.get("IAO_REPLICA_AUDIT_CID", "").strip()
raw_minimum = os.environ.get("IAO_REPLICA_MINIMUM_SOURCES", "").strip()
try:
    minimum = int(raw_minimum) if raw_minimum else 1
    if minimum < 1:
        raise ValueError("IAO_REPLICA_MINIMUM_SOURCES_MUST_BE_POSITIVE")
    sources = json.loads(raw_sources) if raw_sources else {}
    if not isinstance(sources, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in sources.items()):
        raise ValueError("IAO_REPLICA_DISCOVERY_SOURCES_MUST_BE_JSON_OBJECT")
    if sources and not cid:
        raise ValueError("IAO_REPLICA_AUDIT_CID_REQUIRED")
    report = recurring_audit(sources, cid, minimum_sources=minimum) if sources else {
        "protocol": "iaogpt-recurring-replica-audit-v1",
        "result": "BLOCKED_HOST_REQUIRED",
        "discoveredPeers": 0,
        "auditedPeers": 0,
        "verifiedPeers": 0,
        "minimumIndependentSources": minimum,
        "sourceNames": [],
        "audits": [],
        "evidenceBoundary": "No externally operated HTTPS discovery sources and audit CID are configured; no external host is assumed."
    }
except Exception as exc:
    report = {"protocol": "iaogpt-recurring-replica-audit-v1", "result": "AUDIT_CONFIGURATION_OR_EXECUTION_ERROR", "error": str(exc), "audits": []}
Path("artifacts/replica-recurring-audit").mkdir(parents=True, exist_ok=True)
Path("artifacts/replica-recurring-audit/report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + chr(10), encoding="utf-8")
print(json.dumps(report, sort_keys=True))
