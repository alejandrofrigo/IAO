#!/usr/bin/env python3
"""Validate and fingerprint one read-only public P2P discovery observation."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SCHEMA = "IAOGPT_PUBLIC_P2P_DISCOVERY_SMOKE_V1"


def build_manifest(report_path: Path) -> dict[str, Any]:
    raw = report_path.read_bytes()
    report = json.loads(raw)
    if not isinstance(report, dict):
        raise ValueError("P2P_REPORT_MUST_BE_JSON_OBJECT")
    if report.get("schema") != SCHEMA:
        raise ValueError("P2P_REPORT_SCHEMA_UNSUPPORTED")
    for field in ("connected_bootstrappers", "routing_peers_discovered", "persisted_new_peers"):
        value = report.get(field)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ValueError(f"P2P_REPORT_INVALID_{field.upper()}")
    if report.get("discovery_only") is not True:
        raise ValueError("P2P_REPORT_MUST_REMAIN_DISCOVERY_ONLY")
    if report.get("enrollment_performed") is not False:
        raise ValueError("P2P_REPORT_ENROLLMENT_NOT_PROVEN_FALSE")
    if report.get("remote_code_executed") is not False:
        raise ValueError("P2P_REPORT_REMOTE_EXECUTION_NOT_PROVEN_FALSE")
    return {
        "schema": "IAOGPT_P2P_EVIDENCE_MANIFEST_V1",
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "run_id": os.environ.get("GITHUB_RUN_ID", ""),
        "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT", ""),
        "commit_sha": os.environ.get("GITHUB_SHA", ""),
        "workflow_ref": os.environ.get("GITHUB_WORKFLOW_REF", ""),
        "report_path": str(report_path),
        "report_sha256": hashlib.sha256(raw).hexdigest(),
        "connected_bootstrappers": report["connected_bootstrappers"],
        "routing_peers_discovered": report["routing_peers_discovered"],
        "persisted_new_peers": report["persisted_new_peers"],
        "authenticated_unique_peers": report.get("authenticated_unique_peers", 0),
        "discovery_only": True,
        "enrollment_performed": False,
        "remote_code_executed": False,
        "observation_status": report.get("status", "UNKNOWN"),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    manifest = build_manifest(args.report)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(manifest, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
