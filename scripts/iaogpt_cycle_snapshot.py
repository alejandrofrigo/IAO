#!/usr/bin/env python3
"""Create a tamper-evident, incremental hash link for one IAOGPT cycle."""
from __future__ import annotations
import argparse, hashlib, json, os
from datetime import datetime, timezone
from pathlib import Path

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")

def create_snapshot(report: Path, previous: Path) -> dict:
    report_bytes = report.read_bytes()
    report_sha = hashlib.sha256(report_bytes).hexdigest()
    prior = json.loads(previous.read_text()) if previous.exists() else {}
    body = {
        "schema": "IAOGPT_CYCLE_SNAPSHOT_V1",
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "workflow_ref": os.getenv("GITHUB_WORKFLOW_REF", ""),
        "run_id": os.getenv("GITHUB_RUN_ID", ""),
        "run_attempt": os.getenv("GITHUB_RUN_ATTEMPT", ""),
        "commit_sha": os.getenv("GITHUB_SHA", ""),
        "report_path": str(report),
        "report_sha256": report_sha,
        "previous_snapshot_sha256": prior.get("snapshot_sha256"),
        "change_detected": prior.get("report_sha256") != report_sha,
    }
    body["snapshot_sha256"] = hashlib.sha256(canonical(body)).hexdigest()
    previous.parent.mkdir(parents=True, exist_ok=True)
    previous.write_text(json.dumps({
        "snapshot_sha256": body["snapshot_sha256"],
        "report_sha256": report_sha,
        "commit_sha": body["commit_sha"],
        "run_id": body["run_id"],
    }, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    return body

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--previous", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    snapshot = create_snapshot(args.report, args.previous)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(snapshot, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(snapshot, sort_keys=True))
if __name__ == "__main__":
    main()
