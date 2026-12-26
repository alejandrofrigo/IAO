"""Deterministic IAOGPT policy engine for autonomous change decisions.

The engine evaluates trusted GitHub comparison metadata against the policy
version checked out from the PR base. It never executes candidate code.
Its approval is a policy decision to proceed through technical gates, not a
GitHub review approval, merge authorization, or production attestation.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import PurePosixPath
from typing import Any

PROTOCOL = "IAOGPT_AUTONOMOUS_CHANGE_DECISION_V1"
PROTECTED_PREFIXES = (
    ".github/workflows/",
    "omega/auth",
    "omega/identity",
    "omega/authority",
    "omega/security",
    "omega/secrets",
    "omega/permissions",
    "omega/capabilities",
    "deploy/",
    "infra/",
)
PROTECTED_FILES = {
    "Dockerfile", "pyproject.toml", "Cargo.toml", "Cargo.lock",
    "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
    "scripts/iaogpt_review_authorization.py",
    "omega/autonomous_change_decision.py",
}


def _safe_path(value: Any) -> bool:
    if not isinstance(value, str) or not value or value.startswith("/"):
        return False
    path = PurePosixPath(value)
    return not any(part in {"", ".", ".."} for part in path.parts)


def evaluate(event: dict[str, Any], comparison: dict[str, Any], *,
             repository: str, pr_number: str, expected_sha: str,
             base_ref: str) -> dict[str, Any]:
    reasons: list[str] = []
    pr = event.get("pull_request") or {}
    head = (pr.get("head") or {}).get("sha")
    number = pr.get("number")
    event_repo = (event.get("repository") or {}).get("full_name")
    event_base = (pr.get("base") or {}).get("ref")
    commits = comparison.get("commits")
    comparison_head = commits[-1].get("sha") if isinstance(commits, list) and commits else None
    files = comparison.get("files")

    if head != expected_sha:
        reasons.append("EVENT_HEAD_SHA_MISMATCH")
    if str(number) != str(pr_number):
        reasons.append("PULL_REQUEST_NUMBER_MISMATCH")
    if event_repo != repository:
        reasons.append("REPOSITORY_MISMATCH")
    if event_base != base_ref:
        reasons.append("BASE_BRANCH_MISMATCH")
    if comparison_head != expected_sha:
        reasons.append("COMPARISON_HEAD_SHA_MISMATCH")
    if comparison.get("status") not in {"ahead", "identical"}:
        reasons.append("COMPARISON_STATUS_INVALID")
    if not isinstance(files, list) or not files:
        reasons.append("CHANGED_FILE_METADATA_MISSING")
        files = []
    if len(files) >= 300:
        reasons.append("CHANGED_FILE_ENUMERATION_MAY_BE_TRUNCATED")

    paths: list[str] = []
    statuses: dict[str, str] = {}
    for item in files:
        if not isinstance(item, dict) or not _safe_path(item.get("filename")):
            reasons.append("UNSAFE_OR_INVALID_CHANGED_PATH")
            continue
        path = item["filename"]
        status = item.get("status")
        if status not in {"added", "modified", "removed", "renamed"}:
            reasons.append("UNKNOWN_CHANGED_FILE_STATUS")
            continue
        paths.append(path)
        statuses[path] = status

    elevated = [
        path for path in paths
        if path in PROTECTED_FILES or any(path.startswith(prefix) for prefix in PROTECTED_PREFIXES)
    ]
    destructive = [
        path for path, status in statuses.items()
        if status in {"removed", "renamed"}
    ]
    if reasons:
        decision, risk = "IAOGPT_DECISION_BLOCKED", "UNKNOWN"
    elif elevated or destructive:
        decision, risk = "IAOGPT_REQUIRE_FEDERATED_AUTHORIZATION", "HIGH"
        if elevated:
            reasons.append("PROTECTED_POLICY_SECURITY_INFRASTRUCTURE_OR_DEPENDENCY_PATH")
        if destructive:
            reasons.append("REMOVAL_OR_RENAME_REQUIRES_EXPANDED_AUTHORIZATION")
    else:
        decision, risk = "IAOGPT_AUTONOMOUS_APPROVED_FOR_TECHNICAL_GATES", "BOUNDED"
    return {
        "protocol": PROTOCOL,
        "decision": decision,
        "risk_level": risk,
        "evaluation": "COMPLETED" if decision == "IAOGPT_AUTONOMOUS_APPROVED_FOR_TECHNICAL_GATES" else "BLOCKED",
        "repository": repository,
        "pull_request": int(pr_number) if str(pr_number).isdigit() else pr_number,
        "head_sha": expected_sha,
        "base_ref": base_ref,
        "changed_files": len(paths),
        "paths": sorted(paths),
        "reasons": reasons,
        "decision_authority": "IAOGPT_DETERMINISTIC_POLICY_ENGINE",
        "human_review_required_for_routine_bounded_changes": False,
        "high_risk_changes_require": "VERIFIABLE_FEDERATED_PEER_QUORUM",
        "candidate_code_executed": False,
        "github_review_approval": "NOT_SUBMITTED",
        "github_merge_authorized": False,
        "technical_ci_required": True,
        "production_activation_authorized": False,
        "execution_stage": "GITHUB_TRANSITIONAL",
        "evidence_binding": {
            "event_head_sha": head,
            "comparison_head_sha": comparison_head,
            "comparison_status": comparison.get("status"),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--event", required=True)
    parser.add_argument("--comparison", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    event = json.loads(open(args.event, encoding="utf-8").read())
    comparison = json.loads(open(args.comparison, encoding="utf-8").read())
    report = evaluate(
        event, comparison,
        repository=os.environ["GH_REPO"],
        pr_number=os.environ["PR_NUMBER"],
        expected_sha=os.environ["EXPECTED_SHA"],
        base_ref=os.environ["BASE_REF"],
    )
    output = __import__("pathlib").Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2) + "\\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["decision"] == "IAOGPT_AUTONOMOUS_APPROVED_FOR_TECHNICAL_GATES" else 2


if __name__ == "__main__":
    raise SystemExit(main())
