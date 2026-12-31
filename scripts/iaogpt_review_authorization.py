"""Create a bounded, evidence-backed IAOGPT technical review decision.

The decision is based on dependency, lint, compile, and full test gates executed
by GitHub Actions during the transitional GitHub-operated stage. It does not
claim decentralized peer review or authorize bypassing repository protections.
"""
from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path


def authorization_record() -> dict[str, object]:
    checks_passed = os.environ.get("IAOGPT_TECHNICAL_CHECKS_PASSED", "").lower() == "true"
    is_pull_request = os.environ.get("GITHUB_EVENT_NAME") == "pull_request"
    return {
        "protocol": "iaogpt-github-stage-technical-review-v3",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "repository": os.environ.get("GITHUB_REPOSITORY", ""),
        "commit": os.environ.get("GITHUB_SHA", ""),
        "run_id": os.environ.get("GITHUB_RUN_ID", ""),
        "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT", ""),
        "workflow": os.environ.get("GITHUB_WORKFLOW", ""),
        "execution_stage": "GITHUB_ACTIONS_TRANSITIONAL",
        "authorization": "AUTOMATIC_CI_EVALUATION_AUTHORIZED",
        "external_technical_reviewer_required_by_this_workflow": False,
        "technical_review_verdict": (
            "AUTOMATED_GATES_PASSED" if checks_passed else "BLOCKED_CHECKS_NOT_PASSED"
        ),
        "technical_gates": {
            "dependencies": "PASSED" if checks_passed else "NOT_ALL_PASSED",
            "changed_file_lint": "PASSED" if checks_passed else "NOT_ALL_PASSED",
            "python_compile": "PASSED" if checks_passed else "NOT_ALL_PASSED",
            "full_test_suite": "PASSED" if checks_passed else "NOT_ALL_PASSED",
        },
        "github_review_approval": "NOT_SUBMITTED_AUTOMATED_CI_POLICY_ONLY",
        "github_merge_action": "NOT_REQUESTED_BY_WORKFLOW",
        # This read-only workflow has no administration permission and cannot
        # inspect repository branch-protection settings. Never hardcode a claim.
        "repository_branch_protection_status": "NOT_VERIFIED_BY_READ_ONLY_WORKFLOW",
        "decentralized_peer_review_claimed": False,
        "required_external_api_provider": None,
        "pull_request_event": is_pull_request,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--output",
        default="artifacts/iaogpt-technical-review/review.json",
    )
    args = parser.parse_args()
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    record = authorization_record()
    output.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(record, indent=2))
    return 0 if record["technical_review_verdict"] == "AUTOMATED_GATES_PASSED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
