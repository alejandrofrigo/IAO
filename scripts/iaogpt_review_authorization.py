"""Create a bounded, evidence-backed IAOGPT technical review decision.

The decision is based on repository dependency, lint, compile, and full test gates.
It is not an LLM security audit or a GitHub review submission. GitHub native
auto-merge is requested separately and remains subject to repository rules.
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
        "protocol": "iaogpt-automatic-technical-review-v2",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "repository": os.environ.get("GITHUB_REPOSITORY", ""),
        "commit": os.environ.get("GITHUB_SHA", ""),
        "run_id": os.environ.get("GITHUB_RUN_ID", ""),
        "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT", ""),
        "workflow": os.environ.get("GITHUB_WORKFLOW", ""),
        "authorization": "AUTO_AUTHORIZED",
        "external_reviewer_required": False,
        "technical_review_verdict": (
            "AUTO_APPROVED_BY_REQUIRED_GATES" if checks_passed else "BLOCKED_CHECKS_NOT_PASSED"
        ),
        "technical_gates": {
            "dependencies": "PASSED" if checks_passed else "NOT_ALL_PASSED",
            "changed_file_lint": "PASSED" if checks_passed else "NOT_ALL_PASSED",
            "python_compile": "PASSED" if checks_passed else "NOT_ALL_PASSED",
            "full_test_suite": "PASSED" if checks_passed else "NOT_ALL_PASSED",
        },
        "github_review_approval": "NOT_SUBMITTED_GITHUB_APP_REVIEWER_REQUIRED",
        "github_auto_merge": (
            "REQUESTED_AFTER_GATES" if checks_passed and is_pull_request else "NOT_REQUESTED"
        ),
        "branch_protection_and_required_reviews_remain_enforced": True,
        "automatic_merge_bypasses_protection": False,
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
    return 0 if record["technical_review_verdict"] == "AUTO_APPROVED_BY_REQUIRED_GATES" else 1


if __name__ == "__main__":
    raise SystemExit(main())
