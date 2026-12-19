"""Issue an automatic, auditable authorization for the IAOGPT review process.

This authorizes the review workflow to proceed without an external reviewer API.
It is NOT a code-quality verdict, GitHub APPROVE review, or merge authorization.
Independent CI, security checks, and repository branch protections remain in force.
"""
from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path


def authorization_record() -> dict[str, object]:
    return {
        "protocol": "iaogpt-review-authorization-v1",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "repository": os.environ.get("GITHUB_REPOSITORY", ""),
        "commit": os.environ.get("GITHUB_SHA", ""),
        "run_id": os.environ.get("GITHUB_RUN_ID", ""),
        "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT", ""),
        "workflow": os.environ.get("GITHUB_WORKFLOW", ""),
        "authorization": "AUTO_AUTHORIZED",
        "authorization_scope": "review_workflow_execution_only",
        "external_reviewer_required": False,
        "code_review_verdict": "NOT_PERFORMED",
        "ci_and_branch_protection_required": True,
        "automatic_merge_allowed": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="artifacts/iaogpt-review-authorization/authorization.json")
    args = parser.parse_args()
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    record = authorization_record()
    output.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(record, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
