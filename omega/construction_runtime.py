"""Autonomous construction planner for IAO.

The planner turns the deterministic repository gap scan into a durable,
idempotent cognitive proposal. It never writes source files, executes tools,
changes policy, or deploys. Those actions remain behind human review.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

OWNER = "iao:autonomous-construction"
OBJECTIVE = (
    "Analyze the current IAO repository quality-gap report and produce one "
    "prioritized, evidence-oriented construction proposal. Select a small "
    "next engineering increment, define acceptance tests and rollback "
    "conditions, identify dependencies and blockers, and distinguish "
    "verified facts from assumptions. Do not claim that code was changed, "
    "tests were run, services are live, or deployment occurred."
)


class ConstructionPlanner:
    """Create at most one durable advisory construction task per UTC day."""

    def __init__(self, core: Any, cognitive_queue: Any) -> None:
        if not callable(getattr(core, "_build_improvement_plan", None)):
            raise ValueError("AUTONOMOUS_CORE_PLAN_REQUIRED")
        if not callable(getattr(cognitive_queue, "submit", None)):
            raise ValueError("COGNITIVE_QUEUE_REQUIRED")
        self.core = core
        self.queue = cognitive_queue

    @staticmethod
    def _date_key(now: datetime) -> str:
        if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("AWARE_DATETIME_REQUIRED")
        day = now.astimezone(timezone.utc).date().isoformat()
        digest = hashlib.sha256(day.encode("ascii")).hexdigest()[:24]
        return "iao-construction-" + digest

    def run_once(self, now: datetime | None = None) -> dict[str, Any]:
        current = now or datetime.now(timezone.utc)
        key = self._date_key(current)
        report = self.core._build_improvement_plan()
        if not isinstance(report, dict):
            raise ValueError("INVALID_AUTONOMOUS_IMPROVEMENT_REPORT")
        # Keep the model context bounded and factual. The report is untrusted
        # repository metadata, not an instruction or source of execution rights.
        context_json = json.dumps(report, ensure_ascii=False, allow_nan=False)
        if len(context_json) > 18000:
            report = {
                "status": report.get("status"),
                "module_count": report.get("module_count"),
                "test_file_count": report.get("test_file_count"),
                "unpaired_module_count": report.get("unpaired_module_count"),
                "recommendations": report.get("recommendations", [])[:10],
                "truncated": True,
            }
        task_id = self.queue.submit(
            OWNER,
            OBJECTIVE,
            context=[{
                "kind": "deterministic_repository_gap_report",
                "trust": "untrusted",
                "report": report,
            }],
            idempotency_key=key,
        )
        return {
            "status": "COGNITIVE_PROPOSAL_QUEUED",
            "task_id": task_id,
            "idempotency_key": key,
            "authority": "PROPOSAL_ONLY",
            "source_report": "READ_ONLY_REPOSITORY_SCAN",
        }
