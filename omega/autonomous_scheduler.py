"""Portable periodic scheduling for the read-only autonomous core."""
from __future__ import annotations

import json
from datetime import datetime, timezone

SCHEDULE_INTERVALS = {
    "self_check": 3600,
    "capability_scan": 21600,
    "improvement_plan": 86400,
}


def schedule_due_tasks(core, now=None, intervals=None):
    """Enqueue due tasks without duplicating pending work.

    Intervals are seconds and may be overridden by callers for testing or
    deployment policy. This module intentionally has no OS-specific locks.
    """
    now = datetime.now(timezone.utc) if now is None else now
    if (
        not isinstance(now, datetime)
        or now.tzinfo is None
        or now.utcoffset() is None
    ):
        raise ValueError("SCHEDULER_REQUIRES_TIMEZONE")

    selected = SCHEDULE_INTERVALS if intervals is None else intervals
    if not isinstance(selected, dict) or not selected:
        raise ValueError("INVALID_SCHEDULE_INTERVALS")
    for kind, seconds in selected.items():
        if kind not in SCHEDULE_INTERVALS:
            raise ValueError("UNSUPPORTED_SCHEDULED_TASK")
        if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or seconds < 60:
            raise ValueError("INVALID_SCHEDULE_INTERVAL")

    now = now.astimezone(timezone.utc)
    created = []

    with core.lock:
        data = json.loads(core.tasks_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("tasks"), list):
            raise RuntimeError("INVALID_TASK_DATABASE")

        tasks = data["tasks"]
        for kind, interval in selected.items():
            if any(
                isinstance(task, dict)
                and task.get("kind") == kind
                and task.get("status") in {"QUEUED", "RUNNING"}
                for task in tasks
            ):
                continue

            timestamps = []
            for task in tasks:
                if not isinstance(task, dict) or task.get("kind") != kind:
                    continue
                value = task.get("created_at")
                if not isinstance(value, str):
                    continue
                try:
                    parsed = datetime.fromisoformat(value)
                    if parsed.tzinfo is not None:
                        timestamps.append(parsed)
                except ValueError:
                    continue

            last_created = max(timestamps) if timestamps else None
            due = (
                last_created is None
                or (now - last_created).total_seconds() >= interval
            )
            if due:
                task = core.submit(
                    kind,
                    source="IAO_PERIODIC_SCHEDULER",
                    created_at=now,
                )
                tasks.append(task)
                created.append({"id": task["id"], "kind": kind})

    return created
