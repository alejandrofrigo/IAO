"""Adaptive, policy-bounded planner for recurring permissionless peer admission.

The planner schedules work; it does not grant trust. Discovery remains evidence,
membership still requires the live bilateral Ed25519 admission handshake, and
remote code is never downloaded or executed.
"""
from __future__ import annotations

from typing import Any

MAX_ADMISSION_BATCH = 32


def build_admission_autoprogramming_plan(
    queue_status: Any,
    *,
    local_consent: bool,
    handshake_capacity: int,
) -> dict[str, Any]:
    """Derive the next safe admission actions from durable queue pressure.

    The queue owns fairness and retry backoff. This planner adapts only the
    per-cycle work budget, never trust, permissions, or protocol execution.
    """
    if not isinstance(queue_status, dict):
        queue_status = {}
    counts = {
        str(key): max(0, int(value))
        for key, value in queue_status.items()
        if isinstance(key, str) and isinstance(value, int) and not isinstance(value, bool)
    }
    pending = sum(counts.get(key, 0) for key in (
        "DISCOVERED_UNVERIFIED", "RETRYABLE_FAILURE", "PROTOCOL_VERIFIED",
    ))
    capacity = max(0, min(MAX_ADMISSION_BATCH, int(handshake_capacity)))
    if not local_consent:
        action = "WAIT_FOR_LOCAL_OPERATOR_CONSENT"
        batch_limit = 0
    elif pending:
        action = "PROCESS_DUE_ADMISSION_CANDIDATES"
        # Scale up with backlog, but never exceed the node's live resource budget.
        batch_limit = min(capacity, max(1, min(pending, max(4, pending // 2))))
    else:
        action = "DISCOVER_AND_QUEUE_NEW_CANDIDATES"
        batch_limit = 0
    return {
        "schema": "IAOGPT_ADMISSION_AUTOPROGRAMMER_V1",
        "mode": "ADAPTIVE_POLICY_SCHEDULER",
        "action": action,
        "queue_pending": pending,
        "queue_status": counts,
        "handshake_capacity": capacity,
        "batch_limit": batch_limit,
        "retry_policy": "DURABLE_FAIR_QUEUE_WITH_EXPONENTIAL_BACKOFF",
        "compatibility_policy": "SIGNED_DECLARATIVE_ALLOWLIST_ONLY",
        "membership_policy": "BILATERAL_ED25519_ACCEPTANCE_REQUIRED",
        "remote_code_execution": False,
        "permission_escalation": False,
        "discovery_is_membership": False,
    }
