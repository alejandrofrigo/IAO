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
    """Derive safe next-cycle actions from durable queue pressure and failures."""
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
    failure_classes = {
        name: counts.get(f"FAILURE_{name}", 0)
        for name in ("TRANSPORT", "PROTOCOL", "IDENTITY", "CONSENT", "OTHER")
    }
    dominant_failure = max(failure_classes, key=lambda name: (failure_classes[name], name))
    if not any(failure_classes.values()):
        recovery_focus = "EXPAND_PERMISSIONLESS_DISCOVERY"
    else:
        recovery_focus = {
            "TRANSPORT": "REFRESH_DIALABLE_ADDRESSES_AND_RETRY",
            "PROTOCOL": "RUN_SIGNED_INTEROPERABILITY_PREFLIGHT",
            "IDENTITY": "REVERIFY_ED25519_IDENTITY",
            "CONSENT": "HONOR_REMOTE_CONSENT_AND_BACKOFF",
            "OTHER": "RETRY_WITH_BOUNDED_DIAGNOSTICS",
        }[dominant_failure]
    if not local_consent:
        action = "WAIT_FOR_LOCAL_ADMISSION_POLICY"
        batch_limit = 0
    elif pending:
        action = "PROCESS_DUE_ADMISSION_CANDIDATES"
        # Reduce pressure when transport errors dominate; queue backoff remains authoritative.
        effective_capacity = (
            max(1, capacity // 2)
            if capacity > 0 and failure_classes["TRANSPORT"] > failure_classes["PROTOCOL"]
            and failure_classes["TRANSPORT"] > 0
            else capacity
        )
        batch_limit = min(
            effective_capacity,
            max(1, min(pending, max(4, pending // 2))),
        ) if effective_capacity else 0
    else:
        action = "DISCOVER_AND_QUEUE_NEW_CANDIDATES"
        batch_limit = 0
    return {
        "schema": "IAOGPT_ADMISSION_AUTOPROGRAMMER_V1",
        "mode": "ADAPTIVE_POLICY_SCHEDULER",
        "action": action,
        "queue_pending": pending,
        "queue_status": counts,
        "failure_classes": failure_classes,
        "dominant_failure": dominant_failure if any(failure_classes.values()) else None,
        "recovery_focus": recovery_focus,
        "handshake_capacity": capacity,
        "batch_limit": batch_limit,
        "retry_policy": "DURABLE_FAIR_QUEUE_WITH_EXPONENTIAL_BACKOFF",
        "compatibility_policy": "OPTIONAL_PREFLIGHT_NOT_REQUIRED_FOR_BASIC_MEMBERSHIP",
        "membership_policy": "BILATERAL_ED25519_ACCEPTANCE_REQUIRED",
        "remote_code_execution": False,
        "permission_escalation": False,
        "discovery_is_membership": False,
    }
