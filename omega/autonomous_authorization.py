"""Deterministic, node-local automatic authorization for bounded IAOGPT actions.

The language model is never an authority. This policy grants routine actions
automatically, requires independent peer quorum for release promotion, and
always denies live activation until a separately qualified supervisor exists.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

READ_ONLY = frozenset({
    "self_check", "capability_scan", "improvement_plan", "architecture_review",
    "decentralization_audit", "peer_resilience", "dht_durability", "tor_privacy",
    "android_recovery", "identity_security", "resource_efficiency", "repair_proposal",
    "distributed_storage", "distributed_compute", "peer_discovery", "transport_failover",
    "capability_federation", "privacy_preserving", "dht_republication", "android_sync",
    "zero_central_dependency", "peer_recovery_check",
})
QUARANTINE = frozenset({"stage_code_repair", "validate_code_repair", "rollback_code_repair", "run_isolated_repair_tests"})
PROMOTION = "peer_promotion_check"
GITHUB_AUTOMATION = frozenset({"github_auto_merge_scan"})
LIVE_ACTIVATION = frozenset({"activate_release", "switch_active_release", "restart_with_release"})


@dataclass(frozen=True)
class AuthorizationDecision:
    allowed: bool
    mode: str
    reason: str


class AutonomousAuthorizationPolicy:
    """Local policy; no coordinator, remote API or model-generated override."""

    def __init__(self, source_root: str | Path, state_root: str | Path, *, repair_workspace: str | Path | None = None, quorum: int = 2):
        self.source_root = Path(source_root).expanduser().resolve()
        self.state_root = Path(state_root).expanduser().resolve()
        if (self.source_root == self.state_root or self.source_root in self.state_root.parents
                or self.state_root in self.source_root.parents):
            raise ValueError("AUTOAUTH_STATE_MUST_BE_OUTSIDE_SOURCE_TREE")
        self.repair_workspace = Path(repair_workspace).expanduser() if repair_workspace else self.state_root / "repair-workspace"
        if self.repair_workspace.is_symlink():
            raise ValueError("AUTOAUTH_WORKSPACE_SYMLINK")
        self.repair_workspace = self.repair_workspace.resolve()
        if (self.repair_workspace == self.source_root
                or self.source_root in self.repair_workspace.parents
                or self.repair_workspace in self.source_root.parents):
            raise ValueError("AUTOAUTH_WORKSPACE_MUST_BE_OUTSIDE_SOURCE_TREE")
        if isinstance(quorum, bool) or not isinstance(quorum, int) or not 2 <= quorum <= 20:
            raise ValueError("AUTOAUTH_QUORUM_INVALID")
        self.quorum = quorum

    def authorize(self, action: str, payload: Mapping[str, Any]) -> AuthorizationDecision:
        if action in READ_ONLY:
            return AuthorizationDecision(True, "AUTOMATIC_LOCAL", "READ_ONLY_ACTION")
        if action in QUARANTINE:
            workspace = self.repair_workspace
            if workspace.is_symlink():
                return AuthorizationDecision(False, "DENY", "QUARANTINE_WORKSPACE_SYMLINK")
            resolved = workspace.resolve()
            if resolved == self.source_root or self.source_root in resolved.parents:
                return AuthorizationDecision(False, "DENY", "QUARANTINE_INSIDE_ACTIVE_SOURCE")
            return AuthorizationDecision(True, "AUTOMATIC_BOUNDED", "QUARANTINED_REVERSIBLE_ACTION")
        if action in GITHUB_AUTOMATION:
            return AuthorizationDecision(True, "AUTOMATIC_BOUNDED", "FAIL_CLOSED_GITHUB_AUTO_MERGE_POLICY")
        if action == PROMOTION:
            return AuthorizationDecision(
                True, "AUTOMATIC_PEER_QUORUM",
                f"LOCAL_TRUSTED_PEER_QUORUM_REQUIRED:{self.quorum}",
            )
        if action in LIVE_ACTIVATION:
            return AuthorizationDecision(False, "DENY", "LIVE_ACTIVATION_SUPERVISOR_NOT_QUALIFIED")
        return AuthorizationDecision(False, "DENY", "ACTION_NOT_AUTOMATICALLY_AUTHORIZABLE")
