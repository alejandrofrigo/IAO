"""Guard the minimum repository-level sovereign architecture contract."""
from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
ADR = ROOT / "docs/ADR-024-sovereign-digital-only-invariant.md"
AUDIT = ROOT / "scripts/replica_recurring_audit.py"


def main() -> int:
    errors: list[str] = []
    if not ADR.is_file():
        errors.append("ADR_024_MISSING")
        policy = ""
    else:
        policy = ADR.read_text(encoding="utf-8")
        for phrase in (
            "100% digital and 100% decentralized system",
            "No operating system or device class—including Linux or Android—may be a mandatory sovereign runtime.",
            "The same invariant applies permanently after that exit",
            "Linux servers, Linux hosts or Linux nodes",
            "GitHub Actions runners are ephemeral test workers only",
            "Any code, workflow, dependency, deployment recipe or PR",
            "Known implementation debt (not sovereignty evidence)",
            "omega/federation_discovery.py",
            "omega/peer_gossip_supervisor.py",
        ):
            if phrase not in policy:
                errors.append(f"ADR_024_REQUIRED_RULE_MISSING:{phrase}")

    if not AUDIT.is_file():
        errors.append("SOVEREIGN_REPLICA_AUDIT_MISSING")
        audit = ""
    else:
        audit = AUDIT.read_text(encoding="utf-8")
        if "LIBP2P_PEER_FEDERATION" not in audit:
            errors.append("REPLICA_AUDIT_NOT_LIBP2P")
        if "DISABLED_BY_SOVEREIGN_POLICY" not in audit:
            errors.append("LEGACY_HTTPS_NOT_DISABLED_BY_POLICY")
        if "omega.replica_discovery_http" in audit or "recurring_audit(" in audit:
            errors.append("CENTRAL_HTTPS_AUDIT_ADAPTER_REINTRODUCED")
        if '"host_required": False' not in audit:
            errors.append("LINUX_HOST_MUST_NOT_BE_REQUIRED")

    # Linux and Android remain optional endpoint platforms, never mandatory.
    if "supported mobile participation path remains Android" in policy:
        errors.append("ANDROID_MUST_NOT_BE_A_MANDATORY_ENDPOINT_CLASS")
    if "Linux servers, Linux hosts or Linux nodes" not in policy:
        errors.append("LINUX_INDEPENDENCE_CLAUSE_MISSING")

    if errors:
        print("SOVEREIGN_INVARIANT_GUARD=FAIL")
        for error in errors:
            print(f"- {error}")
        return 1

    print("SOVEREIGN_INVARIANT_GUARD=PASS")
    print("Scope: ADR-024 presence and libp2p-only recurring replica audit baseline.")
    print("Boundary: this static guard does not prove live peers, replication, or mesh autonomy.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
