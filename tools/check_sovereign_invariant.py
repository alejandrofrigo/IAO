"""Guard permanent IAOGPT principles and the minimum sovereign architecture contract."""
from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
ADR = ROOT / "docs/ADR-024-sovereign-digital-only-invariant.md"
FIVE = ROOT / "docs/IAOGPT_FIVE_PERMANENT_CRITERIA.md"
AUDIT = ROOT / "scripts/replica_recurring_audit.py"
DECENTRALIZED_ONLY = ROOT / "docs/architecture/IAOGPT_DECENTRALIZED_ONLY_FEDERATION.md"
LEGACY_DISCOVERY = ROOT / "omega/federation_discovery_engine.py"
LEGACY_REGISTRY = ROOT / "omega/federation_registry_api.py"
LEGACY_COORDINATOR = ROOT / "omega/central_coordinator.py"

FIVE_CRITERIA = (
    "IAOGPT_CRITERION_DECENTRALIZED",
    "IAOGPT_CRITERION_FLEXIBLE",
    "IAOGPT_CRITERION_AUTONOMOUS",
    "IAOGPT_CRITERION_SELF_EVOLVING",
    "IAOGPT_CRITERION_IMMUTABLE",
)
REQUIRED_CONTRACT = (
    "MUST remain a 100% digital and 100% decentralized system",
    "MUST adapt to heterogeneous peers",
    "MUST autonomously discover, evaluate, schedule, execute",
    "MUST continuously detect limitations",
    "MUST NOT be removed, weakened, made conditional",
    "MUST reject a change that removes this contract",
    "detect → propose → isolate → test → validate → authorize → activate → observe → rollback/retry",
    "NOT_ATTESTED/BLOCKED, never PASS",
)


def main() -> int:
    errors: list[str] = []

    if not FIVE.is_file():
        errors.append("FIVE_PERMANENT_CRITERIA_CONTRACT_MISSING")
        five = ""
    else:
        five = FIVE.read_text(encoding="utf-8")
        for criterion in FIVE_CRITERIA:
            if criterion not in five:
                errors.append(f"PERMANENT_CRITERION_MISSING:{criterion}")
        for phrase in REQUIRED_CONTRACT:
            if phrase not in five:
                errors.append(f"PERMANENT_CONTRACT_RULE_MISSING:{phrase}")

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

    if not DECENTRALIZED_ONLY.is_file():
        errors.append("DECENTRALIZED_ONLY_FEDERATION_CONTRACT_MISSING")
        decentralized_contract = ""
    else:
        decentralized_contract = DECENTRALIZED_ONLY.read_text(encoding="utf-8")
        for phrase in (
            "one operating model: decentralized peer-to-peer",
            "A centralized mode or centralized fallback is forbidden.",
            "Kademlia DHT",
            "DANTE-inspired local reconnection",
            "Vault-style gossip",
            "MUST NOT switch to a central registry",
            "omega/federation_discovery_engine.py",
            "omega/federation_registry_api.py",
            "vercel.json",
            "render.production.yaml",
            "deploy-cloud-run.yml",
            "Full decentralized operation is accredited only when",
        ):
            if phrase not in decentralized_contract:
                errors.append(f"DECENTRALIZED_ONLY_CONTRACT_RULE_MISSING:{phrase}")

    for path, forbidden in (
        (LEGACY_DISCOVERY, ("urllib.request", "raw.githubusercontent.com", "api.github.com", "connector.fetch")),
        (LEGACY_REGISTRY, ("urllib.request", "urlopen", "federation_discovery_engine")),
    ):
        if not path.is_file():
            errors.append(f"LEGACY_CENTRAL_PATH_FILE_MISSING:{path.relative_to(ROOT)}")
            continue
        source = path.read_text(encoding="utf-8")
        for marker in forbidden:
            if marker in source:
                errors.append(f"CENTRAL_REGISTRY_PATH_REINTRODUCED:{path.relative_to(ROOT)}:{marker}")

    if not LEGACY_COORDINATOR.is_file():
        errors.append("LEGACY_CENTRAL_COORDINATOR_FILE_MISSING")
    else:
        coordinator = LEGACY_COORDINATOR.read_text(encoding="utf-8")
        if "CENTRAL_COORDINATOR_FORBIDDEN_DECENTRALIZED_ONLY" not in coordinator:
            errors.append("LEGACY_CENTRAL_COORDINATOR_NOT_DISABLED")
        for marker in ("while True", "/proc", "subprocess", "control_plane", "importlib"):
            if marker in coordinator:
                errors.append(f"CENTRAL_COORDINATOR_RUNTIME_REINTRODUCED:{marker}")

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
    print("Scope: five permanent criteria, ADR-024, decentralized-only federation contract, and libp2p-only recurring replica audit baseline.")
    print("Boundary: this static guard does not prove live peers, replication, or mesh autonomy.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
