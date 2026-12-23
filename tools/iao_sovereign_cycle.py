#!/usr/bin/env python3
"""Evidence-bounded bridge from public P2P observations to sovereign nuclei.

This is a single, finite cycle invoked by an existing runner. It never starts
workers, enrolls peers, transfers memory, installs replicas, or activates code.
GitHub-run evidence is explicitly marked ephemeral and unsigned.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
import sys
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from omega.sovereign_digital_brain import SovereignDigitalBrain
from omega.sovereign_epistemic_engine import SovereignEpistemicEngine
from omega.sovereign_cycle_network import execute_network_stage

SCHEMA = "IAOGPT_SOVEREIGN_CONTINUOUS_CYCLE_V1"


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def _discovery_summary(value: dict[str, Any]) -> dict[str, Any]:
    return {
        "status": str(value.get("status", "UNKNOWN"))[:80],
        "connected_bootstrappers": _count(value.get("connected_bootstrappers")),
        "routing_peers_discovered": _count(value.get("routing_peers_discovered")),
        "persisted_new_peers": _count(value.get("persisted_new_peers")),
        "connection_probe_attempted": _count(value.get("connection_probe_attempted")),
        "authenticated_connections": _count(value.get("authenticated_connections")),
        "connection_probe_failures": _count(value.get("connection_probe_failures")),
        "verified_connections_count": (
            len(value.get("verified_connections"))
            if isinstance(value.get("verified_connections"), list) else 0
        ),
        "discovery_only": value.get("discovery_only") is True,
        "enrollment_performed": value.get("enrollment_performed") is True,
        "application_messages_exchanged": value.get("application_messages_exchanged") is True,
    }


def _count(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def run_cycle(discovery_report: Path, output_dir: Path, *,
              run_id: str = "local", commit_sha: str = "unknown") -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    observed_at = datetime.now(timezone.utc).isoformat()
    report: dict[str, Any] = {
        "schema": SCHEMA,
        "observed_at": observed_at,
        "execution_context": "EPHEMERAL_RUNNER_OR_LOCAL_INVOCATION",
        "source": {"run_id": str(run_id), "commit_sha": str(commit_sha)},
        "source_evidence": {"status": "BLOCKED", "sha256": None},
        "nuclei": {},
        "sovereignty": {
            "central_coordinator_required": False,
            "background_worker_started": False,
            "remote_code_executed": False,
            "capabilities_granted": [],
            "global_mesh_claim": False,
        },
    }

    try:
        raw = discovery_report.read_bytes()
        discovery = json.loads(raw)
        if not isinstance(discovery, dict) or discovery.get("schema") != "IAOGPT_PUBLIC_P2P_DISCOVERY_SMOKE_V1":
            raise ValueError("DISCOVERY_REPORT_SCHEMA_INVALID")
    except FileNotFoundError:
        report["source_evidence"]["reason"] = "DISCOVERY_REPORT_NOT_CREATED"
        report["nuclei"] = _blocked_nuclei("DISCOVERY_EVIDENCE_UNAVAILABLE")
        return _write_report(report, output_dir)
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        report["source_evidence"]["reason"] = (
            str(exc) if str(exc) == "DISCOVERY_REPORT_SCHEMA_INVALID"
            else "DISCOVERY_REPORT_UNREADABLE"
        )
        report["nuclei"] = _blocked_nuclei(report["source_evidence"]["reason"])
        return _write_report(report, output_dir)

    summary = _discovery_summary(discovery)
    try:
        network_execution = execute_network_stage(discovery)
    except Exception as exc:
        # The optional network stage must never interrupt the existing evidence cycle.
        network_execution = {
            "status": "BLOCKED_OPTIONAL_STAGE_ERROR",
            "reason": type(exc).__name__,
            "attempted": 0,
            "admitted": 0,
            "encrypted_probe_receipts": 0,
            "durable_replication_verified": False,
            "source_loss_recovery_verified": False,
        }
    report["network_execution"] = network_execution
    report["source_evidence"] = {
        "status": "OBSERVED_NOT_ATTESTED",
        "sha256": hashlib.sha256(raw).hexdigest(),
        "kind": "PUBLIC_DHT_DISCOVERY_OBSERVATION",
        "signature_verified": False,
        "summary": summary,
    }

    state_db = output_dir / "sovereign-cycle.sqlite3"
    epistemic = SovereignEpistemicEngine(state_db.with_name("epistemic.sqlite3"))
    brain = SovereignDigitalBrain(state_db, epistemic)
    source_id = f"github-actions:{run_id}:{commit_sha}"[:200]
    observation = brain.perceive(
        "A public P2P discovery observation was produced by a bounded IAOGPT probe.",
        {
            "relation": "context",
            "kind": "observation",
            "source_id": source_id,
            "independence_group": f"ephemeral-run:{run_id}"[:200],
            "signature_valid": False,
            "payload": summary,
        },
    )
    assessment = brain.assess(observation["claim_id"])
    proposal = brain.propose(
        observation["claim_id"],
        "Evaluate the observed discovery and close evidence gaps without promoting untrusted peers.",
        action=(
            "Review this unsigned, ephemeral discovery observation. Require independently "
            "pinned peer identity, bilateral consent, signed application messages, durable "
            "replication receipts and independent recovery evidence before any operational claim."
        ),
        required_capabilities=["evidence.read"],
    )

    autonomy = brain.autonomy.status()
    identity_ready = (
        autonomy.get("live_p2p_transport") == "ATTESTED"
        and autonomy.get("independent_persistent_replica_count") not in
        ("NOT_ATTESTED", "NOT_VERIFIED", None, 0)
    )
    report["nuclei"] = {
        "discovery": {
            "status": "OBSERVED_NOT_ADMITTED",
            "metrics": summary,
            "authenticated_transport_is_not_consent": True,
        },
        "distributed_memory": {
            "status": "BLOCKED_LOCAL_SIGNING_IDENTITY_REQUIRED",
            "snapshot_exported": False,
            "snapshot_imported": False,
        },
        "autonomous_replication": {
            "status": "NOT_VERIFIED_REMOTE_DURABLE_SHARD_STORE",
            "bundle_transferred": False,
            "bundle_installed": False,
            "durable_replication_verified": False,
        },
        "self_improvement": {
            "status": proposal["status"],
            "proposal_id": proposal["proposal_id"],
            "evidence_status": assessment["status"],
            "execution": "DENIED",
        },
        "self_expansion": {
            "status": (
                "BILATERAL_CONSENT_EXCHANGE_ONLY"
                if network_execution.get("admitted", 0) > 0
                else network_execution["status"]
            ),
            "new_peers_admitted": network_execution.get("admitted", 0),
        },
        "recovery": {
            "status": "SOURCE_LOSS_RECOVERY_NOT_VERIFIED",
            "independent_recovery_verified": False,
        },
        "bilateral_peer_exchange": {
            "status": network_execution["status"],
            "admitted_peers": network_execution.get("admitted", 0),
            "encrypted_probe_receipts": network_execution.get("encrypted_probe_receipts", 0),
            "synthetic_probe_only": True,
        },
        "independent_mesh": {
            "status": "NOT_ATTESTED",
            "identity_and_replica_gate": "PASS" if identity_ready else "NOT_CONFIGURED_OR_NOT_ATTESTED",
        },
    }
    report["brain"] = {
        "claim_id": observation["claim_id"],
        "assessment": assessment["status"],
        "proposal_id": proposal["proposal_id"],
        "proposal_status": proposal["status"],
        "autonomy_status": autonomy,
    }
    report["sovereignty"]["evidence_semantics"] = (
        "GitHub Actions output is temporary observation only; it is not a persistent peer, "
        "independent signature, node admission, distributed-memory sync, or 24/7 runtime."
    )
    return _write_report(report, output_dir)


def _blocked_nuclei(reason: str) -> dict[str, Any]:
    return {
        name: {"status": reason}
        for name in (
            "discovery", "distributed_memory", "autonomous_replication",
            "self_improvement", "self_expansion", "recovery", "independent_mesh",
        )
    }


def _write_report(report: dict[str, Any], output_dir: Path) -> dict[str, Any]:
    report["receipt_sha256"] = digest(report)
    target = output_dir / "sovereign-cycle-report.json"
    target.write_text(json.dumps(report, sort_keys=True, indent=2,
                                 ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({
        "schema": report["schema"],
        "source_evidence": report["source_evidence"]["status"],
        "receipt_sha256": report["receipt_sha256"],
        "report": str(target),
        "global_mesh_claim": False,
    }, sort_keys=True))
    return report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--discovery-report", type=Path,
                        default=Path("artifacts/p2p-public-discovery.json"))
    parser.add_argument("--output-dir", type=Path,
                        default=Path("artifacts/sovereign-cycle"))
    parser.add_argument("--run-id", default=os.environ.get("GITHUB_RUN_ID", "local"))
    parser.add_argument("--commit-sha", default=os.environ.get("GITHUB_SHA", "unknown"))
    args = parser.parse_args()
    run_cycle(args.discovery_report, args.output_dir,
              run_id=args.run_id, commit_sha=args.commit_sha)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
