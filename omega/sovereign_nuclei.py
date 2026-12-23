"""Auditable inventory of IAOGPT's sovereign digital nuclei.

This registry connects existing subsystems to the sovereign brain without
starting workers, importing optional transports, granting capabilities, or
claiming live multi-node operation. It is deliberately descriptive.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

POLICY_VERSION = "IAOGPT_SOVEREIGN_NUCLEI_REGISTRY_V1"
ROOT = Path(__file__).resolve().parent.parent

# Maturity describes code-level integration only. It is not runtime attestation.
NUCLEI: tuple[dict[str, Any], ...] = (
    {
        "id": "reasoning_planning",
        "purpose": "Local perception, evidence assessment, objective planning",
        "components": ("omega/sovereign_digital_brain.py", "omega/task_planner.py"),
        "maturity": "LOCAL_FOUNDATION",
        "limits": ("No autonomous proposal execution", "No distributed inference proof"),
    },
    {
        "id": "distributed_memory",
        "purpose": "Node-local evidence, knowledge and durable memory foundations",
        "components": ("omega/sovereign_epistemic_engine.py", "omega/knowledge_store.py",
                       "omega/federation_replication.py", "omega/sovereign_autonomy.py"),
        "maturity": "PARTIAL",
        "limits": ("Cross-node memory synchronization is not end-to-end verified",
                   "No global memory authority or consensus"),
    },
    {
        "id": "identity_security",
        "purpose": "Peer identity, cryptographic proof and admission safeguards",
        "components": ("omega/federation_identity.py", "omega/federation_crypto.py",
                       "omega/operator_identity.py"),
        "maturity": "LOCAL_FOUNDATION",
        "limits": ("Independent persistent peer operation is not attested here"),
    },
    {
        "id": "open_internet_discovery",
        "purpose": "Optional public-source and P2P peer discovery",
        "components": ("omega/external_network.py", "omega/libp2p_discovery.py"),
        "maturity": "PARTIAL",
        "limits": ("Depends on locally available transports and reachable peers",
                   "Discovery is not admission or proof of connectivity"),
    },
    {
        "id": "autonomous_replication",
        "purpose": "Durable peer-to-peer replication and independent replica state",
        "components": ("omega/federation_replication.py", "omega/edge_replication.py",
                       "omega/durable_federated_backend.py", "omega/sovereign_autonomy.py"),
        "maturity": "PARTIAL",
        "limits": ("End-to-end transport wiring and independent persistent replicas remain unverified"),
    },
    {
        "id": "recovery_resilience",
        "purpose": "Independent peer recovery, integrity checks and restart-safe state",
        "components": ("omega/independent_peer_recovery.py",
                       "omega/independent_recovery_cycle.py",
                       "omega/federated_durable_fencing.py"),
        "maturity": "LOCAL_FOUNDATION",
        "limits": ("Real recovery between independently operated persistent nodes is unverified"),
    },
    {
        "id": "self_improvement",
        "purpose": "Evidence-driven gap detection, isolated proposal and validation",
        "components": ("omega/self_evolution.py", "omega/self_evolution_runtime.py",
                       "omega/evolution.py", "omega/sovereign_autonomy.py"),
        "maturity": "PARTIAL",
        "limits": ("Production activation and independent peer validation are not enabled"),
    },
    {
        "id": "self_expansion",
        "purpose": "Discover and incorporate independently operated resources",
        "components": ("omega/external_network.py", "omega/federation_autonomous.py",
                       "omega/federation_candidate_discovery.py", "omega/sovereign_autonomy.py"),
        "maturity": "PARTIAL",
        "limits": ("Discovery/admission paths do not prove a persistent global network"),
    },
    {
        "id": "federated_consensus",
        "purpose": "Distributed voting, quorum and conflict handling foundations",
        "components": ("omega/federated_consensus.py",
                       "omega/federated_consensus_voter.py",
                       "omega/federated_quorum_round.py"),
        "maturity": "LOCAL_FOUNDATION",
        "limits": ("No global quorum is assumed; independent fault domains must be proven"),
    },
    {
        "id": "governed_execution",
        "purpose": "Capability-bounded dispatch and authorization gates",
        "components": ("omega/federated_execution.py",
                       "omega/autonomous_authorization.py",
                       "omega/sovereign_change_gate.py"),
        "maturity": "GATED",
        "limits": ("Brain proposals remain non-executable; no new capability is granted"),
    },
    {
        "id": "federated_intelligence",
        "purpose": "Peer-assisted knowledge and inference exchange",
        "components": ("omega/federation_llm.py", "omega/federation_gpt_endpoint.py",
                       "omega/federation_libp2p_llm.py"),
        "maturity": "PARTIAL",
        "limits": ("Distributed inference and provider-independent operation are unverified"),
    },
    {
        "id": "distributed_compute",
        "purpose": "Policy-bounded work distribution across independent nodes",
        "components": ("omega/federated_execution.py", "omega/federation.py",
                       "omega/task_worker.py"),
        "maturity": "GATED",
        "limits": ("No unrestricted remote execution; real multi-node task execution is unverified"),
    },
)

_ALLOWED_MATURITY = frozenset({"LOCAL_FOUNDATION", "PARTIAL", "GATED", "NOT_IMPLEMENTED"})


def inventory() -> dict[str, Any]:
    """Return code presence and explicit evidence gaps without activating anything."""
    entries = []
    for nucleus in NUCLEI:
        present = [path for path in nucleus["components"] if (ROOT / path).is_file()]
        missing = [path for path in nucleus["components"] if path not in present]
        maturity = nucleus["maturity"]
        if maturity not in _ALLOWED_MATURITY:
            raise RuntimeError("NUCLEUS_MATURITY_POLICY_INVALID")
        entries.append({
            "id": nucleus["id"],
            "purpose": nucleus["purpose"],
            "maturity": maturity,
            "components_present": present,
            "components_missing": missing,
            "code_presence": "COMPLETE" if not missing else ("PARTIAL" if present else "MISSING"),
            "operational_verification": "NOT_ATTESTED",
            "multi_node_verification": "NOT_VERIFIED",
            "limits": list(nucleus["limits"]),
        })
    return {
        "policy": POLICY_VERSION,
        "count": len(entries),
        "nuclei": entries,
        "execution": "DISABLED",
        "capability_grants": "NONE",
        "central_coordinator_required": False,
        "global_mesh_claim": False,
    }
