#!/usr/bin/env python3
"""Turn bounded P2P discovery observations into reviewable improvement proposals."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
from typing import Any


def build_proposal(evidence: dict[str, Any]) -> dict[str, Any]:
    if evidence.get("schema") != "iaogpt.federation-evidence-inbox.v1":
        raise ValueError("EVIDENCE_SCHEMA_MISMATCH")
    observation = evidence.get("observation")
    if not isinstance(observation, dict):
        raise ValueError("EVIDENCE_OBSERVATION_MISSING")

    def count(name: str) -> int:
        value = observation.get(name, 0)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ValueError(f"INVALID_METRIC:{name}")
        return value

    discovered = count("routing_peers_discovered")
    persisted = count("persisted_new_peers")
    connected = count("connected_bootstrappers")
    attempted = count("connection_probe_attempted")
    authenticated = count("authenticated_connections")
    failures = count("connection_probe_failures")
    unsupported = count("unsupported_transport_addresses")
    proposals: list[dict[str, str]] = []

    def add(priority: str, key: str, title: str, rationale: str, next_step: str) -> None:
        proposals.append({"priority": priority, "key": key, "title": title,
                          "evidence": rationale, "recommended_change": next_step})

    if discovered == 0:
        add("P1", "public-discovery-zero-peers", "Improve public libp2p discovery coverage",
            "The observation contains zero routing peers; this does not prove no peers exist globally.",
            "Add transport-independent DHT diagnostics, bootstrap diversity checks, and repeatable public reachability tests.")
    if discovered > 0 and authenticated == 0:
        add("P1", "discovered-peer-authentication", "Improve authenticated connection qualification",
            f"{discovered} routing candidates were observed but no authenticated connection was recorded.",
            "Add per-address dial outcomes, protocol negotiation diagnostics, and signed identity binding tests.")
    if failures > 0 or unsupported > 0:
        add("P1", "transport-failure-classification", "Improve transport failure classification",
            f"Observed {failures} connection probe failures and {unsupported} unsupported addresses.",
            "Classify failures by transport and network condition; retain bounded, privacy-safe diagnostic evidence.")
    if authenticated > 0:
        add("P2", "consent-gated-federation", "Advance signed consent-gated federation",
            f"{authenticated} authenticated transport observations were recorded; transport authentication is not participant consent.",
            "Exercise bidirectional Ed25519 identity binding and explicit signed consent before membership or capability grants.")
    admission = evidence.get("federation_admission", {})
    if not isinstance(admission, dict) or admission.get("replication_receipts_verified") is not True:
        add("P2", "independent-replication-receipts", "Qualify persistent replication receipts",
            "The source evidence does not verify remote replication receipts or source-loss recovery.",
            "Add independent-peer storage receipt verification and a separate source-offline recovery qualification.")
    if not proposals:
        add("P3", "maintain-regression-coverage", "Maintain federation regression coverage",
            f"Discovery recorded {discovered} candidates, {connected} bootstrap connections and {authenticated} authenticated connections.",
            "Keep recurring regression tests for discovery, consent, message exchange, replication and recovery; do not infer global autonomy.")

    source = evidence.get("source", {})
    if not isinstance(source, dict):
        raise ValueError("EVIDENCE_SOURCE_INVALID")
    fingerprint_input = {
        "source_run_id": str(source.get("run_id", "")),
        "source_sha": str(source.get("commit_sha", "")),
        "metrics": {"discovered": discovered, "persisted": persisted, "connected": connected,
                    "attempted": attempted, "authenticated": authenticated,
                    "failures": failures, "unsupported": unsupported},
        "proposal_keys": [item["key"] for item in proposals],
    }
    fingerprint = hashlib.sha256(json.dumps(
        fingerprint_input, sort_keys=True, separators=(",", ":")
    ).encode()).hexdigest()
    return {
        "schema": "iaogpt.evidence-driven-improvement-proposal.v1",
        "decision": "PROPOSAL_ONLY_REQUIRES_CODE_REVIEW_AND_CI",
        "fingerprint": fingerprint,
        "source": source,
        "metrics": fingerprint_input["metrics"],
        "proposals": proposals,
        "safety_boundary": {"source_code_modified": False, "pull_request_created": False,
                            "peer_enrollment_performed": False, "capabilities_granted": False,
                            "remote_code_executed": False, "worldwide_autonomy_proven": False},
    }


def render_markdown(proposal: dict[str, Any]) -> str:
    lines = ["# IAOGPT evidence-driven improvement proposal", "",
             f"- Decision: \`{proposal['decision']}\`",
             f"- Fingerprint: \`{proposal['fingerprint']}\`",
             f"- Source run: \`{proposal['source'].get('run_id', '')}\`",
             f"- Source SHA: \`{proposal['source'].get('commit_sha', '')}\`",
             "", "## Observed metrics", ""]
    lines.extend(f"- {key}: **{value}**" for key, value in proposal["metrics"].items())
    lines.extend(["", "## Proposed improvements", ""])
    for item in proposal["proposals"]:
        lines.extend([f"### {item['priority']} — {item['title']}", "",
                      f"- Evidence: {item['evidence']}",
                      f"- Recommended change: {item['recommended_change']}",
                      f"- Key: \`{item['key']}\`", ""])
    lines.extend(["## Guardrails", "",
        "This report is a proposal, not a code change or approval. Code review and required CI remain mandatory.",
        "Discovery, transport authentication, and CI success do not prove consent, persistent replication, source-loss recovery, or worldwide autonomy.", ""])
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--json-output", required=True)
    parser.add_argument("--markdown-output", required=True)
    args = parser.parse_args()
    evidence = json.loads(Path(args.input).read_text(encoding="utf-8"))
    proposal = build_proposal(evidence)
    json_path, markdown_path = Path(args.json_output), Path(args.markdown_output)
    json_path.parent.mkdir(parents=True, exist_ok=True)
    markdown_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(proposal, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    markdown_path.write_text(render_markdown(proposal), encoding="utf-8")
    print(json.dumps({"status": "PROPOSAL_GENERATED", "fingerprint": proposal["fingerprint"],
                      "proposal_count": len(proposal["proposals"]), "decision": proposal["decision"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
