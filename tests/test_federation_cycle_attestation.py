from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.federation_cycle_attestation import (
    build_cycle_attestation,
    verify_cycle_attestation,
    persist_cycle_evidence,
)


def sample_report():
    return {
        "schema": "IAOGPT_LIBP2P_FEDERATION_V1",
        "cycle": {"cycle_id": "cycle-0001", "new_members_admitted": 1},
        "cycle_attestation_status": "SIGNED_LOCAL_NODE_REPORT",
        "cycle_evidence_gate": {
            "status": "BLOCKED",
            "gates": {"remote_replication": {"status": "BLOCKED"}},
        },
    }


def test_cycle_report_attestation_verifies_exact_report_and_peer_identity():
    key = Ed25519PrivateKey.generate()
    report = sample_report()
    attestation = build_cycle_attestation(
        report, key, peer_id="12D3KooWIndependentPeerIdentity", issued_at=1700000000,
    )
    verified = verify_cycle_attestation(
        report, attestation, expected_peer_id="12D3KooWIndependentPeerIdentity",
    )
    assert verified["cycle_id"] == "cycle-0001"
    assert verified["node_id"] == attestation["node_id"]
    assert verified["attestation_scope"] == (
        "SELF_SIGNED_LOCAL_CYCLE_REPORT_NOT_REMOTE_PEER_ATTESTATION"
    )


def test_cycle_report_attestation_rejects_tampered_report():
    key = Ed25519PrivateKey.generate()
    report = sample_report()
    attestation = build_cycle_attestation(
        report, key, peer_id="12D3KooWIndependentPeerIdentity", issued_at=1700000000,
    )
    tampered = copy.deepcopy(report)
    tampered["cycle_evidence_gate"]["status"] = "PASS"
    with pytest.raises(ValueError, match="FEDERATION_CYCLE_ATTESTATION_BINDING_INVALID"):
        verify_cycle_attestation(tampered, attestation)


def test_cycle_report_attestation_rejects_wrong_expected_peer():
    key = Ed25519PrivateKey.generate()
    report = sample_report()
    attestation = build_cycle_attestation(
        report, key, peer_id="12D3KooWIndependentPeerIdentity", issued_at=1700000000,
    )
    with pytest.raises(ValueError, match="FEDERATION_CYCLE_ATTESTATION_BINDING_INVALID"):
        verify_cycle_attestation(report, attestation, expected_peer_id="another-peer")


def test_cycle_report_attestation_rejects_modified_signature():
    key = Ed25519PrivateKey.generate()
    report = sample_report()
    attestation = build_cycle_attestation(
        report, key, peer_id="12D3KooWIndependentPeerIdentity", issued_at=1700000000,
    )
    attestation["signature"] = "00" * 64
    with pytest.raises(ValueError, match="FEDERATION_CYCLE_ATTESTATION_SIGNATURE_INVALID"):
        verify_cycle_attestation(report, attestation)


def test_cycle_report_attestation_requires_cycle_id():
    key = Ed25519PrivateKey.generate()
    with pytest.raises(ValueError, match="FEDERATION_CYCLE_ATTESTATION_CYCLE_ID_MISSING"):
        build_cycle_attestation({"cycle": {}}, key, peer_id="peer-1")



def test_each_signed_cycle_is_archived_immutably_and_indexed_once(tmp_path):
    key = Ed25519PrivateKey.generate()
    report = sample_report()
    report["cycle_attestation"] = build_cycle_attestation(
        report, key, peer_id="12D3KooWIndependentPeerIdentity", issued_at=1700000000,
    )
    first = persist_cycle_evidence(report, tmp_path)
    second = persist_cycle_evidence(report, tmp_path)
    assert first["status"] == "ARCHIVED_AND_ATTESTED"
    assert second["status"] == "ARCHIVED_AND_ATTESTED"
    archived = json.loads(Path(first["report_file"]).read_text(encoding="utf-8"))
    verified = verify_cycle_attestation(
        archived, archived["cycle_attestation"],
        expected_peer_id="12D3KooWIndependentPeerIdentity",
    )
    assert verified["cycle_id"] == "cycle-0001"
    with open(first["attestation_index"], encoding="utf-8") as stream:
        entries = [json.loads(line) for line in stream if line.strip()]
    assert len(entries) == 1
    assert entries[0]["cycle_id"] == "cycle-0001"
    assert entries[0]["report_sha256"] == verified["report_sha256"]
