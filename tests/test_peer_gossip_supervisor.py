import base64
import json
import time
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.peer_gossip_supervisor import PeerGossipSupervisor
from omega.replica_discovery import PROTOCOL, canonical, peer_id_for_public_key


def _record(endpoint: str):
    key = Ed25519PrivateKey.generate()
    public = base64.b64encode(
        key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
    ).decode("ascii")
    now = int(time.time() * 1000)
    body = {
        "protocol": PROTOCOL,
        "peerId": peer_id_for_public_key(public),
        "publicKey": public,
        "endpoint": endpoint,
        "capabilities": ["replica.store", "replica.audit"],
        "issuedAt": now - 1000,
        "expiresAt": now + 60_000,
    }
    return {
        "body": body,
        "publicKey": public,
        "signature": base64.b64encode(key.sign(canonical(body))).decode("ascii"),
    }


def test_supervisor_persists_peer_scores_and_recovers_after_restart(tmp_path):
    record = _record("https://peer.example")
    first = PeerGossipSupervisor(tmp_path, {}, audit_cid="")
    accepted, reason = first.rotation.ingest(record, source="seed-a")
    assert accepted and reason == "PEER_ADDED"
    first.rotation.observe(record["body"]["peerId"], available=True)
    first._persist()

    recovered = PeerGossipSupervisor(tmp_path, {}, audit_cid="")
    peer = recovered.rotation.peers[record["body"]["peerId"]]
    assert peer.endpoint == "https://peer.example"
    assert peer.successes == 1
    assert "seed-a" in peer.sources
    assert peer.score > 0.5


def test_supervisor_writes_durable_audit_history_and_report(tmp_path, monkeypatch):
    first, second = _record("https://one.example"), _record("https://two.example")
    supervisor = PeerGossipSupervisor(
        tmp_path, {}, audit_cid="audit-cid", interval_seconds=5
    )
    supervisor.rotation.ingest(first, source="registry-a")
    supervisor.rotation.ingest(second, source="registry-b")

    monkeypatch.setattr(
        "omega.peer_gossip_supervisor.fetch_json_https",
        lambda url: {"records": []},
    )
    monkeypatch.setattr(
        PeerGossipSupervisor,
        "_fetch_peer_announcements",
        lambda self: [],
    )
    monkeypatch.setattr(
        "omega.peer_gossip_supervisor.audit_discovered_peers",
        lambda peers, cid: [
            {
                "peerId": peer["record"]["body"]["peerId"],
                "endpoint": peer["record"]["body"]["endpoint"],
                "available": True,
                "retentionUntil": int(time.time() * 1000) + 60_000,
                "result": "AUDIT_VERIFIED",
            }
            for peer in peers
        ],
    )
    monkeypatch.setattr(
        "omega.peer_gossip_supervisor.PeerRotation.propagate_over_https",
        lambda self, record, neighbours, hop_limit=4: {
            "sent": len(neighbours), "failed": 0, "skipped": 0
        },
    )

    report = supervisor.run_once()
    assert report["result"] == "DECENTRALIZED_PEER_EVIDENCE_PENDING"
    assert report["transport"] == "LEGACY_HTTPS_COMPATIBILITY_ONLY"
    assert report["evidenceClass"] == "NON_SOVEREIGN_COMPATIBILITY_OBSERVATION"
    assert report["production_gate"] is False
    assert report["discoveredPeers"] == 0
    assert report["auditedPeers"] == report["verifiedPeers"] == 0
    assert report["gossipSent"] == 0
    assert report["legacyHttpsDiscoveredPeers"] == 2
    assert report["legacyHttpsAuditedPeers"] == report["legacyHttpsVerifiedPeers"] == 2
    assert report["legacyHttpsGossipSent"] == 2
    saved = json.loads(supervisor.report_path.read_text(encoding="utf-8"))
    assert saved["verifiedPeers"] == 0
    assert saved["legacyHttpsVerifiedPeers"] == 2

    with supervisor._db() as db:
        assert db.execute("SELECT COUNT(*) FROM peers").fetchone()[0] == 2
        assert db.execute("SELECT COUNT(*) FROM audit_history").fetchone()[0] == 2
        assert db.execute("SELECT COUNT(*) FROM supervisor_runs").fetchone()[0] == 1


def test_supervisor_keeps_blocked_state_without_external_hosts(tmp_path):
    supervisor = PeerGossipSupervisor(tmp_path, {}, audit_cid="")
    report = supervisor.run_once()
    assert report["result"] == "DECENTRALIZED_PEER_EVIDENCE_PENDING"
    assert report["legacyHttpsResult"] == "BLOCKED_HOST_REQUIRED"
    assert report["discoveredPeers"] == 0
    assert report["verifiedPeers"] == 0
    assert report["transport"] == "LEGACY_HTTPS_COMPATIBILITY_ONLY"
