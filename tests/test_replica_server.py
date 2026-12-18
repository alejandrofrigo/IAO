from __future__ import annotations

import base64
import hashlib
import json
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient

from omega.replica_server import create_replica_router


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _author_block() -> dict:
    key = Ed25519PrivateKey.generate()
    public = _b64(key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ))
    payload = b'{"kind":"recovery-test","value":"survives-origin-loss"}'
    cid = _b64(hashlib.sha256(payload).digest())
    metadata = {
        "cid": cid,
        "authorId": _b64(hashlib.sha256(public.encode()).digest()),
        "authorPublicKey": public,
        "size": len(payload),
        "createdAt": 1797472333000,
        "schema": "iaogpt-block-v1",
    }
    signature = _b64(key.sign(json.dumps(
        metadata, ensure_ascii=False, separators=(",", ":")
    ).encode()))
    return {"cid": cid, "bytes": _b64(payload), "metadata": metadata, "signature": signature}


def _client(path: Path) -> TestClient:
    app = FastAPI()
    app.include_router(create_replica_router(path, enabled=True))
    return TestClient(app)


def _verify_receipt(receipt: dict, cid: str) -> None:
    assert receipt["cid"] == cid
    assert receipt["durable"] is True
    assert receipt["retentionUntil"] > receipt["storedAt"]
    public = base64.b64decode(receipt["publicKey"])
    peer_id = _b64(hashlib.sha256(receipt["publicKey"].encode()).digest())
    assert receipt["peerId"] == peer_id
    body = {key: receipt[key] for key in (
        "cid", "peerId", "durable", "retentionUntil", "storedAt"
    )}
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    Ed25519PublicKey.from_public_bytes(public).verify(
        base64.b64decode(receipt["signature"]),
        json.dumps(body, separators=(",", ":")).encode(),
    )


def test_two_persistent_peers_recover_block_after_origin_loss_and_restart(tmp_path):
    block = _author_block()
    cid = block["cid"]
    retention = int(time.time() * 1000) + 60 * 60 * 1000
    peer_b_path = tmp_path / "peer-b"
    peer_c_path = tmp_path / "peer-c"

    with _client(peer_b_path) as peer_b, _client(peer_c_path) as peer_c:
        receipt_b = peer_b.post("/v1/replica/blocks", json={
            "block": block, "retentionUntil": retention, "durable": True
        }).json()
        receipt_c = peer_c.post("/v1/replica/blocks", json={
            "block": block, "retentionUntil": retention, "durable": True
        }).json()
        _verify_receipt(receipt_b, cid)
        _verify_receipt(receipt_c, cid)
        assert receipt_b["peerId"] != receipt_c["peerId"]

    # Simulate the origin disappearing: only the two independent replica
    # directories remain. Recreate both app processes against those volumes.
    with _client(peer_b_path) as restarted_b, _client(peer_c_path) as restarted_c:
        status_b = restarted_b.get("/v1/replica/status").json()
        status_c = restarted_c.get("/v1/replica/status").json()
        assert status_b["peerId"] == receipt_b["peerId"]
        assert status_c["peerId"] == receipt_c["peerId"]
        recovered_b = restarted_b.get(f"/v1/replica/blocks/{cid}")
        recovered_c = restarted_c.get(f"/v1/replica/blocks/{cid}")
        assert recovered_b.status_code == recovered_c.status_code == 200
        assert recovered_b.json() == recovered_c.json() == block


def test_replica_rejects_tampered_content_and_non_durable_claim(tmp_path):
    block = _author_block()
    with _client(tmp_path / "peer") as peer:
        bad = {**block, "bytes": _b64(b"tampered")}
        response = peer.post("/v1/replica/blocks", json={
            "block": bad, "retentionUntil": int(time.time() * 1000) + 60 * 60 * 1000, "durable": True
        })
        assert response.status_code == 400
        response = peer.post("/v1/replica/blocks", json={
            "block": block, "retentionUntil": int(time.time() * 1000) + 60 * 60 * 1000, "durable": False
        })
        assert response.status_code == 400


def test_replica_audit_returns_nonce_bound_signed_retention_attestation(tmp_path):
    block = _author_block()
    retention = int(time.time() * 1000) + 60 * 60 * 1000
    challenge = "audit-challenge-unique-123"
    with _client(tmp_path / "audited-peer") as peer:
        stored = peer.post("/v1/replica/blocks", json={
            "block": block, "retentionUntil": retention, "durable": True
        })
        assert stored.status_code == 200
        audit = peer.get(
            f"/v1/replica/audit/{block['cid']}",
            params={"challenge": challenge},
        )
        assert audit.status_code == 200
        body = audit.json()
        assert body["cid"] == block["cid"]
        assert body["challenge"] == challenge
        assert body["durable"] is True
        assert body["retentionUntil"] >= retention
        assert body["protocol"] == "iaogpt-replica-peer-v1"
        public = base64.b64decode(body["publicKey"])
        peer_id = _b64(hashlib.sha256(body["publicKey"].encode()).digest())
        assert body["peerId"] == peer_id
        signed = {key: body[key] for key in (
            "protocol", "peerId", "cid", "challenge", "durable",
            "retentionUntil", "storedAt", "auditedAt"
        )}
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(public).verify(
            base64.b64decode(body["signature"]),
            json.dumps(signed, separators=(",", ":")).encode(),
        )
        invalid = peer.get(
            f"/v1/replica/audit/{block['cid']}",
            params={"challenge": "short"},
        )
        assert invalid.status_code == 400
