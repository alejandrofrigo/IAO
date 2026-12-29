from __future__ import annotations

import base64
import hashlib
import json

from fastapi.testclient import TestClient

from omega import replica_node


def test_replica_peer_identity_is_ed25519_and_stable():
    first = replica_node.identity()
    second = replica_node.identity()
    assert first == second
    assert first["schema"] == "IAOGPT_REPLICA_IDENTITY_V1"
    assert first["peerId"] == replica_node.PEER_ID


def test_replica_peer_stores_fsyncs_and_reads_content_addressed_block(tmp_path, monkeypatch):
    monkeypatch.setattr(replica_node, "STATE_DIR", tmp_path)
    raw = b"iaogpt-replica-proof"
    cid = "sha256:" + hashlib.sha256(raw).hexdigest()
    encoded = base64.urlsafe_b64encode(raw).decode().rstrip("=")
    client = TestClient(replica_node.app)
    response = client.post("/v1/replica/blocks", json={
        "block": {"cid": cid, "bytes": encoded},
        "retentionUntil": int(__import__("time").time() * 1000) + 60_000,
        "durable": True,
    })
    assert response.status_code == 200
    receipt = response.json()
    assert receipt["schema"] == "IAOGPT_REPLICA_RECEIPT_V1"
    body = receipt["body"]
    assert body["peerId"] == replica_node.PEER_ID
    assert body["cid"] == cid
    assert body["durable"] is True
    public = base64.urlsafe_b64decode(receipt["publicKey"] + "==")
    signature = base64.urlsafe_b64decode(receipt["signature"] + "==")
    replica_node.PRIVATE_KEY.public_key().verify(signature, json.dumps(body, sort_keys=True, separators=(",", ":")).encode())
    fetched = client.get("/v1/replica/blocks/" + cid)
    assert fetched.status_code == 200
    assert fetched.json() == {"cid": cid, "bytes": encoded}


def test_replica_peer_rejects_forged_cid_and_non_durable_claim(tmp_path, monkeypatch):
    monkeypatch.setattr(replica_node, "STATE_DIR", tmp_path)
    client = TestClient(replica_node.app)
    raw = b"wrong-cid"
    encoded = base64.urlsafe_b64encode(raw).decode().rstrip("=")
    lease = int(__import__("time").time() * 1000) + 60_000
    forged = client.post("/v1/replica/blocks", json={
        "block": {"cid": "sha256:" + "0" * 64, "bytes": encoded},
        "retentionUntil": lease, "durable": True,
    })
    assert forged.status_code == 400
    denied = client.post("/v1/replica/blocks", json={
        "block": {"cid": "sha256:" + hashlib.sha256(raw).hexdigest(), "bytes": encoded},
        "retentionUntil": lease, "durable": False,
    })
    assert denied.status_code == 422
