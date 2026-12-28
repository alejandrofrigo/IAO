from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient

from apps.api import main as api_main
from omega.audit import canonical_json


class FakeFederationNode:
    def __init__(self, peer_store_path: Path):
        self.key = Ed25519PrivateKey.generate()
        self.pub = self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.node_id = hashlib.sha256(self.pub).hexdigest()[:16]
        self.peer_store_path = peer_store_path
        self.peers = {}

    def identity_document(self):
        return {
            "protocol": "iao-federation",
            "version": 1,
            "node_id": self.node_id,
            "public_key": self.pub.hex(),
        }

    def verify_publication(self, publication):
        try:
            unsigned = {key: value for key, value in publication.items() if key != "sig"}
            signature = base64.b64decode(publication["sig"], validate=True)
            public_key = bytes.fromhex(publication["public_key"])
            Ed25519PublicKey = __import__(
                "cryptography.hazmat.primitives.asymmetric.ed25519",
                fromlist=["Ed25519PublicKey"],
            ).Ed25519PublicKey
            Ed25519PublicKey.from_public_bytes(public_key).verify(signature, canonical_json(unsigned))
            return True
        except Exception:
            return False

    def auto_enroll_open_publication(
        self, publication, challenge_request, challenge_response,
        *, rate_limit_per_min=30,
    ):
        public_key = bytes.fromhex(publication["public_key"])
        unsigned = {key: value for key, value in challenge_response.items() if key != "sig"}
        signature = base64.b64decode(challenge_response["sig"], validate=True)
        Ed25519PublicKey = __import__(
            "cryptography.hazmat.primitives.asymmetric.ed25519",
            fromlist=["Ed25519PublicKey"],
        ).Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, canonical_json(unsigned))
        assert challenge_request["from"] == self.node_id
        assert challenge_response["to"] == self.node_id
        peer_id = publication["node_id"]
        self.peers[peer_id] = {
            "peer_id": peer_id,
            "pub": public_key,
            "capabilities": publication["capabilities"],
            "lease_expires_at": publication["lease_expires_at"],
            "revoked": False,
        }
        self.peer_store_path.parent.mkdir(parents=True, exist_ok=True)
        self.peer_store_path.write_text(json.dumps({
            key: value for key, value in self.peers[peer_id].items() if key != "pub"
        }), encoding="utf-8")


def _client() -> TestClient:
    app = FastAPI()
    app.add_api_route("/fed/v1/browser/challenge", api_main.federation_browser_challenge, methods=["POST"])
    app.add_api_route("/fed/v1/browser/admission", api_main.federation_browser_admission, methods=["POST"])
    app.add_api_route("/fed/v1/browser/message", api_main.federation_browser_message, methods=["POST"])
    return TestClient(app)


def _browser_payload(native, browser_key, challenge):
    public_raw = browser_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    peer_id = hashlib.sha256(public_raw).hexdigest()[:16]
    now_ms = int(time.time() * 1000)
    now = now_ms / 1000
    consent = {
        "schema": "IAOGPT_BROWSER_BASIC_CONSENT_V1",
        "peerId": peer_id,
        "protocol": "iao-federation",
        "scope": "BASIC",
        "capabilities": ["federation.message"],
        "deniedCapabilities": [
            "device.control", "private.data.read", "remote.task.execute",
            "storage.contribute", "relay.host", "federated.memory.sync",
        ],
        "action": "EXPLICIT_NEW_CHAT_ACTION",
        "issuedAt": now_ms,
        "expiresAt": now_ms + 31536000000,
    }
    consent_signature = base64.b64encode(
        browser_key.sign(canonical_json(consent))
    ).decode()
    publication_body = {
        "protocol": "iao-federation-publication",
        "version": 1,
        "node_id": peer_id,
        "public_key": public_raw.hex(),
        "endpoint": None,
        "capabilities": ["federation.message"],
        "consent": True,
        "lease_expires_at": now + 86400,
        "issued_at": now,
        "browser_consent": consent,
        "browser_consent_signature": consent_signature,
    }
    publication = {
        **publication_body,
        "sig": base64.b64encode(browser_key.sign(canonical_json(publication_body))).decode(),
    }
    response_body = {
        "v": 1,
        "protocol": "iao-federation",
        "from": peer_id,
        "to": native.node_id,
        "nonce": challenge["nonce"],
        "request_ts": challenge["ts"],
        "ts": time.time(),
    }
    response = {
        **response_body,
        "sig": base64.b64encode(browser_key.sign(canonical_json(response_body))).decode(),
    }
    return peer_id, publication, challenge_body, response


def test_browser_native_admission_and_durable_message_receipt(monkeypatch, tmp_path):
    native = FakeFederationNode(tmp_path / "federation-peers.json")
    monkeypatch.setattr(api_main, "_get_federation_node", lambda: native)
    monkeypatch.setattr(api_main, "_allowed_origins", ["https://chat.example"])
    monkeypatch.setenv("IAO_FEDERATION_BROWSER_AUTO_ADMISSION", "true")
    browser_key = Ed25519PrivateKey.generate()
    public_raw = browser_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    peer_id = hashlib.sha256(public_raw).hexdigest()[:16]

    with _client() as client:
        challenge_response = client.post(
            "/fed/v1/browser/challenge",
            headers={"origin": "https://chat.example"},
            json={"peer_id": peer_id},
        )
        assert challenge_response.status_code == 200
        challenge = challenge_response.json()["challenge"]
        challenge_unsigned = {key: value for key, value in challenge.items() if key != "sig"}
        native.key.public_key().verify(
            base64.b64decode(challenge["sig"]), canonical_json(challenge_unsigned)
        )

        peer_id, publication, challenge_body, browser_proof = _browser_payload(
            native, browser_key, challenge
        )
        admission = client.post(
            "/fed/v1/browser/admission",
            headers={"origin": "https://chat.example"},
            json={
                "publication": publication,
                "challenge_request": challenge,
                "challenge_response": browser_proof,
            },
        )
        assert admission.status_code == 201
        assert peer_id in native.peers
        assert native.peer_store_path.is_file()
        admission_state_path = native.peer_store_path.with_name("browser-admission-state.sqlite3")
        assert admission_state_path.is_file()
        with sqlite3.connect(admission_state_path) as db:
            assert db.execute(
                "SELECT COUNT(*) FROM browser_peer_admissions WHERE peer_id = ?", (peer_id,)
            ).fetchone()[0] == 1
        replayed_admission = client.post(
            "/fed/v1/browser/admission",
            headers={"origin": "https://chat.example"},
            json={
                "publication": publication,
                "challenge_request": challenge,
                "challenge_response": browser_proof,
            },
        )
        assert replayed_admission.status_code == 409
        receipt = admission.json()["receipt"]
        native.key.public_key().verify(
            base64.b64decode(receipt["sig"]),
            canonical_json({key: value for key, value in receipt.items() if key != "sig"}),
        )
        assert receipt["status"] == "ADMITTED_SCOPED"
        assert receipt["peer_class"] == "BROWSER_SESSION_PEER"

        message_body = {
            "id": "browser-message-1",
            "kind": "iaogpt.admission.probe",
            "scope": "BASIC",
            "from": peer_id,
            "to": native.node_id,
            "issuedAt": int(time.time() * 1000),
        }
        envelope_body = {
            "v": 1,
            "from": peer_id,
            "to": native.node_id,
            "ts": time.time(),
            "nonce": "a" * 32,
            "capability": "federation.message",
            "body": message_body,
        }
        envelope = {
            **envelope_body,
            "sig": base64.b64encode(browser_key.sign(canonical_json(envelope_body))).decode(),
        }
        delivered = client.post(
            "/fed/v1/browser/message",
            headers={"origin": "https://chat.example"},
            json=envelope,
        )
        assert delivered.status_code == 201
        message_receipt = delivered.json()["receipt"]
        native.key.public_key().verify(
            base64.b64decode(message_receipt["sig"]),
            canonical_json({key: value for key, value in message_receipt.items() if key != "sig"}),
        )
        assert message_receipt["status"] == "DURABLY_STORED"
        inbox_path = native.peer_store_path.with_name("browser-session-inbox.sqlite3")
        with sqlite3.connect(inbox_path) as db:
            assert db.execute("SELECT COUNT(*) FROM browser_messages").fetchone()[0] == 1
        replay = client.post(
            "/fed/v1/browser/message",
            headers={"origin": "https://chat.example"},
            json=envelope,
        )
        assert replay.status_code == 409


def test_browser_admission_requires_explicit_operator_opt_in(monkeypatch):
    monkeypatch.delenv("IAO_FEDERATION_BROWSER_AUTO_ADMISSION", raising=False)
    monkeypatch.setattr(api_main, "_allowed_origins", ["https://chat.example"])
    with _client() as client:
        response = client.post(
            "/fed/v1/browser/challenge",
            headers={"origin": "https://chat.example"},
            json={"peer_id": "0123456789abcdef"},
        )
    assert response.status_code == 404


def test_browser_admission_rejects_unapproved_origin(monkeypatch):
    monkeypatch.setenv("IAO_FEDERATION_BROWSER_AUTO_ADMISSION", "true")
    monkeypatch.setattr(api_main, "_allowed_origins", ["https://allowed.example"])
    with _client() as client:
        response = client.post(
            "/fed/v1/browser/challenge",
            headers={"origin": "https://unapproved.example"},
            json={"peer_id": "0123456789abcdef"},
        )
    assert response.status_code == 404
