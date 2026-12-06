import hashlib
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega import federation_transport
from omega.federation import _sign
from omega.federation_assimilation import (
    AssimilationError,
    CandidateRegistry,
)


def _signed_evidence(monkeypatch, endpoint="https://peer.example/fed/v1/message"):
    monkeypatch.setenv("AUDIT_HMAC_KEY", "a" * 64)
    monkeypatch.setenv("IAO_FEDERATION_TOR_ONLY", "true")
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    )
    node_id = hashlib.sha256(public).hexdigest()[:16]
    requester_id = "1" * 16
    nonce = "2" * 64
    request_ts = time.time()
    identity = {
        "protocol": "iao-federation",
        "version": 1,
        "node_id": node_id,
        "public_key": public.hex(),
    }
    challenge = {
        "v": 1,
        "from": requester_id,
        "to": node_id,
        "nonce": nonce,
        "ts": float(request_ts),
    }
    response = _sign(key, {
        "v": 1,
        "protocol": "iao-federation",
        "from": node_id,
        "to": requester_id,
        "nonce": nonce,
        "request_ts": float(request_ts),
        "ts": float(request_ts),
    })
    origin = "https://peer.example"
    evidence = {
        "identity": identity,
        "response": response,
        "requester_id": requester_id,
        "nonce": nonce,
        "request_ts": request_ts,
        "transport": {
            "identity": federation_transport._issue_transport_attestation(
                origin + "/fed/v1/identity", "GET", "tor_socks5_https",
                None, identity,
            ),
            "handshake": federation_transport._issue_transport_attestation(
                origin + "/fed/v1/handshake", "POST", "tor_socks5_https",
                challenge, response,
            ),
        },
    }
    return node_id, evidence


def test_transport_attestation_binds_url_method_request_and_response(monkeypatch):
    monkeypatch.setenv("AUDIT_HMAC_KEY", "b" * 64)
    url = "https://peer.example/fed/v1/identity"
    response = {"node_id": "0123456789abcdef"}
    attestation = federation_transport._issue_transport_attestation(
        url, "GET", "tor_socks5_https", None, response,
    )

    assert federation_transport.verify_transport_attestation(
        url, "GET", attestation,
        request_payload=None, response_payload=response,
    )
    assert not federation_transport.verify_transport_attestation(
        "https://other.example/fed/v1/identity", "GET", attestation,
        request_payload=None, response_payload=response,
    )
    assert not federation_transport.verify_transport_attestation(
        url, "GET", attestation,
        request_payload=None, response_payload={"node_id": "forged"},
    )
    assert not federation_transport.verify_transport_attestation(
        url, "POST", attestation,
        request_payload=None, response_payload=response,
    )


def test_signed_transport_evidence_moves_candidate_to_operator_pending(monkeypatch, tmp_path):
    node_id, evidence = _signed_evidence(monkeypatch)
    registry = CandidateRegistry(tmp_path / "candidates.json")
    candidate = registry.discover(
        "https://peer.example/fed/v1/message", "authorized-directory",
    )["candidate"]

    saved = registry.record_verified_identity(
        candidate["candidate_id"],
        expected_node_id=node_id,
        evidence=evidence,
    )

    assert saved["status"] == "AUTHORIZATION_PENDING"
    assert saved["node_id"] == node_id
    assert saved["authorized"] is False
    assert saved["authorization_policy"]["decision"] == "PENDING_OPERATOR_APPROVAL"


def test_operator_enrollment_requires_valid_attestation_and_records_operator(monkeypatch, tmp_path):
    node_id, evidence = _signed_evidence(monkeypatch)
    registry = CandidateRegistry(tmp_path / "candidates.json")
    candidate = registry.discover(
        "https://peer.example/fed/v1/message", "authorized-directory",
    )["candidate"]
    registry.record_verified_identity(
        candidate["candidate_id"],
        expected_node_id=node_id,
        evidence=evidence,
    )

    enrolled = registry.authorize(candidate["candidate_id"], "operator:primary-device")

    assert enrolled["status"] == "ENROLLED"
    assert enrolled["authorized"] is True
    assert enrolled["authorized_by"] == "operator:primary-device"
    assert enrolled["authorization_policy"]["decision"] == "OPERATOR_APPROVED"


def test_forged_or_replayed_transport_evidence_cannot_be_recorded(monkeypatch, tmp_path):
    node_id, evidence = _signed_evidence(monkeypatch)
    evidence["transport"]["identity"]["response_sha256"] = "0" * 64
    registry = CandidateRegistry(tmp_path / "candidates.json")
    candidate = registry.discover(
        "https://peer.example/fed/v1/message", "authorized-directory",
    )["candidate"]

    try:
        registry.record_verified_identity(
            candidate["candidate_id"],
            expected_node_id=node_id,
            evidence=evidence,
        )
    except AssimilationError as exc:
        assert str(exc) == "TRUSTED_TRANSPORT_VERIFIER_NOT_INTEGRATED"
    else:
        raise AssertionError("forged transport evidence must be rejected")

    assert registry.get(candidate["candidate_id"])["status"] == "DISCOVERED"
    assert registry.get(candidate["candidate_id"])["authorized"] is False


def test_operator_cannot_enroll_after_transport_attestation_expires(monkeypatch, tmp_path):
    node_id, evidence = _signed_evidence(monkeypatch)
    registry = CandidateRegistry(tmp_path / "candidates.json")
    candidate = registry.discover(
        "https://peer.example/fed/v1/message", "authorized-directory",
    )["candidate"]
    registry.record_verified_identity(
        candidate["candidate_id"],
        expected_node_id=node_id,
        evidence=evidence,
    )

    # The durable evidence is bound to the exact response, but approval is
    # time-bounded; stale candidates must be re-probed before enrollment.
    stored = registry.get(candidate["candidate_id"])
    stored["verification_evidence"]["transport"]["identity"]["issued_at"] -= 90_000
    with registry._lock:
        data = registry._load()
        data["candidates"][0]["verification_evidence"] = stored["verification_evidence"]
        registry._save(data)

    try:
        registry.authorize(candidate["candidate_id"], "operator:primary-device")
    except AssimilationError as exc:
        assert str(exc) == "TRUSTED_TRANSPORT_VERIFIER_NOT_INTEGRATED"
    else:
        raise AssertionError("expired transport attestation must be rejected")


def test_production_candidate_registry_rejects_clearnet_attestation(monkeypatch, tmp_path):
    node_id, evidence = _signed_evidence(monkeypatch)
    identity = evidence["identity"]
    challenge = {
        "v": 1,
        "from": evidence["requester_id"],
        "to": identity["node_id"],
        "nonce": evidence["nonce"],
        "ts": float(evidence["request_ts"]),
    }
    evidence["transport"]["identity"] = federation_transport._issue_transport_attestation(
        "https://peer.example/fed/v1/identity", "GET", "pinned_https",
        None, identity,
    )
    evidence["transport"]["handshake"] = federation_transport._issue_transport_attestation(
        "https://peer.example/fed/v1/handshake", "POST", "pinned_https",
        challenge, evidence["response"],
    )
    registry = CandidateRegistry(tmp_path / "candidates.json")
    candidate = registry.discover(
        "https://peer.example/fed/v1/message", "authorized-directory",
    )["candidate"]

    try:
        registry.record_verified_identity(
            candidate["candidate_id"],
            expected_node_id=node_id,
            evidence=evidence,
        )
    except AssimilationError as exc:
        assert str(exc) == "TRUSTED_TRANSPORT_VERIFIER_NOT_INTEGRATED"
    else:
        raise AssertionError("production Tor-only policy must reject clearnet evidence")
