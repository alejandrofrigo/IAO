import base64, time
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from omega.replica_discovery import PROTOCOL, canonical, discover_from_sources, peer_id_for_public_key, verify_audit_attestation, verify_peer_record

def signed_record(private_key, endpoint="https://peer.example"):
    public = base64.b64encode(private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode("ascii")
    now = int(time.time() * 1000)
    body = {"protocol": PROTOCOL, "peerId": peer_id_for_public_key(public), "publicKey": public, "endpoint": endpoint, "capabilities": ["replica.store", "replica.audit"], "issuedAt": now - 1000, "expiresAt": now + 60_000}
    return {"body": body, "publicKey": public, "signature": base64.b64encode(private_key.sign(canonical(body))).decode("ascii")}

def test_discovery_merges_independent_sources_and_deduplicates_identity():
    record = signed_record(Ed25519PrivateKey.generate())
    result = discover_from_sources({"dht-a": [record], "https-seed-b": [record], "local-cache": [record]}, minimum_sources=2)
    assert len(result) == 1 and result[0]["sourceCount"] == 3
    assert result[0]["sources"] == ["dht-a", "https-seed-b", "local-cache"]

def test_discovery_rejects_bad_signature_expired_and_non_https_records():
    key = Ed25519PrivateKey.generate(); record = signed_record(key)
    altered = {**record, "body": {**record["body"], "endpoint": "http://peer.example"}}
    expired = signed_record(key); expired["body"]["expiresAt"] = expired["body"]["issuedAt"]
    assert verify_peer_record(record) and not verify_peer_record(altered) and not verify_peer_record(expired)
    assert discover_from_sources({"untrusted": [altered, expired]}) == []

def test_audit_attestation_is_bound_to_peer_cid_and_nonce():
    key = Ed25519PrivateKey.generate()
    public = base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode("ascii")
    now = int(time.time() * 1000)
    body = {"protocol": PROTOCOL, "peerId": peer_id_for_public_key(public), "cid": "sha256:test-cid", "challenge": "nonce-123", "durable": True, "retentionUntil": now + 60_000, "storedAt": now - 1000, "auditedAt": now}
    attestation = {**body, "publicKey": public, "signature": base64.b64encode(key.sign(canonical(body))).decode("ascii")}
    assert verify_audit_attestation(attestation, expected_peer_id=body["peerId"], expected_cid=body["cid"], expected_challenge="nonce-123")
    assert not verify_audit_attestation(attestation, expected_peer_id=body["peerId"], expected_cid=body["cid"], expected_challenge="different-nonce")
