import base64
import time
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.replica_discovery import PROTOCOL, canonical, peer_id_for_public_key
from omega.replica_discovery_http import discover_over_https, fetch_json_https, audit_discovered_peers, recurring_audit


def _signed_record():
    key = Ed25519PrivateKey.generate()
    public = base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode("ascii")
    now = int(time.time() * 1000)
    body = {
        "protocol": PROTOCOL,
        "peerId": peer_id_for_public_key(public),
        "publicKey": public,
        "endpoint": "https://peer.example",
        "capabilities": ["replica.store", "replica.audit"],
        "issuedAt": now - 1000,
        "expiresAt": now + 60_000,
    }
    return {"body": body, "publicKey": public, "signature": base64.b64encode(key.sign(canonical(body))).decode("ascii")}


def test_discovery_merges_valid_records_from_independent_sources_and_survives_failure():
    record = _signed_record()

    def fake(url, **kwargs):
        if url.endswith("/bad"):
            raise OSError("offline")
        return {"records": [record]}

    with patch("omega.replica_discovery_http.fetch_json_https", side_effect=fake):
        result = discover_over_https({
            "seed-a": "https://a.example/peers",
            "seed-b": "https://b.example/peers",
            "seed-c": "https://c.example/bad",
        }, minimum_sources=2)
    assert len(result) == 1
    assert result[0]["record"]["body"]["peerId"] == record["body"]["peerId"]
    assert result[0]["sourceCount"] == 2
    assert result[0]["sources"] == ["seed-a", "seed-b"]


def test_fetcher_rejects_non_https_before_network():
    with patch("omega.replica_discovery_http.socket.getaddrinfo") as dns:
        try:
            fetch_json_https("http://example.org/peers")
        except ValueError as exc:
            assert str(exc) == "HTTPS_URL_REQUIRED"
        else:
            raise AssertionError("HTTP URL was accepted")
        dns.assert_not_called()


def test_audit_failure_isolated_per_peer():
    peers = [
        {"record": {"body": {"peerId": "p1", "endpoint": "https://one.example"}}, "sourceCount": 2},
        {"record": {"body": {"peerId": "p2", "endpoint": "https://two.example"}}, "sourceCount": 1},
    ]
    with patch("omega.replica_discovery_http.fetch_json_https", side_effect=OSError("unreachable")):
        result = audit_discovered_peers(peers, "cid")
    assert len(result) == 2 and all(not item["available"] for item in result)


def test_recurring_audit_never_reports_success_when_all_discovered_peers_fail():
    peer = {"record": {"body": {"peerId": "p1", "endpoint": "https://one.example"}}, "sourceCount": 2}
    with patch("omega.replica_discovery_http.discover_over_https", return_value=[peer]), patch(
        "omega.replica_discovery_http.audit_discovered_peers",
        return_value=[{"peerId": "p1", "available": False, "result": "offline"}],
    ):
        report = recurring_audit({"a": "https://a.example", "b": "https://b.example"}, "cid", minimum_sources=2)
    assert report["result"] == "AUDIT_COMPLETED_NO_VERIFIED_PEERS"
    assert report["verifiedPeers"] == 0


def test_recurring_audit_without_peers_stays_blocked():
    with patch("omega.replica_discovery_http.discover_over_https", return_value=[]):
        report = recurring_audit({"a": "https://a.example"}, "cid")
    assert report["result"] == "BLOCKED_HOST_REQUIRED"
