import base64
import pytest
import socket
import time
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.replica_discovery import PROTOCOL, canonical, peer_id_for_public_key
from omega.replica_discovery_http import (
    discover_over_https, fetch_json_https, audit_discovered_peers, recurring_audit,
    discover_over_https_with_diagnostics,
)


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
    with patch("omega.replica_discovery_http.discover_over_https_with_diagnostics", return_value=([peer], [])), patch(
        "omega.replica_discovery_http.audit_discovered_peers",
        return_value=[{"peerId": "p1", "available": False, "result": "offline"}],
    ):
        report = recurring_audit({"a": "https://a.example", "b": "https://b.example"}, "cid", minimum_sources=2)
    assert report["result"] == "AUDIT_COMPLETED_NO_VERIFIED_PEERS"
    assert report["verifiedPeers"] == 0


def test_recurring_audit_without_peers_stays_blocked():
    with patch("omega.replica_discovery_http.discover_over_https_with_diagnostics", return_value=([], [])):
        report = recurring_audit({"a": "https://a.example"}, "cid")
    assert report["result"] == "BLOCKED_HOST_REQUIRED"


def test_source_diagnostics_preserve_fetch_errors_and_each_record_rejection_reason():
    valid = _signed_record()
    invalid_signature = {**valid, "signature": base64.b64encode(b"wrong-signature").decode("ascii")}
    invalid_endpoint = _signed_record()
    invalid_endpoint["body"]["endpoint"] = "http://peer.example"
    invalid_endpoint["signature"] = "signature-no-longer-matches"

    def fake(url, **kwargs):
        if url.endswith("/offline"):
            raise OSError("network detail must not leak")
        return {"records": [valid, invalid_signature, invalid_endpoint, {"broken": True}]}

    with patch("omega.replica_discovery_http.fetch_json_https", side_effect=fake):
        peers, diagnostics = discover_over_https_with_diagnostics({
            "seed-a": "https://a.example/peers",
            "seed-b": "https://b.example/offline",
        })
    by_name = {item["sourceName"]: item for item in diagnostics}
    assert len(peers) == 1
    diag = by_name["seed-a"]
    assert diag["status"] == "FETCHED_WITH_REJECTIONS"
    assert diag["recordsReceived"] == 4
    assert diag["validRecords"] == 1
    assert diag["rejectedRecords"] == 3
    assert diag["rejectedReasons"] == {
        "RECORD_SIGNATURE_INVALID": 1,
        "RECORD_ENDPOINT_INVALID": 1,
        "RECORD_BODY_NOT_OBJECT": 1,
    }
    assert [item["recordIndex"] for item in diag["rejectedRecordDetails"]] == [1, 2, 3]
    assert by_name["seed-b"]["status"] == "FETCH_FAILED"
    assert by_name["seed-b"]["errorCode"] == "HTTPS_IO_ERROR"
    assert "network detail" not in str(diagnostics)


def test_fetch_pins_the_validated_public_ip_for_the_connection():
    answer = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))
    with patch("omega.replica_discovery_http.socket.getaddrinfo", return_value=[answer]), patch(
        "omega.replica_discovery_http._fetch_from_pinned_ip", return_value={"ok": True}
    ) as pinned:
        assert fetch_json_https("https://registry.example/peers") == {"ok": True}
    parsed, address = pinned.call_args.args
    assert parsed.hostname == "registry.example"
    assert address == "8.8.8.8"


def test_pinned_tls_connection_uses_original_hostname_for_sni_and_host_header():
    from omega.replica_discovery_http import _fetch_from_pinned_ip
    from unittest.mock import MagicMock

    raw = MagicMock()
    wrapped = MagicMock()
    raw_context = MagicMock()
    raw_context.wrap_socket.return_value = wrapped
    wrapped.__enter__.return_value = wrapped
    response = MagicMock()
    response.status = 200
    response.headers.get_content_type.return_value = "application/json"
    response.read.return_value = b'{"ok":true}'

    with patch("omega.replica_discovery_http.socket.create_connection", return_value=raw) as connect, patch(
        "omega.replica_discovery_http.ssl.create_default_context", return_value=raw_context
    ), patch("omega.replica_discovery_http.http.client.HTTPResponse", return_value=response):
        parsed = __import__("urllib.parse", fromlist=["urlsplit"]).urlsplit("https://registry.example/peers")
        assert _fetch_from_pinned_ip(parsed, "8.8.8.8", timeout=3, max_bytes=1024) == {"ok": True}
    connect.assert_called_once_with(("8.8.8.8", 443), timeout=3)
    raw_context.wrap_socket.assert_called_once_with(raw, server_hostname="registry.example")
    request = wrapped.sendall.call_args.args[0].decode("ascii")
    assert "Host: registry.example" in request
    assert "GET /peers HTTP/1.1" in request


def test_private_dns_answer_rejects_entire_resolution_before_connecting():
    answers = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443)),
    ]
    with patch("omega.replica_discovery_http.socket.getaddrinfo", return_value=answers), patch(
        "omega.replica_discovery_http.socket.create_connection"
    ) as connect:
        try:
            fetch_json_https("https://registry.example/peers")
        except ValueError as exc:
            assert str(exc) == "NON_PUBLIC_DISCOVERY_ADDRESS_REJECTED"
        else:
            raise AssertionError("Mixed public/private DNS answers were accepted")
        connect.assert_not_called()


def test_nonce_query_is_allowed_for_signed_replica_audit_endpoint():
    answer = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))
    with patch("omega.replica_discovery_http.socket.getaddrinfo", return_value=[answer]), patch(
        "omega.replica_discovery_http._fetch_from_pinned_ip", return_value={"ok": True}
    ) as pinned:
        assert fetch_json_https("https://peer.example/v1/replica/audit/cid?challenge=fresh") == {"ok": True}
    parsed = pinned.call_args.args[0]
    assert parsed.query == "challenge=fresh"


def test_pinned_https_fetch_preserves_signed_audit_challenge_query():
    import socket
    from urllib.parse import urlsplit
    from omega.replica_discovery_http import fetch_json_https

    answer = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))
    with patch("omega.replica_discovery_http.socket.getaddrinfo", return_value=[answer]), patch(
        "omega.replica_discovery_http._fetch_from_pinned_ip", return_value={"ok": True}
    ) as pinned:
        assert fetch_json_https(
            "https://peer.example/v1/replica/audit/cid?challenge=fresh-nonce"
        ) == {"ok": True}
    parsed, _address = pinned.call_args.args
    assert parsed.query == "challenge=fresh-nonce"
    assert urlsplit("https://peer.example/path#fragment").fragment == "fragment"


def test_pinned_https_rejects_url_fragments():
    with patch("omega.replica_discovery_http.socket.getaddrinfo") as dns:
        try:
            fetch_json_https("https://peer.example/peers#fragment")
        except ValueError as exc:
            assert str(exc) == "URL_FRAGMENT_NOT_ALLOWED"
        else:
            raise AssertionError("URL fragment was accepted")
        dns.assert_not_called()


def test_replica_audit_is_libp2p_only_even_when_legacy_registry_is_configured():
    from scripts.replica_recurring_audit import build_report

    with patch("omega.replica_discovery_http.recurring_audit") as legacy_audit:
        report = build_report({"registry-a": "https://registry.example/peers"}, "cid")

    legacy_audit.assert_not_called()
    assert report["result"] == "DECENTRALIZED_PEER_EVIDENCE_PENDING"
    assert report["transport"] == "LIBP2P_PEER_FEDERATION"
    assert report["host_required"] is False
    assert report["production_gate"] is False
    assert report["legacy_https_adapter"] == "DISABLED_BY_SOVEREIGN_POLICY"
    assert report["legacyConfigurationRejected"] is True
    assert report["legacyConfigurationReason"] == "CENTRAL_HTTPS_REGISTRY_NOT_PERMITTED"
    assert report["replicationVerified"] is False
    assert report["minimumIndependentPeers"] == 2
    assert report["maximumIndependentPeers"] is None
    assert "at_least_two_distinct_independently_operated_persistent_libp2p_peers" in report["requiredEvidence"]


def test_replica_audit_default_has_no_centralized_or_linux_prerequisite():
    from scripts.replica_recurring_audit import build_report

    report = build_report({}, "")

    assert report["minimumIndependentPeers"] == 2
    assert report["maximumIndependentPeers"] is None
    assert report["result"] == "DECENTRALIZED_PEER_EVIDENCE_PENDING"
    assert report["transport"] == "LIBP2P_PEER_FEDERATION"
    assert report["host_required"] is False
    assert report["production_gate"] is False
    assert report["legacy_https_adapter"] == "DISABLED_BY_SOVEREIGN_POLICY"
    assert report["legacyConfigurationRejected"] is False
    assert report["replicationVerified"] is False
    assert "at_least_two_distinct_independently_operated_persistent_libp2p_peers" in report["requiredEvidence"]


def test_replica_audit_rejects_a_threshold_below_two_independent_peers():
    from scripts.replica_recurring_audit import build_report

    with pytest.raises(ValueError, match="AT_LEAST_TWO_INDEPENDENT_PEERS"):
        build_report({}, "", minimum_independent_peers=1)
