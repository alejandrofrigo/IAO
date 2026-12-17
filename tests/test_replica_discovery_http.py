import json
from unittest.mock import patch
from omega.replica_discovery_http import discover_over_https, fetch_json_https, audit_discovered_peers


def test_discovery_fetcher_uses_multiple_sources_and_survives_source_failure():
    payload = {"records": [{"body": {"peerId": "p1"}}]}
    def fake(url, **kwargs):
        if url.endswith("/bad"):
            raise OSError("offline")
        return payload
    with patch("omega.replica_discovery_http.fetch_json_https", side_effect=fake):
        result = discover_over_https({"seed-a": "https://a.example/peers", "seed-b": "https://b.example/bad"})
    assert result == []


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
