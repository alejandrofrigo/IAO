import pytest

from omega.replica_discovery_http import (
    DISABLED_REASON,
    audit_discovered_peers,
    build_report,
    discover_over_https,
    discover_over_https_with_diagnostics,
    fetch_json_https,
    post_json_https,
    recurring_audit,
)


def test_http_discovery_and_audit_are_disabled():
    assert discover_over_https({"seed": "https://example.invalid"}) == []
    peers, diagnostics = discover_over_https_with_diagnostics({"seed": "https://example.invalid"})
    assert peers == []
    assert diagnostics[0]["status"] == "DISABLED_BY_SOVEREIGN_POLICY"
    assert audit_discovered_peers([], "cid") == []
    assert recurring_audit({"seed": "https://example.invalid"}, "cid")["result"] == "DISABLED_BY_SOVEREIGN_POLICY"
    assert build_report()["legacy_https_adapter"] == "DISABLED_BY_SOVEREIGN_POLICY"


def test_http_fetch_and_post_fail_closed_without_network_access():
    with pytest.raises(RuntimeError, match=DISABLED_REASON):
        fetch_json_https("https://example.invalid")
    with pytest.raises(RuntimeError, match=DISABLED_REASON):
        post_json_https("https://example.invalid", {})
