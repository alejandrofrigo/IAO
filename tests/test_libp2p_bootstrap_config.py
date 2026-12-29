"""Tests for configurable, bounded libp2p bootstrap peer selection."""
import json

from tools.iao_libp2p_federation_node import _bootstrap_addresses_from_env
from omega.libp2p_discovery import DEFAULT_BOOTSTRAP, MAX_BOOTSTRAP


def _address(peer: str, port: int) -> str:
    return f"/ip4/192.0.2.{port}/tcp/{4000 + port}/p2p/{peer}"


def test_configured_peer_invitations_are_deduplicated_without_vendor_defaults():
    custom = _address("QmYwAPJzv5CZsnAzt8auVTLpQ6t7gZ2xM7s3p8v4n6k9r1", 10)
    result = _bootstrap_addresses_from_env(json.dumps([custom, custom]))

    assert result[0] == custom
    assert len(result) <= MAX_BOOTSTRAP
    assert len(result) == len(set(result))
    assert DEFAULT_BOOTSTRAP == ()


def test_invalid_json_and_invalid_entries_never_inject_vendor_bootstrap_peers():
    assert _bootstrap_addresses_from_env("not-json") == []
    result = _bootstrap_addresses_from_env(json.dumps(["https://example.invalid", 42, "/missing-peer-id"]))
    assert result == []


def test_dns_bootstrap_addresses_are_rejected_without_external_resolution():
    result = _bootstrap_addresses_from_env(json.dumps([
        "/dns4/peer.example/tcp/4001/p2p/12D3KooWPeer",
        "/dnsaddr/bootstrap.example/p2p/12D3KooWPeer",
    ]))
    assert result == []


def test_configured_peer_invitation_list_is_bounded_and_deduplicated():
    peers = [_address(f"QmYwAPJzv5CZsnAzt8auVTLpQ6t7gZ2xM7s3p8v4n6k{i:04d}", 10 + i) for i in range(20)]
    result = _bootstrap_addresses_from_env(json.dumps(peers))

    assert result == peers[:MAX_BOOTSTRAP]
    assert len(result) == MAX_BOOTSTRAP
    assert len(result) == len(set(result))


def test_invalid_early_entries_do_not_hide_later_valid_bootstrap_peers():
    valid = _address("QmYwAPJzv5CZsnAzt8auVTLpQ6t7gZ2xM7s3p8v4n6k9r1", 10)
    configured = ["not-a-multiaddr"] * MAX_BOOTSTRAP + [valid]
    result = _bootstrap_addresses_from_env(json.dumps(configured))

    assert result[0] == valid
    assert len(result) <= MAX_BOOTSTRAP
    assert len(result) == len(set(result))
