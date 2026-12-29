from __future__ import annotations

import base64
import json
import sys
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.dht_record_store import create_signed_peer_record
from omega.onion_discovery import (
    build_onion_peer_multiaddr,
    build_peer_record_listen_addresses,
    fetch_onion_peer_feed,
)
from omega.onion_peer_tunnel import OnionPeerTunnelManager
from omega.federation_gossipsub import (
    build_signed_onion_record_batch, decode_signed_onion_record_batch,
)


def _signed_record():
    key = Ed25519PrivateKey.generate()
    peer_id = "12D3KooWIAOGPTTestPeerIdentity"
    record_key, raw = create_signed_peer_record(
        key,
        libp2p_peer_id=peer_id,
        listen_addresses=["/onion3/" + "a" * 56 + ":4001/p2p/" + peer_id],
        onion_hostname="a" * 56 + ".onion",
        capabilities=["federation.discovery.evidence"],
        now=time.time(),
    )
    return {"key": record_key, "value": json.loads(raw)}


def test_onion_peer_multiaddr_is_valid_and_bound_to_peer():
    peer_id = "12D3KooWIAOGPTTestPeerIdentity"
    address = build_onion_peer_multiaddr("a" * 56 + ".onion", peer_id)
    assert address == f"/onion3/{'a' * 56}:4001/p2p/{peer_id}"
    assert build_onion_peer_multiaddr("b" * 56 + ".onion", peer_id, port=4444).endswith(
        ":4444/p2p/" + peer_id
    )


def test_onion_peer_multiaddr_rejects_invalid_endpoint_parts():
    import pytest
    peer_id = "12D3KooWIAOGPTTestPeerIdentity"
    with pytest.raises(ValueError, match="ONION_HOSTNAME_INVALID"):
        build_onion_peer_multiaddr("fake.onion", peer_id)
    with pytest.raises(ValueError, match="ONION_PEER_PORT_INVALID"):
        build_onion_peer_multiaddr("a" * 56 + ".onion", peer_id, port=70000)


def test_signed_peer_record_address_list_includes_onion_even_when_public_addrs_are_full():
    peer_id = "12D3KooWIAOGPTTestPeerIdentity"
    public_addresses = [f"/ip4/8.8.8.{index}/tcp/4001" for index in range(1, 17)]
    addresses = build_peer_record_listen_addresses(public_addresses, "c" * 56 + ".onion", peer_id)
    assert len(addresses) == 16
    assert addresses[-1] == f"/onion3/{'c' * 56}:4001/p2p/{peer_id}"


def test_public_addresses_are_not_dropped_without_an_onion_service():
    peer_id = "12D3KooWIAOGPTTestPeerIdentity"
    public_addresses = [f"/ip4/8.8.8.{index}/tcp/4001" for index in range(1, 17)]
    assert build_peer_record_listen_addresses(public_addresses, None, peer_id) == public_addresses


def test_external_onion_http_directories_are_permanently_disabled(tmp_path, monkeypatch):
    config = tmp_path / "network-discovery.json"
    config.write_text(json.dumps({
        "tor_onion_feeds": ["http://" + "a" * 56 + ".onion/peers.json"],
        "tor_https_feeds": ["https://directory.example.org/peers.json"],
    }))
    class ForbiddenRequests:
        def __getattr__(self, name):
            raise AssertionError("IAOGPT must not contact external HTTP directories")
    monkeypatch.setitem(sys.modules, "requests", ForbiddenRequests())
    result = fetch_onion_peer_feed(config, socks_host="peer-tor", socks_port=9050)
    assert result["status"] == "P2P_ONLY_NO_HTTP_DIRECTORY"
    assert result["feeds_fetched"] == 0
    assert result["candidates"] == []


def test_dynamic_onion_tunnel_allocates_loopback_peer_address():
    manager = OnionPeerTunnelManager("127.0.0.1", 9050)
    try:
        peer_id = "12D3KooWIAOGPTTestPeerIdentity"
        port = manager.add(peer_id, "a" * 56 + ".onion", 4001)
        assert 1024 <= port <= 65535
        assert manager.add(peer_id, "a" * 56 + ".onion", 4001) == port
    finally:
        manager.close()


def test_default_discovery_config_is_p2p_only():
    config_path = Path(__file__).resolve().parents[1] / "config" / "network-discovery.json"
    document = json.loads(config_path.read_text(encoding="utf-8"))
    assert document["github"]["enabled"] is False
    assert document["tor_onion_feeds"] == []
    assert document["tor_https_feeds"] == []
    assert document["peer_to_peer"]["dht"] is True
    assert document["peer_to_peer"]["gossipsub"] is True


def test_signed_onion_peer_record_round_trips_through_peer_gossip():
    record = _signed_record()
    raw = json.dumps(record["value"], sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    batch = build_signed_onion_record_batch([{"key": record["key"], "value": raw}], now=1000)
    assert batch is not None
    decoded = decode_signed_onion_record_batch(batch, now=1001)
    assert decoded is not None and len(decoded) == 1
    assert decoded[0]["key"] == record["key"]
    assert decoded[0]["record"]["libp2p_peer_id"] == record["value"]["libp2p_peer_id"]


def test_signed_onion_peer_gossip_rejects_forged_record_and_expired_batch():
    record = _signed_record()
    raw = json.dumps(record["value"], sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    forged = json.loads(raw)
    forged["signature"] = base64.b64encode(b"x" * 64).decode("ascii")
    forged_raw = json.dumps(forged, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    assert build_signed_onion_record_batch([{"key": record["key"], "value": forged_raw}], now=1000) is None
    valid = build_signed_onion_record_batch([{"key": record["key"], "value": raw}], now=1000)
    assert valid is not None
    assert decode_signed_onion_record_batch(valid, now=2000) is None


def test_signed_onion_peer_gossip_rejects_tampered_envelope():
    record = _signed_record()
    raw = json.dumps(record["value"], sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    batch = build_signed_onion_record_batch([{"key": record["key"], "value": raw}], now=1000)
    event = json.loads(batch)
    event["records"][0]["key"] = "/iao/peer/0000000000000000"
    tampered = json.dumps(event, sort_keys=True, separators=(",", ":")).encode()
    assert decode_signed_onion_record_batch(tampered, now=1001) is None
