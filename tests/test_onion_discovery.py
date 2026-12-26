from __future__ import annotations

import base64
import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.dht_record_store import create_signed_peer_record, validate_iao_peer_record
from omega.onion_discovery import (
    _valid_feed_url,
    _valid_https_feed_url,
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
    record_key, raw = create_signed_peer_record(
        key,
        libp2p_peer_id="12D3KooWIAOGPTTestPeerIdentity",
        listen_addresses=[
            "/onion3/" + "a" * 56 + ":4001/p2p/12D3KooWIAOGPTTestPeerIdentity"
        ],
        onion_hostname="a" * 56 + ".onion",
        capabilities=["federation.discovery.evidence"],
        now=time.time(),
    )
    return {"key": record_key, "value": json.loads(raw)}


def test_onion_peer_multiaddr_is_valid_and_bound_to_peer():
    peer_id = "12D3KooWIAOGPTTestPeerIdentity"
    address = build_onion_peer_multiaddr("a" * 56 + ".onion", peer_id)
    assert address == f"/onion3/{'a' * 56}:4001/p2p/{peer_id}"
    assert build_onion_peer_multiaddr(
        "b" * 56 + ".onion", peer_id, port=4444,
    ).endswith(":4444/p2p/" + peer_id)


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
    addresses = build_peer_record_listen_addresses(
        public_addresses, "c" * 56 + ".onion", peer_id,
    )
    assert len(addresses) == 16
    assert addresses[-1] == f"/onion3/{'c' * 56}:4001/p2p/{peer_id}"
    assert len(set(addresses)) == 16


def test_signed_record_verifies_with_its_published_onion_address():
    key = Ed25519PrivateKey.generate()
    peer_id = "12D3KooWIAOGPTTestPeerIdentity"
    onion_hostname = "d" * 56 + ".onion"
    addresses = build_peer_record_listen_addresses(
        ["/ip4/8.8.8.8/tcp/4001"], onion_hostname, peer_id,
    )
    record_key, raw = create_signed_peer_record(
        key, libp2p_peer_id=peer_id, listen_addresses=addresses,
        onion_hostname=onion_hostname, capabilities=["federation.identity"],
        ttl_seconds=600,
    )
    record = validate_iao_peer_record(record_key, raw)
    assert record["listen_addresses"][-1] == f"/onion3/{'d' * 56}:4001/p2p/{peer_id}"


def test_public_addresses_are_not_dropped_without_an_onion_service():
    peer_id = "12D3KooWIAOGPTTestPeerIdentity"
    public_addresses = [f"/ip4/8.8.8.{index}/tcp/4001" for index in range(1, 17)]
    addresses = build_peer_record_listen_addresses(public_addresses, None, peer_id)
    assert addresses == public_addresses


def test_only_v3_onion_http_directory_urls_are_accepted():
    assert _valid_feed_url("http://" + "a" * 56 + ".onion/peers.json")
    assert _valid_feed_url("https://" + "b" * 56 + ".onion/directory")
    assert not _valid_feed_url("https://example.com/peers.json")
    assert not _valid_feed_url("http://abc.onion/peers.json")
    assert not _valid_feed_url("http://user@" + "a" * 56 + ".onion/feed")


def test_only_public_https_directory_urls_are_accepted():
    assert _valid_https_feed_url("https://example.org/peers.json")
    assert not _valid_https_feed_url("http://example.org/peers.json")
    assert not _valid_https_feed_url("https://" + "a" * 56 + ".onion/peers.json")
    assert not _valid_https_feed_url("https://user@example.org/peers.json")
    assert not _valid_https_feed_url("https://localhost/peers.json")
    assert not _valid_https_feed_url("https://127.0.0.1/peers.json")


def test_onion_feed_requires_valid_signed_peer_records(tmp_path, monkeypatch):
    record = _signed_record()
    config = tmp_path / "network-discovery.json"
    config.write_text(json.dumps({
        "tor_onion_feeds": ["http://" + "a" * 56 + ".onion/peers.json"],
    }))

    class Response:
        status_code = 200

        def iter_content(self, chunk_size):
            document = {"schema": "IAOGPT_ONION_PEER_DIRECTORY_V1", "records": [record]}
            yield json.dumps(document).encode()

    class Session:
        trust_env = True

        def get(self, url, **kwargs):
            assert kwargs["proxies"]["http"].startswith("socks5h://")
            assert kwargs["allow_redirects"] is False
            assert kwargs["stream"] is True
            return Response()

        def close(self):
            pass

    monkeypatch.setitem(sys.modules, "requests", SimpleNamespace(Session=Session))
    result = fetch_onion_peer_feed(config, socks_host="peer-tor", socks_port=9050)
    assert result["status"] == "SIGNED_ONION_PEERS_DISCOVERED"
    assert result["records_verified"] == 1
    assert result["onion_feeds_fetched"] == 1
    assert result["candidates"][0]["source"] == "tor_onion_signed_directory"


def test_https_mirror_feed_discovers_only_signed_onion_peers(tmp_path, monkeypatch):
    record = _signed_record()
    config = tmp_path / "network-discovery.json"
    config.write_text(json.dumps({
        "tor_onion_feeds": [],
        "tor_https_feeds": ["https://directory.example.org/federation/tor-directory.json"],
    }))

    class Response:
        status_code = 200

        def iter_content(self, chunk_size):
            document = {"schema": "IAOGPT_ONION_PEER_DIRECTORY_V1", "records": [record]}
            yield json.dumps(document).encode()

    class Session:
        trust_env = True

        def get(self, url, **kwargs):
            assert url.startswith("https://directory.example.org/")
            assert kwargs["proxies"] == {}
            assert kwargs["allow_redirects"] is False
            assert kwargs["stream"] is True
            return Response()

        def close(self):
            pass

    monkeypatch.setitem(sys.modules, "requests", SimpleNamespace(Session=Session))
    result = fetch_onion_peer_feed(config)
    assert result["status"] == "SIGNED_ONION_PEERS_DISCOVERED"
    assert result["https_feeds_configured"] == 1
    assert result["https_feeds_fetched"] == 1
    assert result["records_verified"] == 1
    assert result["candidates"][0]["source"] == "https_signed_onion_directory"


def test_invalid_signature_is_rejected(tmp_path, monkeypatch):
    record = _signed_record()
    record["value"]["signature"] = base64.b64encode(b"x" * 64).decode()
    config = tmp_path / "network-discovery.json"
    config.write_text(json.dumps({
        "tor_https_feeds": ["https://directory.example.org/peers.json"],
    }))

    class Response:
        status_code = 200

        def iter_content(self, chunk_size):
            yield json.dumps({
                "schema": "IAOGPT_ONION_PEER_DIRECTORY_V1", "records": [record],
            }).encode()

    class Session:
        trust_env = False

        def get(self, *_args, **kwargs):
            assert kwargs["proxies"] == {}
            assert kwargs["allow_redirects"] is False
            return Response()

        def close(self):
            pass

    monkeypatch.setitem(sys.modules, "requests", SimpleNamespace(Session=Session))
    result = fetch_onion_peer_feed(config)
    assert result["records_verified"] == 0
    assert result["records_rejected"] == 1


def test_dynamic_onion_tunnel_allocates_loopback_peer_address():
    manager = OnionPeerTunnelManager("127.0.0.1", 9050)
    try:
        peer_id = "12D3KooWIAOGPTTestPeerIdentity"
        port = manager.add(peer_id, "a" * 56 + ".onion", 4001)
        assert 1024 <= port <= 65535
        assert manager.add(peer_id, "a" * 56 + ".onion", 4001) == port
    finally:
        manager.close()


def test_default_discovery_config_does_not_depend_on_hosted_directory():
    config_path = Path(__file__).resolve().parents[1] / "config" / "network-discovery.json"
    document = json.loads(config_path.read_text(encoding="utf-8"))
    assert document["tor_onion_feeds"] == []
    assert document["tor_https_feeds"] == []


def test_published_https_directory_template_is_valid_and_empty():
    directory = Path(__file__).resolve().parents[1] / "web" / "federation" / "tor-directory.json"
    document = json.loads(directory.read_text(encoding="utf-8"))
    assert document["schema"] == "IAOGPT_ONION_PEER_DIRECTORY_V1"
    assert document["records"] == []
    assert document["peers"] == []


def test_signed_onion_peer_record_round_trips_through_peer_gossip():
    record = _signed_record()
    raw = json.dumps(
        record["value"], sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")
    batch = build_signed_onion_record_batch([{"key": record["key"], "value": raw}], now=1000)
    assert batch is not None
    decoded = decode_signed_onion_record_batch(batch, now=1001)
    assert decoded is not None
    assert len(decoded) == 1
    assert decoded[0]["key"] == record["key"]
    assert decoded[0]["record"]["libp2p_peer_id"] == record["value"]["libp2p_peer_id"]
    assert decoded[0]["record"]["onion_hostname"] == "a" * 56 + ".onion"


def test_signed_onion_peer_gossip_rejects_forged_record_and_expired_batch():
    record = _signed_record()
    raw = json.dumps(
        record["value"], sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")
    forged = json.loads(raw)
    forged["signature"] = base64.b64encode(b"x" * 64).decode("ascii")
    forged_raw = json.dumps(
        forged, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")
    assert build_signed_onion_record_batch(
        [{"key": record["key"], "value": forged_raw}], now=1000,
    ) is None
    valid = build_signed_onion_record_batch(
        [{"key": record["key"], "value": raw}], now=1000,
    )
    assert valid is not None
    assert decode_signed_onion_record_batch(valid, now=2000) is None


def test_signed_onion_peer_gossip_rejects_tampered_envelope():
    record = _signed_record()
    raw = json.dumps(
        record["value"], sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")
    batch = build_signed_onion_record_batch([{"key": record["key"], "value": raw}], now=1000)
    event = json.loads(batch)
    event["records"][0]["key"] = "/iao/peer/0000000000000000"
    tampered = json.dumps(event, sort_keys=True, separators=(",", ":")).encode("utf-8")
    assert decode_signed_onion_record_batch(tampered, now=1001) is None
