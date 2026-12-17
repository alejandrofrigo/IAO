import base64, time
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from omega.peer_rotation import PeerRotation
from omega.replica_discovery import PROTOCOL, canonical, peer_id_for_public_key

def signed_record(key, endpoint, issued, expires):
    public = base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode("ascii")
    body = {"protocol": PROTOCOL, "peerId": peer_id_for_public_key(public), "publicKey": public, "endpoint": endpoint, "capabilities": ["replica.store", "replica.audit"], "issuedAt": issued, "expiresAt": expires}
    return {"body": body, "publicKey": public, "signature": base64.b64encode(key.sign(canonical(body))).decode("ascii")}

def test_gossip_deduplicates_and_bounds_hops():
    now = int(time.time() * 1000); key = Ed25519PrivateKey.generate()
    record = signed_record(key, "https://peer.example", now - 1, now + 60000)
    directory = PeerRotation(); calls = []
    send = lambda endpoint, announcement, hops: calls.append((endpoint, hops)) or True
    neighbours = [{"endpoint": "https://n1.example"}, {"endpoint": "https://n2.example"}]
    assert directory.propagate(record, neighbours, send, hop_limit=3) == {"sent": 2, "failed": 0, "skipped": 0}
    assert calls == [("https://n1.example", 2), ("https://n2.example", 2)]
    assert directory.propagate(record, neighbours, send) == {"sent": 0, "failed": 0, "skipped": 2}

def test_peer_id_dedup_and_signed_route_rotation():
    now = int(time.time() * 1000); key = Ed25519PrivateKey.generate()
    first = signed_record(key, "https://old.example", now - 100, now + 60000)
    newer = signed_record(key, "https://new.example", now, now + 90000)
    directory = PeerRotation()
    assert directory.ingest(first, source="registry-a") == (True, "PEER_ADDED")
    assert directory.ingest(newer, source="registry-b") == (True, "PEER_ROUTE_ROTATED")
    peer = next(iter(directory.peers.values()))
    assert peer.endpoint == "https://new.example" and peer.sources == {"registry-a", "registry-b"}
    assert directory.ingest(first, source="registry-a")[0] is False

def test_availability_ewma_and_automatic_failover():
    now = int(time.time() * 1000); a, b = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    directory = PeerRotation()
    ra = signed_record(a, "https://a.example", now - 1, now + 60000)
    rb = signed_record(b, "https://b.example", now - 1, now + 60000)
    directory.ingest(ra, source="seed"); directory.ingest(rb, source="seed")
    aid, bid = ra["body"]["peerId"], rb["body"]["peerId"]
    directory.observe(aid, available=True); directory.observe(bid, available=True)
    directory.observe(aid, available=False)
    assert directory.failover(aid).peer_id == bid and directory.peers[aid].failures == 1

def test_expiry_prunes_peers_and_rejects_stale_records():
    now = int(time.time() * 1000); clock = [now]
    directory = PeerRotation(now_ms=lambda: clock[0]); key = Ed25519PrivateKey.generate()
    record = signed_record(key, "https://peer.example", now - 1, now + 100)
    assert directory.ingest(record, source="seed")[0]
    clock[0] += 101
    assert directory.available_peers() == []
    assert directory.ingest(record, source="seed") == (False, "INVALID_OR_EXPIRED_SIGNED_ANNOUNCEMENT")

def test_source_rotation_prefers_health_then_falls_back():
    directory = PeerRotation(); sources = {"seed-b": "https://b.example", "seed-a": "https://a.example"}
    directory.observe_source("seed-b", available=False); directory.observe_source("seed-a", available=True)
    assert [name for name, _ in directory.rotate_sources(sources)] == ["seed-a", "seed-b"]


def test_failed_gossip_can_retry_and_https_transport_uses_signed_neighbours():
    from unittest.mock import patch
    now = int(time.time() * 1000)
    key, neighbour_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    record = signed_record(key, "https://peer.example", now - 1, now + 60000)
    neighbour = signed_record(neighbour_key, "https://neighbour.example", now - 1, now + 60000)
    directory = PeerRotation()
    with patch("omega.replica_discovery_http.post_json_https", return_value={"accepted": False}) as post:
        assert directory.propagate_over_https(record, [neighbour]) == {
            "sent": 0, "failed": 1, "skipped": 0
        }
        post.assert_called_once_with(
            "https://neighbour.example/v1/peers/announce",
            {"record": record, "hopLimit": 3},
        )
    with patch("omega.replica_discovery_http.post_json_https", return_value={"accepted": True}):
        assert directory.propagate_over_https(record, [neighbour]) == {
            "sent": 1, "failed": 0, "skipped": 0
        }


def test_replica_node_persists_and_serves_verified_peer_announcements(tmp_path):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from omega.replica_server import create_replica_router

    now = int(time.time() * 1000)
    record = signed_record(Ed25519PrivateKey.generate(), "https://remote.example", now - 1, now + 60000)
    app = FastAPI()
    app.include_router(create_replica_router(tmp_path / "replica", enabled=True))
    with TestClient(app) as client:
        envelope = {"record": record, "hopLimit": 3}
        accepted = client.post("/v1/peers/announce", json=envelope)
        assert accepted.status_code == 200 and accepted.json()["accepted"] is True
        duplicate = client.post("/v1/peers/announce", json=envelope)
        assert duplicate.status_code == 200 and duplicate.json()["accepted"] is True
        listing = client.get("/v1/peers/announcements")
        assert listing.status_code == 200
        assert listing.json()["records"] == [record]
        invalid = client.post("/v1/peers/announce", json={
            "record": {**record, "signature": "invalid"}, "hopLimit": 3
        })
        assert invalid.status_code == 400


def test_opted_in_replica_publishes_a_verifiable_short_lived_identity(tmp_path, monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from omega.replica_server import create_replica_router
    from omega.replica_discovery import verify_peer_record

    monkeypatch.setenv("IAO_REPLICA_PUBLIC_ENDPOINT", "https://node.example")
    app = FastAPI()
    app.include_router(create_replica_router(tmp_path / "replica", enabled=True))
    with TestClient(app) as client:
        response = client.get("/v1/peers/identity")
    assert response.status_code == 200
    record = response.json()
    assert verify_peer_record(record)
    assert record["body"]["endpoint"] == "https://node.example"
    assert record["body"]["expiresAt"] - record["body"]["issuedAt"] == 6 * 60 * 60 * 1000


def test_replica_identity_publication_requires_explicit_public_endpoint(tmp_path, monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from omega.replica_server import create_replica_router

    monkeypatch.delenv("IAO_REPLICA_PUBLIC_ENDPOINT", raising=False)
    app = FastAPI()
    app.include_router(create_replica_router(tmp_path / "replica", enabled=True))
    with TestClient(app) as client:
        response = client.get("/v1/peers/identity")
    assert response.status_code == 503
    assert response.json()["detail"] == "PUBLIC_REPLICA_ENDPOINT_REQUIRED"
