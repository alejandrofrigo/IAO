from omega.federation_evidence_inbox import FederationEvidenceInbox


def _record(peer="12D3KooWPeerIdentity000000000000000000000"):
    return {"peer_id": peer, "multiaddrs": ["/ip4/8.8.8.8/tcp/4001/p2p/" + peer],
            "source": "libp2p_kad_dht"}


def test_observations_are_idempotent_and_do_not_grant_membership(tmp_path):
    inbox = FederationEvidenceInbox(tmp_path / "inbox.sqlite3")
    assert inbox.observe([_record()], now=100) == 1
    assert inbox.observe([_record()], now=101) == 1
    assert inbox.status() == {"DISCOVERED_UNVERIFIED": 1, "total": 1}
    claimed = inbox.claim(now=102)
    assert len(claimed) == 1
    assert inbox.claim(now=102) == []
    inbox.complete(claimed[0]["peer_id"], verified=True,
                   attestation={"consent": True, "verified": True}, now=103)
    assert inbox.status() == {"PROTOCOL_VERIFIED": 1, "total": 1}
    # Verified peers are periodically re-claimed to refresh their signed lease.
    renewal = inbox.claim(now=1000)
    assert len(renewal) == 1
    assert renewal[0]["peer_id"] == claimed[0]["peer_id"]
    assert renewal[0]["attempts"] == 2


def test_failed_attempt_uses_backoff_and_can_be_retried(tmp_path):
    inbox = FederationEvidenceInbox(tmp_path / "inbox.sqlite3")
    inbox.observe([_record()], now=100)
    peer = inbox.claim(now=100)[0]["peer_id"]
    inbox.complete(peer, verified=False, reason="TEMPORARY_CONNECTION_TIMEOUT", now=100)
    assert inbox.claim(now=119) == []
    retry = inbox.claim(now=120)
    assert len(retry) == 1
    assert retry[0]["attempts"] == 2


def test_invalid_discovery_never_enters_the_queue(tmp_path):
    inbox = FederationEvidenceInbox(tmp_path / "inbox.sqlite3")
    assert inbox.observe([{"peer_id": "short", "multiaddrs": []}]) == 0
    assert inbox.status() == {"total": 0}


def test_claim_batches_prioritize_unattempted_peers_without_starvation(tmp_path):
    inbox = FederationEvidenceInbox(tmp_path / "fair-queue.sqlite3")
    records = [
        {"peer_id": f"peer-{index:02d}-" + "x" * 20,
         "multiaddrs": [f"/ip4/8.8.8.{index + 1}/tcp/4001/p2p/peer-{index:02d}-" + "x" * 20],
         "source": "test"}
        for index in range(25)
    ]
    inbox.observe(records, now=100)
    first = inbox.claim(limit=12, now=100)
    for item in first:
        inbox.complete(item["peer_id"], verified=False, reason="NO_CONSENT", now=100)
    second = inbox.claim(limit=12, now=101)
    assert len(first) == 12
    assert len(second) == 12
    assert not ({item["peer_id"] for item in first} &
                {item["peer_id"] for item in second})
    for item in second:
        inbox.complete(item["peer_id"], verified=False, reason="NO_CONSENT", now=101)
    third = inbox.claim(limit=12, now=102)
    assert len(third) == 1
    assert third[0]["peer_id"] not in {
        item["peer_id"] for item in first + second
    }


def test_observations_merge_addresses_and_source_provenance(tmp_path):
    inbox = FederationEvidenceInbox(tmp_path / "multi-source.sqlite3")
    peer = "12D3KooWMultiSourcePeerIdentity000000000"
    first = {
        "peer_id": peer,
        "multiaddrs": [f"/ip4/8.8.8.8/tcp/4001/p2p/{peer}"],
        "source": "libp2p_kad_dht",
    }
    second = {
        "peer_id": peer,
        "multiaddrs": [f"/dns4/peer.example/tcp/4001/p2p/{peer}"],
        "source": "signed_peer_gossip",
    }
    assert inbox.observe([first], now=100) == 1
    assert inbox.observe([second], now=101) == 1
    claimed = inbox.claim(now=102)
    assert len(claimed) == 1
    assert set(claimed[0]["multiaddrs"]) == {
        first["multiaddrs"][0], second["multiaddrs"][0]
    }
    assert claimed[0]["sources"] == ["libp2p_kad_dht", "signed_peer_gossip"]
    assert claimed[0]["source"] == "signed_peer_gossip"


def test_multi_source_observation_does_not_downgrade_verified_peer(tmp_path):
    inbox = FederationEvidenceInbox(tmp_path / "verified-multi-source.sqlite3")
    first = _record()
    inbox.observe([first], now=100)
    peer = inbox.claim(now=100)[0]["peer_id"]
    inbox.complete(peer, verified=True, attestation={"signed": True}, now=101)
    inbox.observe([{
        "peer_id": peer,
        "multiaddrs": [f"/dns4/alternate.example/tcp/4001/p2p/{peer}"],
        "source": "signed_peer_gossip",
    }], now=102)
    assert inbox.status() == {"PROTOCOL_VERIFIED": 1, "total": 1}
    renewed = inbox.claim(now=103)
    assert len(renewed) == 1
    assert len(renewed[0]["multiaddrs"]) == 2
    assert set(renewed[0]["sources"]) == {"libp2p_kad_dht", "signed_peer_gossip"}


def test_existing_inbox_schema_is_migrated_without_losing_observations(tmp_path):
    import sqlite3

    path = tmp_path / "legacy.sqlite3"
    with sqlite3.connect(path) as db:
        db.execute("""CREATE TABLE peer_evidence (
            peer_id TEXT PRIMARY KEY, addresses_json TEXT NOT NULL,
            source TEXT NOT NULL, first_seen REAL NOT NULL, last_seen REAL NOT NULL,
            status TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
            next_attempt_at REAL NOT NULL DEFAULT 0, claimed_at REAL,
            last_attempt_at REAL, last_error TEXT, verified_at REAL,
            attestation_json TEXT)""")
        peer = "12D3KooWLegacyPeerIdentity000000000000000"
        db.execute("""INSERT INTO peer_evidence
            (peer_id, addresses_json, source, first_seen, last_seen, status)
            VALUES (?, ?, ?, ?, ?, ?)""",
            (peer, '["/ip4/8.8.8.8/tcp/4001/p2p/' + peer + '"]',
             "legacy_dht", 10, 20, "DISCOVERED_UNVERIFIED"))
    inbox = FederationEvidenceInbox(path)
    inbox.observe([{
        "peer_id": peer,
        "multiaddrs": [f"/dns4/new.example/tcp/4001/p2p/{peer}"],
        "source": "signed_gossip",
    }], now=30)
    claimed = inbox.claim(now=31)
    assert len(claimed) == 1
    assert set(claimed[0]["sources"]) == {"legacy_dht", "signed_gossip"}
    assert len(claimed[0]["multiaddrs"]) == 2


def test_explicit_remote_decline_is_respected_without_repeated_dialing(tmp_path):
    inbox = FederationEvidenceInbox(tmp_path / "remote-decline.sqlite3")
    inbox.observe([_record()], now=100)
    peer = inbox.claim(now=100)[0]["peer_id"]
    inbox.complete(peer, verified=False, reason="P2P_REMOTE_CONSENT_MISSING", now=100)
    assert inbox.claim(now=100 + 5 * 60 * 60) == []
    retry = inbox.claim(now=100 + 6 * 60 * 60)
    assert len(retry) == 1


def test_transient_transport_failures_retry_with_short_bounded_delay(tmp_path):
    inbox = FederationEvidenceInbox(tmp_path / "transport-retry.sqlite3")
    inbox.observe([_record()], now=100)
    peer = inbox.claim(now=100)[0]["peer_id"]
    inbox.complete(peer, verified=False, reason="TIMEOUT_CONNECTION", now=100)
    assert inbox.claim(now=119) == []
    assert len(inbox.claim(now=120)) == 1
