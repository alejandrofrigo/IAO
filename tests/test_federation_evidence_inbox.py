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
    inbox.complete(peer, verified=False, reason="P2P_REMOTE_CONSENT_MISSING", now=100)
    assert inbox.claim(now=159) == []
    retry = inbox.claim(now=160)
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
