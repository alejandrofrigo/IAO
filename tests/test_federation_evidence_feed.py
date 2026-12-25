from __future__ import annotations

import json
from pathlib import Path

import pytest

from omega.federation_evidence_feed import import_public_feed


class FakeInbox:
    def __init__(self):
        self.records = []

    def observe(self, records):
        self.records.extend(records)
        return len(records)


def _feed():
    peer = "12D3KooWPeerIdentity000000000000000000000"
    return {
        "schema": "iaogpt.federation-evidence-feed.v1",
        "status": "READY_FOR_ADMISSION_ATTEMPT",
        "created_at": 1000,
        "source": {
            "run_id": "12345",
            "commit_sha": "a" * 40,
            "conclusion": "success",
        },
        "evidence": {
            "discovered_peers": [{
                "peer_id": peer,
                "multiaddrs": ["/ip4/8.8.8.8/tcp/4001/p2p/" + peer],
            }],
        },
    }


def test_imports_candidates_only_and_deduplicates_feed(monkeypatch, tmp_path):
    feed = _feed()
    monkeypatch.setattr(
        "omega.federation_evidence_feed._read_feed", lambda _url: feed,
    )
    inbox = FakeInbox()
    cursor = tmp_path / "cursor"
    result = import_public_feed(inbox, cursor, url="https://raw.githubusercontent.com/test/feed", now=1001)
    assert result["status"] == "IMPORTED_AS_UNVERIFIED_CANDIDATES"
    assert len(inbox.records) == 1
    assert inbox.records[0]["source"] == "github_actions:12345"
    assert import_public_feed(inbox, cursor, url="https://raw.githubusercontent.com/test/feed", now=1001)["status"] == "UNCHANGED"
    assert len(inbox.records) == 1


def test_rejects_failed_or_stale_evidence(monkeypatch, tmp_path):
    feed = _feed()
    feed["source"]["conclusion"] = "failure"
    monkeypatch.setattr("omega.federation_evidence_feed._read_feed", lambda _url: feed)
    with pytest.raises(ValueError, match="PROVENANCE_INVALID"):
        import_public_feed(FakeInbox(), tmp_path / "cursor", url="https://raw.githubusercontent.com/test/feed", now=1001)
    feed["source"]["conclusion"] = "success"
    feed["created_at"] = 1
    with pytest.raises(ValueError, match="STALE"):
        import_public_feed(FakeInbox(), tmp_path / "cursor", url="https://raw.githubusercontent.com/test/feed", now=1000000)



def test_no_explicit_feed_url_disables_central_fetch(monkeypatch, tmp_path):
    def unexpected_fetch(_url):
        raise AssertionError("central feed must not be contacted by default")

    monkeypatch.setattr(
        "omega.federation_evidence_feed._read_feed", unexpected_fetch,
    )
    inbox = FakeInbox()
    cursor = tmp_path / "cursor"
    result = import_public_feed(inbox, cursor)
    assert result == {"status": "DISABLED_NO_CENTRAL_FEED", "observed": 0}
    assert inbox.records == []
    assert not cursor.exists()

def test_never_accepts_non_raw_github_url():
    with pytest.raises(ValueError, match="URL_INVALID"):
        import_public_feed(FakeInbox(), Path("/tmp/cursor"), url="https://example.com/feed")

def test_public_feed_candidates_enter_durable_inbox_but_remain_unverified(monkeypatch, tmp_path):
    from omega.federation_evidence_inbox import FederationEvidenceInbox

    feed = _feed()
    monkeypatch.setattr(
        "omega.federation_evidence_feed._read_feed", lambda _url: feed,
    )
    inbox = FederationEvidenceInbox(tmp_path / "federation-inbox.sqlite3")
    result = import_public_feed(
        inbox, tmp_path / "cursor",
        url="https://raw.githubusercontent.com/test/feed", now=1001,
    )

    assert result["status"] == "IMPORTED_AS_UNVERIFIED_CANDIDATES"
    status = inbox.status()
    assert status.get("DISCOVERED_UNVERIFIED") == 1
    assert status.get("PROTOCOL_VERIFIED", 0) == 0
    claimed = inbox.claim(limit=1)
    assert len(claimed) == 1
    assert claimed[0]["peer_id"] == feed["evidence"]["discovered_peers"][0]["peer_id"]
    inbox.complete(
        claimed[0]["peer_id"], verified=False,
        reason="SOVEREIGN_LOCAL_CONSENT_REQUIRED",
    )
    assert inbox.status().get("PROTOCOL_VERIFIED", 0) == 0



def test_imports_up_to_128_candidates_per_recurring_feed(monkeypatch, tmp_path):
    feed = _feed()
    peers = []
    for index in range(140):
        peer_id = "12D3KooWPeer" + str(index).zfill(4) + "x" * 24
        peers.append({
            "peer_id": peer_id,
            "multiaddrs": [f"/ip4/8.8.8.{(index % 200) + 1}/tcp/4001/p2p/{peer_id}"],
        })
    feed["evidence"]["discovered_peers"] = peers
    monkeypatch.setattr(
        "omega.federation_evidence_feed._read_feed", lambda _url: feed,
    )
    inbox = FakeInbox()
    result = import_public_feed(
        inbox, tmp_path / "cursor",
        url="https://raw.githubusercontent.com/test/feed", now=1001,
    )
    assert result["observed"] == 128
    assert len(inbox.records) == 128
