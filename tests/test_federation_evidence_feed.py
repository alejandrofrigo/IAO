from __future__ import annotations

from omega.federation_evidence_feed import import_public_feed


class FakeInbox:
    def __init__(self):
        self.records = []

    def observe(self, records):
        self.records.extend(records)
        return len(records)


def test_github_and_http_candidate_feeds_are_permanently_disabled(tmp_path, monkeypatch):
    def unexpected_network_access(*_args, **_kwargs):
        raise AssertionError("federation must not fetch GitHub or HTTP directories")

    monkeypatch.setattr("urllib.request.urlopen", unexpected_network_access)
    inbox = FakeInbox()
    cursor = tmp_path / "cursor"
    result = import_public_feed(
        inbox,
        cursor,
        url="https://raw.githubusercontent.com/example/peer-feed.json",
        now=1001,
    )
    assert result == {"status": "PERMANENTLY_DISABLED_P2P_ONLY", "observed": 0}
    assert inbox.records == []
    assert not cursor.exists()


def test_no_feed_url_remains_disabled_without_network_access(tmp_path):
    inbox = FakeInbox()
    result = import_public_feed(inbox, tmp_path / "cursor")
    assert result == {"status": "PERMANENTLY_DISABLED_P2P_ONLY", "observed": 0}
    assert inbox.records == []
