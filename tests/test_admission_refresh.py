from __future__ import annotations

from omega.admission_refresh import build_admission_refresh_batch
from omega.federation_evidence_inbox import FederationEvidenceInbox


def test_refresh_batch_includes_persisted_peer_missing_from_current_dht():
    peer = "12D3KooWIndependentPeerIdentity000001"
    address = f"/ip4/198.51.100.10/tcp/4001/p2p/{peer}"

    batch = build_admission_refresh_batch(
        [{"peer_id": "12D3KooWDiscoveredPeerIdentity0001",
          "multiaddrs": ["/ip4/198.51.100.11/tcp/4001/p2p/12D3KooWDiscoveredPeerIdentity0001"]}],
        [{"peer_id": peer, "multiaddrs": [address]}],
    )

    assert len(batch) == 2
    persisted = next(item for item in batch if item["peer_id"] == peer)
    assert persisted["source"] == "persisted_independent_peer_registry"
    assert persisted["multiaddrs"] == [address]


def test_refresh_batch_merges_addresses_for_same_peer_and_prefers_dht_source():
    peer = "12D3KooWIndependentPeerIdentity000002"
    first = f"/ip4/198.51.100.12/tcp/4001/p2p/{peer}"
    second = f"/ip4/198.51.100.13/tcp/4001/p2p/{peer}"

    batch = build_admission_refresh_batch(
        [{"peer_id": peer, "multiaddrs": [first]}],
        [{"peer_id": peer, "multiaddrs": [second]}],
    )

    assert batch == [{
        "peer_id": peer,
        "multiaddrs": sorted([first, second]),
        "source": "public_dht",
    }]


def test_persisted_peer_is_requeued_for_signed_lease_refresh(tmp_path):
    peer = "12D3KooWIndependentPeerIdentity000003"
    address = f"/ip4/198.51.100.14/tcp/4001/p2p/{peer}"
    inbox = FederationEvidenceInbox(tmp_path / "inbox.sqlite3")
    persisted = [{"peer_id": peer, "multiaddrs": [address]}]

    first_batch = build_admission_refresh_batch([], persisted)
    assert inbox.observe(first_batch, now=1000) == 1
    first_claim = inbox.claim(limit=1, now=1000)
    assert first_claim[0]["peer_id"] == peer
    inbox.complete(peer, verified=True, attestation={"status": "signed"}, now=1000)

    # A subsequent sovereign cycle observes the persistent registry again.
    assert inbox.observe(build_admission_refresh_batch([], persisted), now=1060) == 1
    second_claim = inbox.claim(limit=1, now=1060)
    assert second_claim[0]["peer_id"] == peer
    assert second_claim[0]["attempts"] == 2


def test_refresh_batch_rejects_unbound_addresses_and_bounds_results():
    peer = "12D3KooWIndependentPeerIdentity000004"
    batch = build_admission_refresh_batch(
        [{"peer_id": peer, "multiaddrs": ["/ip4/198.51.100.15/tcp/4001/p2p/not-the-peer"]}],
        [],
    )
    assert batch == []


def test_transient_refresh_failure_keeps_persisted_reconnect_candidate(tmp_path):
    from omega.persistent_independent_peers import PersistentIndependentPeerRegistry

    peer = "12D3KooWIndependentPeerIdentity000005"
    address = f"/ip4/198.51.100.16/tcp/4001/p2p/{peer}"
    registry = PersistentIndependentPeerRegistry(tmp_path / "independent-peers.json")
    registry.remember_verified(
        peer_id=peer,
        multiaddrs=[address],
        application_node_id="b" * 64,
        application_public_key="a" * 64,
        capabilities=["federation.message"],
        lease_expires_at=2000,
        now=1000,
    )
    inbox = FederationEvidenceInbox(tmp_path / "inbox.sqlite3")

    persisted = registry.load_verified(now=1001)
    assert inbox.observe(build_admission_refresh_batch([], persisted), now=1001) == 1
    claim = inbox.claim(limit=1, now=1001)
    assert claim[0]["peer_id"] == peer
    inbox.complete(peer, verified=False, reason="TEMPORARY_DIAL_TIMEOUT", now=1001)

    # A transport failure withdraws active verification, not the operator's
    # durable reconnect hint or unexpired signed-consent record.
    still_persisted = registry.load_verified(now=1002)
    assert [item["peer_id"] for item in still_persisted] == [peer]
    assert build_admission_refresh_batch([], still_persisted)[0]["peer_id"] == peer
    assert inbox.claim(limit=1, now=1002) == []
    assert inbox.claim(limit=1, now=1061)[0]["peer_id"] == peer
