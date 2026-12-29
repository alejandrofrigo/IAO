import pytest

from omega.peer_gossip_supervisor import (
    DISABLED_REASON,
    PeerGossipSupervisor,
)


def test_legacy_https_gossip_supervisor_is_disabled(tmp_path):
    supervisor = PeerGossipSupervisor(tmp_path, {"seed": "https://example.invalid"})
    report = supervisor.run_once()
    assert report["status"] == "PERMANENTLY_DISABLED_P2P_ONLY"
    assert report["transport"] == "LIBP2P_GOSSIPSUB_ONLY"
    assert report["legacyHttpsDiscoveredPeers"] == 0
    assert report["legacyHttpsGossipSent"] == 0


def test_legacy_https_supervisor_cannot_start_a_background_worker(tmp_path):
    supervisor = PeerGossipSupervisor(tmp_path, {})
    with pytest.raises(RuntimeError, match=DISABLED_REASON):
        supervisor.run_forever()
