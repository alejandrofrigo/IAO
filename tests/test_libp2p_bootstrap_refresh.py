from datetime import datetime, timezone

import pytest

from tools.refresh_libp2p_bootstrap import build_manifest


def test_refresh_requires_a_live_circuit_relay_reservation_and_peer_identity():
    now = datetime(2026, 12, 29, 14, 0, tzinfo=timezone.utc)
    summary = {
        "result": "PASS",
        "relayReservationEstablished": True,
        "observedAt": now.isoformat(),
        "results": [{
            "peerId": "12D3KooWTestPeer",
            "actualPeerId": "12D3KooWTestPeer",
            "multiaddr": "/ip4/192.0.2.10/udp/4002/quic-v1/webtransport/certhash/uEiTest/p2p/12D3KooWTestPeer",
            "status": "PASS",
            "relayServiceSupported": True,
            "relayReservationEstablished": True,
        }],
    }
    manifest = build_manifest(summary, b"verified-report", "123", "abc123", now)
    assert manifest["discoveryOnly"] is True
    assert manifest["enrollmentPerformed"] is False
    assert manifest["applicationMessagesSent"] is False
    assert manifest["candidates"][0]["relayReservationEstablished"] is True
    assert manifest["source"]["reportSha256"]


def test_refresh_rejects_discovery_only_without_a_relay_reservation():
    summary = {
        "result": "PASS",
        "relayReservationEstablished": False,
        "results": [{
            "peerId": "peer",
            "actualPeerId": "peer",
            "multiaddr": "/ip4/192.0.2.10/udp/4002/quic-v1/webtransport/certhash/uEiTest/p2p/peer",
            "status": "PASS",
            "relayServiceSupported": True,
            "relayReservationEstablished": False,
        }],
    }
    with pytest.raises(ValueError, match="LIVE_CIRCUIT_RELAY_RESERVATION_NOT_PROVEN"):
        build_manifest(summary, b"unverified", "123", "abc123")
