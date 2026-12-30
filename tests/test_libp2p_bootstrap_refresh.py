from datetime import datetime, timezone

import pytest

from tools.refresh_libp2p_bootstrap import build_manifest


def test_refresh_requires_a_live_circuit_relay_reservation_and_peer_identity():
    now = datetime(2026, 12, 29, 14, 0, tzinfo=timezone.utc)
    summary = {
        "result": "PASS",
        "relayReservationEstablished": True,
        "webrtcRelayAddressAvailable": True,
        "relayFallbackAvailable": True,
        "localPeerId": "12D3KooWLocalPeer",
        "observedAt": now.isoformat(),
        "results": [{
            "peerId": "12D3KooWTestPeer",
            "actualPeerId": "12D3KooWTestPeer",
            "multiaddr": "/ip4/192.0.2.10/udp/4002/quic-v1/webtransport/certhash/uEiTest/p2p/12D3KooWTestPeer",
            "status": "PASS",
            "relayServiceSupported": True,
            "relayReservationEstablished": True,
            "webrtcRelayAddressAvailable": True,
            "webrtcRelayMultiaddrs": ["/dns/relay.example/udp/4002/quic-v1/webtransport/p2p/12D3KooWTestPeer/p2p-circuit/webrtc/p2p/12D3KooWLocalPeer"],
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


def test_refresh_accepts_ca_signed_dns_webtransport_relay_without_certhash():
    peer_id = "12D3KooWNAHhp6rp11SvCDA84zua3hhEYTLNjgKmEDmt1BddtLdf"
    multiaddr = f"/dns/relay.minip2p.com/udp/19876/quic-v1/webtransport/p2p/{peer_id}"
    summary = {
        "result": "PASS",
        "relayReservationEstablished": True,
        "webrtcRelayAddressAvailable": True,
        "relayFallbackAvailable": True,
        "localPeerId": "12D3KooWLocalPeer",
        "results": [{
            "peerId": peer_id,
            "actualPeerId": peer_id,
            "multiaddr": multiaddr,
            "source": "minip2p-public-relay",
            "status": "PASS",
            "relayServiceSupported": True,
            "relayReservationEstablished": True,
            "webrtcRelayAddressAvailable": True,
            "webrtcRelayMultiaddrs": ["/dns/relay.minip2p.com/udp/19876/quic-v1/webtransport/p2p/" + peer_id + "/p2p-circuit/webrtc/p2p/12D3KooWLocalPeer"],
        }],
    }
    manifest = build_manifest(summary, b"verified-ca-relay", "456", "def456")
    candidate = manifest["candidates"][0]
    assert candidate["transport"] == "webtransport"
    assert candidate["verificationStatus"] == "VERIFIED"
    assert candidate["source"] == "minip2p-public-relay"


def test_refresh_rejects_relay_reservation_without_browser_webrtc_listener():
    summary = {
        "result": "PASS",
        "relayReservationEstablished": True,
        "webrtcRelayAddressAvailable": False,
        "relayFallbackAvailable": False,
        "results": [{
            "peerId": "peer",
            "actualPeerId": "peer",
            "multiaddr": "/dns/relay.example/udp/4002/quic-v1/webtransport/p2p/peer",
            "status": "PASS",
            "relayServiceSupported": True,
            "relayReservationEstablished": True,
        }],
    }
    with pytest.raises(ValueError, match="LIBP2P_WEBRTC_RELAY_FALLBACK_NOT_PROVEN"):
        build_manifest(summary, b"relay-only", "789", "ghi789")
