from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.network_pulse import PulseStore, create_pulse, verify_pulse


def test_signed_pulse_verifies_and_expires():
    key = Ed25519PrivateKey.generate()
    pulse = create_pulse(key, 1, timestamp=1000, ttl_seconds=90)
    assert verify_pulse(pulse, now=1010)["peer_id"] == pulse["peer_id"]
    with pytest.raises(ValueError, match="PULSE_EXPIRED"):
        verify_pulse(pulse, now=1091)


def test_pulse_rejects_tampering_and_identity_substitution():
    key = Ed25519PrivateKey.generate()
    pulse = create_pulse(key, 1, timestamp=1000)
    changed = dict(pulse, sequence=2)
    with pytest.raises(ValueError, match="INVALID_PULSE_SIGNATURE_OR_IDENTITY"):
        verify_pulse(changed, now=1001)
    changed = dict(pulse, peer_id="12D3KooWforged")
    with pytest.raises(ValueError, match="INVALID_PULSE_SIGNATURE_OR_IDENTITY"):
        verify_pulse(changed, now=1001)


def test_pulse_store_persists_sequence_and_rejects_replay(tmp_path):
    key = Ed25519PrivateKey.generate()
    store = PulseStore(tmp_path / "pulses.sqlite3")
    first = create_pulse(key, 1, timestamp=1000, ttl_seconds=90)
    store.accept(first, now=1001)
    with pytest.raises(ValueError, match="PULSE_REPLAY_OR_OUT_OF_ORDER"):
        store.accept(first, now=1002)
    second = create_pulse(key, 2, timestamp=1002, ttl_seconds=90)
    store.accept(second, now=1003)
    reopened = PulseStore(tmp_path / "pulses.sqlite3")
    assert reopened.live_peers(now=1004)[0]["sequence"] == 2


def test_pulse_ttl_is_bounded():
    key = Ed25519PrivateKey.generate()
    with pytest.raises(ValueError, match="INVALID_PULSE_TTL"):
        create_pulse(key, 1, ttl_seconds=3600)


def test_pulse_uses_libp2p_peer_id_and_versioned_fixed_ttl():
    key = Ed25519PrivateKey.generate()
    pulse = create_pulse(key, 1, timestamp=1000)
    assert pulse["schema"] == "iaogpt-network-pulse"
    assert pulse["version"] == 1
    assert pulse["ttl_seconds"] == 90
    assert pulse["peer_id"].startswith("12D3Koo")
    assert verify_pulse(pulse, now=1010)["peer_id"] == pulse["peer_id"]


def test_pulse_must_match_authenticated_transport_peer():
    key = Ed25519PrivateKey.generate()
    pulse = create_pulse(key, 1, timestamp=1000)
    with pytest.raises(ValueError, match="PULSE_TRANSPORT_IDENTITY_MISMATCH"):
        verify_pulse(pulse, now=1001, authenticated_source="12D3KooWwrong")
    assert verify_pulse(
        pulse, now=1001, authenticated_source=pulse["peer_id"]
    )["peer_id"] == pulse["peer_id"]
