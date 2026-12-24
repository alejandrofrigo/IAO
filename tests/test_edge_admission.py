from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.edge_admission import (
    EdgeAdmissionRegistry,
    create_resource_offer,
    verify_resource_offer,
)


def storage_offer(key, *, now=1000, nonce_consent=True):
    return create_resource_offer(
        key, role="storage", storage_bytes=500_000,
        bandwidth_bps=1_000_000, battery_min_percent=35,
        battery_opt_in=True,
        consent=nonce_consent, now=now, lease_seconds=600,
    )


def test_signed_storage_opt_in_is_automatically_admitted_and_persistent(tmp_path):
    key = Ed25519PrivateKey.generate()
    offer = storage_offer(key)
    assert verify_resource_offer(offer, now=1100)["ok"]
    registry = EdgeAdmissionRegistry(tmp_path / "edge.sqlite3")
    result = registry.admit(offer, now=1100)
    assert result["status"] == "ACTIVE_LIMITED"
    reopened = EdgeAdmissionRegistry(tmp_path / "edge.sqlite3")
    assert reopened.get(result["node_id"], now=1200)["status"] == "ACTIVE_LIMITED"


def test_replayed_offer_and_missing_consent_are_rejected(tmp_path):
    key = Ed25519PrivateKey.generate()
    offer = storage_offer(key)
    registry = EdgeAdmissionRegistry(tmp_path / "edge.sqlite3")
    registry.admit(offer, now=1100)
    with pytest.raises(ValueError, match="REPLAY_REJECTED"):
        registry.admit(offer, now=1101)
    with pytest.raises(ValueError, match="EXPLICIT_CONSENT"):
        storage_offer(key, nonce_consent=False)


def test_tampering_expiry_and_revocation_are_enforced(tmp_path):
    key = Ed25519PrivateKey.generate()
    offer = storage_offer(key)
    altered = {**offer, "storage_bytes": 1}
    assert verify_resource_offer(altered, now=1100)["ok"] is False
    assert verify_resource_offer(offer, now=2000)["error"] == "EDGE_OFFER_POLICY_INVALID"
    registry = EdgeAdmissionRegistry(tmp_path / "edge.sqlite3")
    admitted = registry.admit(offer, now=1100)
    assert registry.revoke(admitted["node_id"]) is True
    assert registry.get(admitted["node_id"], now=1200)["status"] == "REVOKED"


def test_battery_use_requires_separate_signed_opt_in():
    key = Ed25519PrivateKey.generate()
    offer = create_resource_offer(
        key, role="storage", storage_bytes=4096, bandwidth_bps=1_000_000,
        battery_min_percent=35, battery_opt_in=False, consent=True, now=1000,
    )
    verified = verify_resource_offer(offer, now=1001)
    assert verified["ok"] is True
    assert verified["granted_resources"]["battery_opt_in"] is False
    assert verified["granted_resources"]["bandwidth_bps"] == 1_000_000


def test_compute_requires_separate_explicit_opt_in():
    key = Ed25519PrivateKey.generate()
    with pytest.raises(ValueError, match="COMPUTE_OPT_IN_REQUIRED"):
        create_resource_offer(
            key, role="compute", memory_bytes=1024, cpu_percent=10,
            consent=True, compute_opt_in=False,
        )
    offer = create_resource_offer(
        key, role="compute", memory_bytes=1024, cpu_percent=10,
        consent=True, compute_opt_in=True,
    )
    assert verify_resource_offer(offer)["ok"] is True


def test_storage_offer_supports_large_operator_bounded_quotas():
    key = Ed25519PrivateKey.generate()
    with pytest.raises(ValueError, match="MEMORY_OR_STORAGE_INVALID"):
        create_resource_offer(
            key, role="storage", storage_bytes=(1 << 40) + 1,
            bandwidth_bps=1_000_000, consent=True,
        )
    offer = create_resource_offer(
        key, role="storage", storage_bytes=512 * 1024 * 1024,
        bandwidth_bps=1_000_000, consent=True,
    )
    assert verify_resource_offer(offer)["ok"] is True


def test_outbound_storage_offer_refresh_state_is_durable_and_rate_limited(tmp_path):
    registry = EdgeAdmissionRegistry(tmp_path / "edge.sqlite3")
    peer = "12D3KooW" + "A" * 40
    assert registry.resource_offer_due(peer, now=1000) is True

    registry.record_resource_offer_attempt(
        peer, status="ACTIVE_LIMITED", expires_at=10000, now=1000,
    )
    assert registry.resource_offer_due(peer, now=2000) is False
    assert registry.resource_offer_due(
        peer, now=7000, refresh_before=3600,
    ) is True

    registry.record_resource_offer_attempt(
        peer, status="RETRYABLE_FAILURE", expires_at=0, now=7000,
    )
    reopened = EdgeAdmissionRegistry(tmp_path / "edge.sqlite3")
    assert reopened.resource_offer_due(peer, now=7899) is False
    assert reopened.resource_offer_due(peer, now=7900) is True
