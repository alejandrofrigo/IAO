from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import json

import pytest

from omega.release_distribution import (
    ReleaseRecordValidator,
    create_announcement,
    verify_announcement,
)


def sample():
    key = Ed25519PrivateKey.generate()
    document = create_announcement(
        key,
        version="peer-1",
        commit="a" * 40,
        sha256="b" * 64,
        package_url=(
            "https://github.com/alejandrofrigo/IAO/releases/download/x/package.zip"
        ),
        manifest_url=(
            "https://github.com/alejandrofrigo/IAO/releases/download/x/manifest.json"
        ),
        now=1000,
        ttl_seconds=3600,
    )
    return key, document


def test_signed_announcement_round_trip():
    _, document = sample()
    assert verify_announcement(document, now=1001)["sha256"] == "b" * 64


def test_rejects_tampered_digest():
    _, document = sample()
    document["sha256"] = "c" * 64
    with pytest.raises(ValueError, match="RELEASE_SIGNATURE_INVALID"):
        verify_announcement(document, now=1001)


def test_rejects_expired_announcement():
    _, document = sample()
    with pytest.raises(ValueError, match="RELEASE_ANNOUNCEMENT_EXPIRED_OR_INVALID"):
        verify_announcement(document, now=5000)


def test_rejects_untrusted_publisher():
    _, document = sample()
    with pytest.raises(ValueError, match="RELEASE_PUBLISHER_NOT_TRUSTED"):
        verify_announcement(
            document, now=1001, trusted_public_keys={"00" * 32},
        )


def test_dht_validator_binds_key_to_digest():
    _, document = sample()
    validator = ReleaseRecordValidator()
    payload = json.dumps(document, sort_keys=True, separators=(",", ":")).encode()
    validator.validate("/iaogpt-release/" + "b" * 64, payload, now=1001)
    with pytest.raises(ValueError, match="RELEASE_DHT_KEY_BINDING_INVALID"):
        validator.validate("/iaogpt-release/" + "c" * 64, payload, now=1001)
