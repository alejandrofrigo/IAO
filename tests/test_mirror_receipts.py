import asyncio
import json
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.mirror_receipts import (
    MirrorReceiptGossipBus, MirrorReceiptValidator, canonical, create_receipt, verify_receipt,
)


def sample():
    key = Ed25519PrivateKey.generate()
    receipt = create_receipt(
        key,
        onion_url="http://" + "a" * 56 + ".onion",
        sha256="b" * 64,
        size_bytes=12345,
        now=1000,
        ttl_seconds=3600,
    )
    return key, receipt


def test_signed_mirror_receipt_round_trip_and_identity():
    _, receipt = sample()
    body = verify_receipt(receipt, now=1001)
    assert body["sha256"] == "b" * 64
    assert body["package_path"] == "/" + "b" * 64 + "/iaogpt-peer-portable.zip"
    assert body["mirror_id"]


def test_mirror_receipt_rejects_tampering_and_expiry():
    _, receipt = sample()
    tampered = dict(receipt, onion_url="http://" + "c" * 56 + ".onion")
    with pytest.raises(ValueError, match="MIRROR_RECEIPT_SIGNATURE_INVALID"):
        verify_receipt(tampered, now=1001)
    with pytest.raises(ValueError, match="MIRROR_RECEIPT_EXPIRED_OR_INVALID"):
        verify_receipt(receipt, now=5000)


def test_mirror_dht_validator_binds_record_key_to_receipt():
    _, receipt = sample()
    validator = MirrorReceiptValidator()
    payload = canonical(receipt)
    validator.validate("/iaogpt-mirror/" + receipt["receipt_id"], payload, now=1001)
    with pytest.raises(ValueError, match="MIRROR_DHT_KEY_BINDING_INVALID"):
        validator.validate("/iaogpt-mirror/" + "c" * 64, payload, now=1001)


def test_mirror_receipt_rejects_non_v3_or_pathful_onion_address():
    key = Ed25519PrivateKey.generate()
    with pytest.raises(ValueError, match="MIRROR_ONION_URL_INVALID"):
        create_receipt(
            key, onion_url="http://example.com", sha256="b" * 64,
            size_bytes=123, now=1000,
        )



class FakePubsub:
    def __init__(self):
        self.published = []
        self.validators = {}

    def set_topic_validator(self, topic, validator, is_async_validator=False):
        self.validators[topic] = validator

    async def publish(self, topic, payload):
        self.published.append((topic, payload))


class FakeDHT:
    def __init__(self):
        self.values = {}

    async def put_value(self, key, payload):
        self.values[key] = payload


def test_cycle_outbox_publishes_to_dht_and_gossip_once(tmp_path):
    key = Ed25519PrivateKey.generate()
    receipt = create_receipt(
        key, onion_url="http://" + "a" * 56 + ".onion",
        sha256="b" * 64, size_bytes=12345, now=int(time.time()),
    )
    outbox = tmp_path / "outbox"
    outbox.mkdir()
    (outbox / (receipt["receipt_id"] + ".json")).write_bytes(canonical(receipt))
    pubsub = FakePubsub()
    bus = MirrorReceiptGossipBus(tmp_path / "inbox.sqlite3", pubsub)
    dht = FakeDHT()

    first = asyncio.run(bus.publish_outbox(dht, outbox))
    second = asyncio.run(bus.publish_outbox(dht, outbox))

    assert first == {"published": 1, "rejected": 0}
    assert second == {"published": 0, "rejected": 0}
    assert "/iaogpt-mirror/" + receipt["receipt_id"] in dht.values
    assert len(pubsub.published) == 1
