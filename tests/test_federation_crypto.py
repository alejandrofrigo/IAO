from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
import pytest

from omega.federation_crypto import (
    EncryptedEnvelopeError, load_or_create_encryption_key, open_message,
    public_encryption_key, seal_message,
)


def raw_public(key):
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def test_two_independent_nodes_exchange_confidential_authenticated_payloads():
    alice_sign, bob_sign = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    alice_box, bob_box = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    alice_id, bob_id = "a" * 16, "b" * 16
    secret = b"private reasoning request: confidential between peers"
    request = seal_message(
        secret, sender_id=alice_id, recipient_id=bob_id,
        recipient_encryption_public_key=public_encryption_key(bob_box),
        sender_signing_key=alice_sign, message_id="1" * 32,
    )
    assert secret.decode() not in str(request)
    assert open_message(
        request, expected_sender_id=alice_id, expected_recipient_id=bob_id,
        sender_signing_public_key=raw_public(alice_sign),
        recipient_encryption_private_key=bob_box,
    ) == secret

    reply = seal_message(
        b"authenticated response", sender_id=bob_id, recipient_id=alice_id,
        recipient_encryption_public_key=public_encryption_key(alice_box),
        sender_signing_key=bob_sign,
    )
    assert open_message(
        reply, expected_sender_id=bob_id, expected_recipient_id=alice_id,
        sender_signing_public_key=raw_public(bob_sign),
        recipient_encryption_private_key=alice_box,
    ) == b"authenticated response"


def test_tampering_wrong_recipient_and_wrong_signer_fail_closed():
    alice = Ed25519PrivateKey.generate()
    bob = X25519PrivateKey.generate()
    envelope = seal_message(
        b"hello", sender_id="a" * 16, recipient_id="b" * 16,
        recipient_encryption_public_key=public_encryption_key(bob),
        sender_signing_key=alice,
    )
    tampered = dict(envelope)
    tampered["ciphertext"] = tampered["ciphertext"][:-4] + "AAAA"
    with pytest.raises(EncryptedEnvelopeError, match="SENDER_SIGNATURE_INVALID"):
        open_message(
            tampered, expected_sender_id="a" * 16, expected_recipient_id="b" * 16,
            sender_signing_public_key=raw_public(alice),
            recipient_encryption_private_key=bob,
        )
    with pytest.raises(EncryptedEnvelopeError, match="ENVELOPE_ROUTING_INVALID"):
        open_message(
            envelope, expected_sender_id="a" * 16, expected_recipient_id="c" * 16,
            sender_signing_public_key=raw_public(alice),
            recipient_encryption_private_key=bob,
        )
    with pytest.raises(EncryptedEnvelopeError, match="SENDER_SIGNATURE_INVALID"):
        open_message(
            envelope, expected_sender_id="a" * 16, expected_recipient_id="b" * 16,
            sender_signing_public_key=raw_public(Ed25519PrivateKey.generate()),
            recipient_encryption_private_key=bob,
        )


def test_recipient_key_persistence_and_permissions(tmp_path):
    path = tmp_path / "identity" / "x25519.key"
    first = load_or_create_encryption_key(path)
    second = load_or_create_encryption_key(path)
    assert public_encryption_key(first) == public_encryption_key(second)
    assert path.stat().st_mode & 0o777 == 0o600


def test_key_loader_rejects_symlink(tmp_path):
    target = tmp_path / "target"
    target.write_bytes(b"x" * 32)
    link = tmp_path / "key"
    link.symlink_to(target)
    with pytest.raises(RuntimeError, match="SYMLINK_REFUSED"):
        load_or_create_encryption_key(link)


def test_invalid_plaintext_and_public_key_are_rejected():
    signer = Ed25519PrivateKey.generate()
    with pytest.raises(EncryptedEnvelopeError, match="PLAINTEXT_SIZE_INVALID"):
        seal_message(
            b"x" * 32769, sender_id="a" * 16, recipient_id="b" * 16,
            recipient_encryption_public_key="1" * 64, sender_signing_key=signer,
        )
    with pytest.raises(EncryptedEnvelopeError, match="RECIPIENT_ENCRYPTION_KEY_INVALID"):
        seal_message(
            b"x", sender_id="a" * 16, recipient_id="b" * 16,
            recipient_encryption_public_key="not-a-key", sender_signing_key=signer,
        )
