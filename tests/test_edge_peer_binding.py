import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.edge_peer_binding import (
    PeerBindingError,
    create_peer_binding,
    derive_libp2p_peer_id,
    verify_peer_binding,
)


class EdgePeerBindingTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        self.nonce = "ab" * 32

    def test_derives_libp2p_peer_id_from_ed25519_public_key(self):
        public = self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        peer_id = derive_libp2p_peer_id(public)
        self.assertTrue(peer_id.startswith("12D3KooW"))
        self.assertEqual(len(peer_id), 52)
        self.assertEqual(peer_id, derive_libp2p_peer_id(public))

    def test_signed_binding_verifies_and_binds_both_identities(self):
        binding = create_peer_binding(self.key, nonce=self.nonce, issued_at=1_800_000_000)
        verified = verify_peer_binding(
            binding, expected_nonce=self.nonce, now=1_800_000_000
        )
        self.assertEqual(binding["node_id"], verified["node_id"])
        self.assertEqual(binding["peer_id"], verified["peer_id"])

    def test_rejects_peer_id_substitution(self):
        binding = create_peer_binding(self.key, nonce=self.nonce, issued_at=1_800_000_000)
        binding["peer_id"] = "12D3KooW" + "1" * 44
        with self.assertRaisesRegex(PeerBindingError, "PEER_BINDING_PEER_ID_MISMATCH"):
            verify_peer_binding(binding, expected_nonce=self.nonce, now=1_800_000_000)

    def test_rejects_replay_with_different_nonce(self):
        binding = create_peer_binding(self.key, nonce=self.nonce, issued_at=1_800_000_000)
        with self.assertRaisesRegex(PeerBindingError, "PEER_BINDING_INVALID"):
            verify_peer_binding(binding, expected_nonce="cd" * 32, now=1_800_000_000)

    def test_rejects_signature_tampering(self):
        binding = create_peer_binding(self.key, nonce=self.nonce, issued_at=1_800_000_000)
        binding["issued_at"] += 1
        with self.assertRaisesRegex(PeerBindingError, "PEER_BINDING_SIGNATURE_INVALID"):
            verify_peer_binding(binding, expected_nonce=self.nonce, now=1_800_000_000)

    def test_rejects_clock_skew(self):
        binding = create_peer_binding(self.key, nonce=self.nonce, issued_at=1_800_000_000)
        with self.assertRaisesRegex(PeerBindingError, "PEER_BINDING_TIME_INVALID"):
            verify_peer_binding(binding, expected_nonce=self.nonce, now=1_800_000_400)


if __name__ == "__main__":
    unittest.main()
