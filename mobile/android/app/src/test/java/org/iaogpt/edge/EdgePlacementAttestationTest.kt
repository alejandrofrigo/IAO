package org.iaogpt.edge

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.security.MessageDigest

class EdgePlacementAttestationTest {
    @Test fun signsOnlyExactRetrievedCiphertext() {
        val seed = ByteArray(32) { (it + 3).toByte() }
        val ciphertext = ByteArray(2048) { (it % 251).toByte() }
        val hash = MessageDigest.getInstance("SHA-256")
            .digest(ciphertext).joinToString("") { "%02x".format(it) }
        val challenge = mapOf<String, Any>(
            "assignment_id" to "ab".repeat(16),
            "challenge_id" to "cd".repeat(16),
            "nonce" to "ef".repeat(32),
            "target_node_id" to "12".repeat(32),
            "shard_sha256" to hash,
            "size_bytes" to ciphertext.size,
        )
        val proof = EdgePlacementAttestation.create(seed, challenge, ciphertext, 1_800_000_000)
        assertEquals(hash, proof["shard_sha256"])
        assertEquals(ciphertext.size, proof["size_bytes"])
        assertEquals("12".repeat(32), proof["target_node_id"])
        assertEquals(false, proof.containsKey("nonce"))

        val privateKey = Ed25519PrivateKeyParameters(seed, 0)
        val signedBody = mapOf<String, Any>(
            "assignment_id" to proof.getValue("assignment_id"),
            "challenge_id" to proof.getValue("challenge_id"),
            "nonce" to challenge.getValue("nonce"),
            "shard_sha256" to proof.getValue("shard_sha256"),
            "size_bytes" to proof.getValue("size_bytes"),
            "target_node_id" to proof.getValue("target_node_id"),
            "verified_at" to proof.getValue("verified_at"),
            "verifier_node_id" to proof.getValue("verifier_node_id"),
        )
        val verifier = Ed25519Signer()
        verifier.init(false, privateKey.generatePublicKey())
        val domain = "IAOGPT_EDGE_PLACEMENT_PROOF_V1\u0000".toByteArray()
        val body = EdgeResourceOffer.canonicalJson(signedBody).toByteArray()
        verifier.update(domain, 0, domain.size)
        verifier.update(body, 0, body.size)
        val signature = (proof.getValue("signature") as String)
            .chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        assertEquals(true, verifier.verifySignature(signature))
    }

    @Test fun refusesWrongHashOrSize() {
        val seed = ByteArray(32) { it.toByte() }
        val bytes = ByteArray(128) { 7 }
        val challenge = mapOf<String, Any>(
            "assignment_id" to "ab".repeat(16),
            "challenge_id" to "cd".repeat(16),
            "nonce" to "ef".repeat(32),
            "target_node_id" to "12".repeat(32),
            "shard_sha256" to "00".repeat(32),
            "size_bytes" to bytes.size,
        )
        assertThrows(IllegalArgumentException::class.java) {
            EdgePlacementAttestation.create(seed, challenge, bytes)
        }
    }
}
