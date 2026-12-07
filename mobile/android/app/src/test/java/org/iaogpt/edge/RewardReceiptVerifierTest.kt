package org.iaogpt.edge

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RewardReceiptVerifierTest {
    @Test fun acceptsOnlyValidIssuerSignature() {
        val issuerSeed = ByteArray(32) { (it + 7).toByte() }
        val privateKey = Ed25519PrivateKeyParameters(issuerSeed, 0)
        val publicKey = privateKey.generatePublicKey().encoded
        val unsigned = VerifiedRewardReceipt(
            eventId = "ab".repeat(16),
            nodeId = "cd".repeat(32),
            credits = 25,
            issuedAt = 1_800_000_000,
            policyVersion = "rewards-v1",
            signature = "00".repeat(64),
        )
        val signer = Ed25519Signer()
        signer.init(true, privateKey)
        val domain = "IAOGPT_REWARD_RECEIPT_V1\u0000".toByteArray()
        val body = RewardReceiptVerifier.canonicalBody(unsigned).toByteArray()
        signer.update(domain, 0, domain.size)
        signer.update(body, 0, body.size)
        val signed = unsigned.copy(signature = signer.generateSignature().joinToString("") { "%02x".format(it) })
        assertTrue(RewardReceiptVerifier.verify(signed, publicKey))
        assertFalse(RewardReceiptVerifier.verify(signed.copy(credits = 26), publicKey))
        assertFalse(RewardReceiptVerifier.verify(signed, ByteArray(32)))
    }

    @Test fun rejectsMalformedOrUntrustedReceipts() {
        val receipt = VerifiedRewardReceipt("bad", "bad", 0, 0, "?", "bad")
        assertFalse(RewardReceiptVerifier.verify(receipt, ByteArray(32)))
    }
}
