package org.iaogpt.edge

import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class EdgeResourceOfferTest {
    @Test fun storageOfferIsPythonSchemaCompatibleAndSigned() {
        val seed = ByteArray(32) { it.toByte() }
        val offer = EdgeResourceOffer.createStorageOffer(
            seed, nowSeconds = 1_800_000_000, leaseSeconds = 3600,
            storageBytes = 500_000, batteryMinPercent = 35,
        )
        assertEquals("iaogpt-edge-resource-offer", offer["schema"])
        assertEquals("storage", offer["role"])
        assertEquals(500_000L, offer["storage_bytes"])
        assertEquals(0, offer["memory_bytes"])
        assertEquals(0, offer["cpu_percent"])
        assertEquals(false, offer["compute_opt_in"])
        assertEquals(false, offer["remote_code_execution"])
        assertEquals(false, offer["private_data_access"])
        val publicKey = (offer["public_key"] as String).hexBytes()
        val signature = (offer["signature"] as String).hexBytes()
        val body = offer - "signature"
        val verifier = Ed25519Signer()
        verifier.init(false, Ed25519PublicKeyParameters(publicKey, 0))
        val domain = "IAOGPT_EDGE_RESOURCE_OFFER_V1\u0000".toByteArray()
        val canonical = EdgeResourceOffer.canonicalJson(body).toByteArray()
        verifier.update(domain, 0, domain.size)
        verifier.update(canonical, 0, canonical.size)
        assertTrue(verifier.verifySignature(signature))
    }

    private fun String.hexBytes(): ByteArray = chunked(2).map { it.toInt(16).toByte() }.toByteArray()
}
