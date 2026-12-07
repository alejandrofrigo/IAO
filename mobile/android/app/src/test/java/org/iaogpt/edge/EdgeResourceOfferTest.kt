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
            nonce = "11".repeat(32),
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
        assertEquals("{\"bandwidth_bps\":0,\"battery_min_percent\":35,\"compute_opt_in\":false,\"consent\":true,\"cpu_percent\":0,\"expires_at\":1800003600,\"issued_at\":1800000000,\"memory_bytes\":0,\"node_id\":\"56475aa75463474c0285df5dbf2bcab73da651358839e9b77481b2eab107708c\",\"nonce\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"private_data_access\":false,\"public_key\":\"03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8\",\"remote_code_execution\":false,\"role\":\"storage\",\"schema\":\"iaogpt-edge-resource-offer\",\"signature\":\"e974745376001bd054f5b4462096a717471e45e4531bd5e458f70c65ab07c7e6bc20a03a956e4d1824bf007cfd61621cf1bc6a990a0aff18a64f511f98a87702\",\"storage_bytes\":500000,\"version\":1}", String(EdgeResourceOffer.encodeOffer(offer), Charsets.UTF_8))
    }

    private fun String.hexBytes(): ByteArray = chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    @Test fun ownerRevocationUsesPythonCompatibleSignedSchema() {
        val seed = ByteArray(32) { it.toByte() }
        val revocation = EdgeResourceRevocation.create(
            seed, nowSeconds = 1_800_000_000,
            requestId = "22".repeat(16), nonce = "33".repeat(32),
        )
        assertEquals("iaogpt-edge-resource-revocation", revocation["schema"])
        assertEquals(1, revocation["version"])
        assertEquals("22".repeat(16), revocation["request_id"])
        assertEquals("33".repeat(32), revocation["nonce"])
        val publicKey = (revocation["public_key"] as String).hexBytes()
        val signature = (revocation["signature"] as String).hexBytes()
        val body = revocation - "signature"
        val verifier = Ed25519Signer()
        verifier.init(false, Ed25519PublicKeyParameters(publicKey, 0))
        val domain = "IAOGPT_EDGE_RESOURCE_REVOCATION_V1\u0000".toByteArray()
        val canonical = EdgeResourceOffer.canonicalJson(body).toByteArray()
        verifier.update(domain, 0, domain.size)
        verifier.update(canonical, 0, canonical.size)
        assertTrue(verifier.verifySignature(signature))
        assertEquals(64, (revocation["node_id"] as String).length)
    }

}

