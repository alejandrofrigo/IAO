package org.iaogpt.edge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class EdgeAdmissionOfferVerifierTest {
    @Test fun verifiesOwnerSignedStorageOffer() {
        val offer = EdgeResourceOffer.createStorageOffer(
            ByteArray(32) { it.toByte() },
            nowSeconds = 1_800_000_000,
            leaseSeconds = 3600,
            storageBytes = 500_000,
            bandwidthBps = 1_000_000L,
            batteryOptIn = true,
            batteryMinPercent = 35,
            nonce = "11".repeat(32),
        )
        val verified = EdgeAdmissionOfferVerifier.verifyStorageOffer(
            EdgeResourceOffer.encodeOffer(offer), nowSeconds = 1_800_000_001
        )
        assertEquals(500_000L, verified.storageBytes)
        assertEquals(1_800_003_600L, verified.expiresAt)
        assertEquals(64, verified.nodeId.length)
        assertEquals(1_000_000L, verified.bandwidthBps)
        assertEquals(true, verified.batteryOptIn)
        assertEquals(35, verified.batteryMinPercent)
    }

    @Test fun defaultStorageOfferDoesNotGrantNetworkOrBatteryUse() {
        val offer = EdgeResourceOffer.createStorageOffer(
            ByteArray(32) { it.toByte() },
            nowSeconds = 1_800_000_000,
            nonce = "55".repeat(32),
        )
        val verified = EdgeAdmissionOfferVerifier.verifyStorageOffer(
            EdgeResourceOffer.encodeOffer(offer), nowSeconds = 1_800_000_001
        )
        assertEquals(0L, verified.bandwidthBps)
        assertFalse(verified.batteryOptIn)
    }

    @Test fun rejectsTamperedOfferAndExpiredLease() {
        val offer = EdgeResourceOffer.createStorageOffer(
            ByteArray(32) { it.toByte() },
            nowSeconds = 1_800_000_000,
            nonce = "22".repeat(32),
        ).toMutableMap()
        offer["storage_bytes"] = 500_001L
        assertThrows(IllegalArgumentException::class.java) {
            EdgeAdmissionOfferVerifier.verifyStorageOffer(
                EdgeResourceOffer.encodeOffer(offer), nowSeconds = 1_800_000_001
            )
        }
        val valid = EdgeResourceOffer.createStorageOffer(
            ByteArray(32) { it.toByte() },
            nowSeconds = 1_800_000_000,
            nonce = "33".repeat(32),
        )
        assertThrows(IllegalArgumentException::class.java) {
            EdgeAdmissionOfferVerifier.verifyStorageOffer(
                EdgeResourceOffer.encodeOffer(valid), nowSeconds = 1_800_100_000
            )
        }
    }

    @Test fun rejectsOffersWithComputeOrPrivateDataPolicy() {
        val offer = EdgeResourceOffer.createStorageOffer(
            ByteArray(32) { it.toByte() },
            nowSeconds = 1_800_000_000,
            nonce = "44".repeat(32),
        ).toMutableMap()
        offer["private_data_access"] = true
        assertThrows(IllegalArgumentException::class.java) {
            EdgeAdmissionOfferVerifier.verifyStorageOffer(
                EdgeResourceOffer.encodeOffer(offer), nowSeconds = 1_800_000_001
            )
        }
    }

    @Test fun verifiesSignedNetworkOnlyConsentWithoutStorageOrCompute() {
        val seed = ByteArray(32) { (it + 1).toByte() }
        val publicKey = EdgeResourceOffer.publicKeyHex(seed)
        val signed = EdgeNetworkConsent.create(
            seed,
            nowSeconds = 1_800_000_000,
            leaseSeconds = 3600,
            bandwidthBps = 1_000_000L,
            nonce = "66".repeat(32),
        )
        assertTrue(EdgeNetworkConsent.verify(signed, publicKey, nowSeconds = 1_800_000_001))

        val tampered = String(signed, Charsets.UTF_8).replace(
            "\"storage_opt_in\":false", "\"storage_opt_in\":true"
        ).toByteArray(Charsets.UTF_8)
        assertThrows(IllegalArgumentException::class.java) {
            EdgeNetworkConsent.verify(tampered, publicKey, nowSeconds = 1_800_000_001)
        }
        assertThrows(IllegalArgumentException::class.java) {
            EdgeNetworkConsent.verify(signed, publicKey, nowSeconds = 1_800_004_000)
        }
    }


}
