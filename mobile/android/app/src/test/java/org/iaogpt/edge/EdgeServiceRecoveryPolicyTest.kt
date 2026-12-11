package org.iaogpt.edge

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class EdgeServiceRecoveryPolicyTest {
    @Test
    fun networkOnlyNodeRestoresOnlyWithAValidPersistedNetworkConsent() {
        assertTrue(EdgeServiceRecoveryPolicy.shouldRestoreNetworkOnly(
            ownerConsentActive = false,
            networkConsentActive = true,
        ))
        assertFalse(EdgeServiceRecoveryPolicy.shouldRestoreNetworkOnly(
            ownerConsentActive = false,
            networkConsentActive = false,
        ))
        assertFalse(EdgeServiceRecoveryPolicy.shouldRestoreNetworkOnly(
            ownerConsentActive = true,
            networkConsentActive = true,
        ))
    }

    @Test
    fun signedNetworkLeaseKeepsForegroundServiceStickyUntilExpiry() {
        assertTrue(EdgeServiceRecoveryPolicy.shouldStartSticky(
            ownerConsentActive = false,
            networkConsentActive = true,
        ))
        assertTrue(EdgeServiceRecoveryPolicy.shouldStartSticky(
            ownerConsentActive = true,
            networkConsentActive = true,
        ))
        assertFalse(EdgeServiceRecoveryPolicy.shouldStartSticky(
            ownerConsentActive = false,
            networkConsentActive = false,
        ))
    }
}
