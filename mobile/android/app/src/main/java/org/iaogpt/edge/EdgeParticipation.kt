package org.iaogpt.edge

import android.content.Context
import android.util.Base64
import org.json.JSONObject

class EdgeParticipationController(context: Context, private val transport: RustEdgeP2PTransport) {
    private val prefs = context.getSharedPreferences("iaogpt-owner-consent-v1", Context.MODE_PRIVATE)

    fun isOwnerConsentActive(): Boolean = isNetworkConsentActive()

    fun isNetworkConsentActive(): Boolean =
        prefs.getBoolean("network_opt_in", false) &&
            prefs.getLong("expires_at", 0L) > System.currentTimeMillis() / 1000L

    fun enableNetworkOnlyByOwnerAction(signedConsent: ByteArray, expectedPublicKeyHex: String) {
        require(signedConsent.isNotEmpty() && signedConsent.size <= 8192) {
            "EDGE_NETWORK_CONSENT_INVALID"
        }
        EdgeNetworkConsent.verify(signedConsent, expectedPublicKeyHex)
        val json = JSONObject(String(signedConsent, Charsets.UTF_8))
        require(json.optBoolean("network_opt_in") &&
            !json.optBoolean("storage_opt_in") &&
            !json.optBoolean("compute_opt_in") &&
            !json.optBoolean("remote_code_execution") &&
            !json.optBoolean("private_data_access")) {
            "EDGE_NETWORK_CONSENT_SCOPE_INVALID"
        }
        prefs.edit()
            .putBoolean("network_opt_in", true)
            .putBoolean("network_auto_renew", true)
            .putLong("expires_at", json.getLong("expires_at"))
            .putString("signed_consent", Base64.encodeToString(signedConsent, Base64.NO_WRAP))
            .commit()
    }

    fun revoke() {
        prefs.edit().clear().commit()
        transport.stop()
    }

    companion object {
        private const val CONSENT_PREFS = "iaogpt-owner-consent-v1"
        private const val MAX_CONSENT_AGE_SECONDS = 604_800L
        private const val RENEW_BEFORE_SECONDS = 172_800L
        private const val NEW_LEASE_SECONDS = 604_800L

        fun isNetworkConsentActive(context: Context): Boolean {
            val prefs = context.getSharedPreferences(CONSENT_PREFS, Context.MODE_PRIVATE)
            return prefs.getBoolean("network_opt_in", false) &&
                prefs.getLong("expires_at", 0L) > System.currentTimeMillis() / 1000L
        }

        /**
         * Upgrade a still-valid, correctly signed legacy network-only consent
         * to automatic renewal. Called only when the owner opens the app.
         */
        fun enableAutoRenewForExistingConsent(context: Context, identity: EdgeIdentityStore): Boolean {
            val prefs = context.getSharedPreferences(CONSENT_PREFS, Context.MODE_PRIVATE)
            if (!prefs.getBoolean("network_opt_in", false) ||
                !identity.hasExistingIdentity()) return false
            val encoded = decodeStoredConsent(prefs.getString("signed_consent", null)) ?: return false
            val seed = identity.loadOrCreateSeed()
            return try {
                val publicKey = EdgeResourceOffer.publicKeyHex(seed)
                val previous = verifyStoredConsent(encoded, publicKey) ?: return false
                // The owner has now explicitly requested automatic continuation of
                // this same network-only scope. Upgrade a recent signed legacy lease
                // even if its short original expiry elapsed while the app was updated.
                // A revoked/missing consent or an old (>7 day) document is never revived.
                val now = System.currentTimeMillis() / 1000L
                val issuedAt = previous.getLong("issued_at")
                if (issuedAt > now + 60L || now - issuedAt > MAX_CONSENT_AGE_SECONDS + 300L) {
                    return false
                }
                if (!prefs.edit().putBoolean("network_auto_renew", true).commit()) {
                    return false
                }
                renewNetworkConsentIfNeeded(context, identity)
            } finally {
                seed.fill(0)
            }
        }

        /**
         * Renew only the existing network-only permission, using the same
         * device key and the owner's persisted auto-renew choice. No storage,
         * compute, inference or new device permission is added.
         */
        fun renewNetworkConsentIfNeeded(context: Context, identity: EdgeIdentityStore): Boolean {
            val prefs = context.getSharedPreferences(CONSENT_PREFS, Context.MODE_PRIVATE)
            if (!prefs.getBoolean("network_opt_in", false) ||
                !prefs.getBoolean("network_auto_renew", false) ||
                !identity.hasExistingIdentity()) return false

            val now = System.currentTimeMillis() / 1000L
            val encoded = decodeStoredConsent(prefs.getString("signed_consent", null)) ?: return false
            val seed = identity.loadOrCreateSeed()
            return try {
                val publicKey = EdgeResourceOffer.publicKeyHex(seed)
                val previous = verifyStoredConsent(encoded, publicKey) ?: return false
                val issuedAt = previous.getLong("issued_at")
                if (issuedAt > now + 60L || now - issuedAt > MAX_CONSENT_AGE_SECONDS + 300L) {
                    return false
                }
                val expiresAt = previous.getLong("expires_at")
                if (expiresAt > now + RENEW_BEFORE_SECONDS) return true

                val renewed = EdgeNetworkConsent.create(
                    seed,
                    leaseSeconds = NEW_LEASE_SECONDS,
                    bandwidthBps = 1_000_000L,
                )
                val renewedJson = JSONObject(String(renewed, Charsets.UTF_8))
                prefs.edit()
                    .putBoolean("network_opt_in", true)
                    .putLong("expires_at", renewedJson.getLong("expires_at"))
                    .putString("signed_consent", Base64.encodeToString(renewed, Base64.NO_WRAP))
                    .commit()
            } finally {
                seed.fill(0)
            }
        }

        private fun decodeStoredConsent(encoded: String?): ByteArray? {
            if (encoded.isNullOrBlank()) return null
            return try {
                Base64.decode(encoded, Base64.DEFAULT).takeIf { it.isNotEmpty() && it.size <= 8192 }
            } catch (_: IllegalArgumentException) {
                null
            }
        }

        private fun verifyStoredConsent(encoded: ByteArray, publicKey: String): JSONObject? {
            return try {
                val json = JSONObject(String(encoded, Charsets.UTF_8))
                val issuedAt = json.getLong("issued_at")
                EdgeNetworkConsent.verify(encoded, publicKey, nowSeconds = issuedAt)
                json
            } catch (_: Exception) {
                null
            }
        }
    }
}
