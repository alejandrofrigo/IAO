package org.iaogpt.edge

import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.SharedPreferences
import android.os.BatteryManager
import java.io.File

/**
 * Durable owner-controlled consent for the Rust edge node.
 * The controller itself verifies the signed owner offer and binds it to the
 * device's Keystore-protected Ed25519 identity before native activation.
 */
internal class EdgeParticipationController(
    context: Context,
    private val transport: RustEdgeP2PTransport,
) {
    private val appContext = context.applicationContext
    private val appPrivateRoot: File = context.filesDir.canonicalFile
    private val approvedShardRoot: File = File(appPrivateRoot, "iaogpt-edge-shards").canonicalFile
    private val identity = EdgeIdentityStore(context)
    private val offerFile = File(context.filesDir, "iaogpt-edge-resource-offer.json")
    private val networkConsentFile = File(context.filesDir, "iaogpt-edge-network-consent.json")
    private val prefs: SharedPreferences = context.getSharedPreferences(
        PREFS_NAME, Context.MODE_PRIVATE
    )

    @Synchronized
    fun enableByOwnerAction(
        storageRoot: File,
        signedAdmissionOffer: ByteArray,
        trustedManifestKeyHex: String,
    ) {
        require(trustedManifestKeyHex.matches(Regex("^[a-f0-9]{64}$"))) {
            "EDGE_TRUSTED_PUBLISHER_KEY_INVALID"
        }
        var seed = identity.loadOrCreateSeed()
        try {
            val verified = EdgeAdmissionOfferVerifier.verifyStorageOffer(signedAdmissionOffer)
            require(verified.publisherPublicKeyHex == EdgeResourceOffer.publicKeyHex(seed)) {
                "EDGE_OFFER_NOT_BOUND_TO_THIS_DEVICE"
            }
            require(verified.bandwidthBps > 0) { "EDGE_NETWORK_OPT_IN_REQUIRED" }
            require(verified.batteryOptIn) { "EDGE_BATTERY_OPT_IN_REQUIRED" }
            val root = storageRoot.canonicalFile
            require(isApprovedShardStorageRoot(root)) { "EDGE_STORAGE_PATH_NOT_APPROVED" }
            require(root.isDirectory || root.mkdirs()) { "EDGE_STORAGE_DIRECTORY_UNAVAILABLE" }

            val tempOffer = File.createTempFile(".iao-owner-offer-", ".tmp", offerFile.parentFile)
            try {
                tempOffer.outputStream().use { output ->
                    output.write(signedAdmissionOffer)
                    output.flush()
                    output.fd.sync()
                }
                check(tempOffer.renameTo(offerFile)) { "EDGE_OFFER_ATOMIC_WRITE_FAILED" }
            } finally {
                tempOffer.delete()
            }

            // Persist the complete, verified owner decision before starting the Swarm.
            val committed = prefs.edit()
                .putBoolean(KEY_ENABLED, true)
                .putString(KEY_ROOT, root.absolutePath)
                .putLong(KEY_OFFERED_BYTES, verified.storageBytes)
                .putString(KEY_PUBLISHER_KEY, trustedManifestKeyHex)
                .putBoolean(KEY_BATTERY_OPT_IN, verified.batteryOptIn)
                .putInt(KEY_BATTERY_MIN, verified.batteryMinPercent)
                .commit()
            check(committed) { "EDGE_CONSENT_PERSISTENCE_FAILED" }

            // The Activity only persists the signed owner decision. The
            // foreground service starts the Swarm after Android accepts its
            // visible notification and re-verifies battery and offer state.
        } finally {
            seed.fill(0)
        }
    }

    /** Persist the exact signed network-only consent before allowing any P2P dial. */
    @Synchronized
    fun enableNetworkOnlyByOwnerAction(signedConsent: ByteArray) {
        var seed: ByteArray? = null
        try {
            seed = identity.loadOrCreateSeed()
            EdgeNetworkConsent.verify(signedConsent, EdgeResourceOffer.publicKeyHex(seed))
            val temp = File.createTempFile(".iao-network-consent-", ".tmp", networkConsentFile.parentFile)
            try {
                temp.outputStream().use { output ->
                    output.write(signedConsent)
                    output.flush()
                    output.fd.sync()
                }
                check(temp.renameTo(networkConsentFile)) { "EDGE_NETWORK_CONSENT_ATOMIC_WRITE_FAILED" }
            } finally {
                temp.delete()
            }
        } finally {
            seed?.fill(0)
        }
    }

    /** Network-only permission is valid only while its device signature and lease verify. */
    @Synchronized
    fun isNetworkConsentActive(): Boolean {
        if (isOwnerConsentActive()) return true
        var seed: ByteArray? = null
        return try {
            seed = identity.loadOrCreateSeed()
            EdgeNetworkConsent.verify(networkConsentFile.readBytes(), EdgeResourceOffer.publicKeyHex(seed))
        } catch (_: Exception) {
            false
        } finally {
            seed?.fill(0)
        }
    }

    /** Rehydrates only the exact, still-valid owner-signed offer already stored on this device. */
    @Synchronized
    fun resumePreviouslyConsentedNode(): Boolean {
        if (!prefs.getBoolean(KEY_ENABLED, false)) return false
        val rootPath = prefs.getString(KEY_ROOT, null) ?: return failClosed()
        val offeredBytes = prefs.getLong(KEY_OFFERED_BYTES, 0L)
        val publisherKey = prefs.getString(KEY_PUBLISHER_KEY, null) ?: return failClosed()
        if (offeredBytes !in 1..MAX_DEVICE_BYTES ||
            !publisherKey.matches(Regex("^[a-f0-9]{64}$"))) return failClosed()

        var seed: ByteArray? = null
        return try {
            val signedOffer = offerFile.readBytes()
            val verified = EdgeAdmissionOfferVerifier.verifyStorageOffer(signedOffer)
            seed = identity.loadOrCreateSeed()
            if (verified.publisherPublicKeyHex != EdgeResourceOffer.publicKeyHex(seed) ||
                verified.storageBytes != offeredBytes ||
                verified.bandwidthBps <= 0 ||
                !verified.batteryOptIn ||
                verified.batteryMinPercent != prefs.getInt(KEY_BATTERY_MIN, -1) ||
                !prefs.getBoolean(KEY_BATTERY_OPT_IN, false)) return failClosed()

            if (!batteryAllowsParticipation()) return false
            val root = File(rootPath).canonicalFile
            if (!isApprovedShardStorageRoot(root) || !root.isDirectory || !root.canWrite()) return failClosed()
            transport.start()
            transport.enableStorage(root.absolutePath, offeredBytes.toULong(), publisherKey)
            true
        } catch (_: Exception) {
            failClosed()
        } finally {
            seed?.fill(0)
        }
    }

    /** Revoke locally first, then stop serving and terminate the native host. */
    @Synchronized
    fun pauseAndRevoke() {
        // Preserve the authorized path until the node is stopped, then erase
        // only its private ciphertext store. Never delete the app root or an
        // arbitrary path from corrupted preferences.
        val rootPath = prefs.getString(KEY_ROOT, null)
        revokePreference()
        offerFile.delete()
        networkConsentFile.delete()
        runCatching { transport.disableStorage() }
        try {
            transport.stop()
        } finally {
            deleteLocalStorage(rootPath)
        }
    }

    @Synchronized
    fun isOwnerConsentActive(): Boolean = prefs.getBoolean(KEY_ENABLED, false)

    fun isBatteryAboveMinimum(): Boolean = batteryAllowsParticipation()

    /** Pause network/storage service on low battery without revoking owner consent. */
    @Synchronized
    fun pauseForBatteryLimit() {
        runCatching { transport.disableStorage() }
        transport.stop()
    }

    private fun batteryAllowsParticipation(): Boolean {
        if (!prefs.getBoolean(KEY_BATTERY_OPT_IN, false)) return false
        val minimum = prefs.getInt(KEY_BATTERY_MIN, -1)
        if (minimum !in 0..100) return false
        val battery = appContext.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
            ?: return false
        val level = battery.getIntExtra(BatteryManager.EXTRA_LEVEL, -1)
        val scale = battery.getIntExtra(BatteryManager.EXTRA_SCALE, -1)
        if (level < 0 || scale <= 0) return false
        return (level * 100 / scale) >= minimum
    }

    private fun failClosed(): Boolean {
        val rootPath = prefs.getString(KEY_ROOT, null)
        revokePreference()
        offerFile.delete()
        runCatching { transport.disableStorage() }
        runCatching { transport.stop() }
        runCatching { deleteLocalStorage(rootPath) }
        return false
    }

    private fun deleteLocalStorage(rootPath: String?) {
        if (rootPath.isNullOrBlank()) return
        val candidate = File(rootPath).canonicalFile
        check(isApprovedShardStorageRoot(candidate)) { "EDGE_STORAGE_DELETE_PATH_REJECTED" }
        check(candidate.deleteRecursively() || !candidate.exists()) {
            "EDGE_LOCAL_CIPHERTEXT_DELETE_FAILED"
        }
    }

    private fun isApprovedShardStorageRoot(candidate: File): Boolean =
        candidate.canonicalFile == approvedShardRoot

    private fun revokePreference(): Boolean = prefs.edit().clear().commit()

    private companion object {
        const val PREFS_NAME = "iaogpt_edge_participation_v1"
        const val KEY_ENABLED = "enabled"
        const val KEY_ROOT = "storage_root"
        const val KEY_OFFERED_BYTES = "offered_bytes"
        const val KEY_PUBLISHER_KEY = "trusted_manifest_key"
        const val KEY_BATTERY_OPT_IN = "battery_opt_in"
        const val KEY_BATTERY_MIN = "battery_min_percent"
        const val MAX_DEVICE_BYTES = 500_000L
    }
}
