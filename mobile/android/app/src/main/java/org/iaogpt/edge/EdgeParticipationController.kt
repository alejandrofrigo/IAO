package org.iaogpt.edge

import android.content.Context
import android.content.SharedPreferences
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
    private val appPrivateRoot: File = context.filesDir.canonicalFile
    private val identity = EdgeIdentityStore(context)
    private val offerFile = File(context.filesDir, "iaogpt-edge-resource-offer.json")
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
            val root = storageRoot.canonicalFile
            require(isInsideAppPrivateStorage(root)) { "EDGE_STORAGE_OUTSIDE_PRIVATE_APP_AREA" }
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
                .commit()
            check(committed) { "EDGE_CONSENT_PERSISTENCE_FAILED" }

            try {
                transport.start()
                transport.enableStorage(root.absolutePath, verified.storageBytes.toULong(), trustedManifestKeyHex)
            } catch (failure: Exception) {
                revokePreference()
                offerFile.delete()
                runCatching { transport.disableStorage() }
                runCatching { transport.stop() }
                throw failure
            }
        } finally {
            seed.fill(0)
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
                verified.storageBytes != offeredBytes) return failClosed()

            val root = File(rootPath).canonicalFile
            if (!isInsideAppPrivateStorage(root) || !root.isDirectory || !root.canWrite()) return failClosed()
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
        runCatching { transport.disableStorage() }
        try {
            transport.stop()
        } finally {
            deleteLocalStorage(rootPath)
        }
    }

    @Synchronized
    fun isOwnerConsentActive(): Boolean = prefs.getBoolean(KEY_ENABLED, false)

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
        check(isInsideAppPrivateStorage(candidate)) { "EDGE_STORAGE_DELETE_PATH_REJECTED" }
        check(candidate.deleteRecursively() || !candidate.exists()) {
            "EDGE_LOCAL_CIPHERTEXT_DELETE_FAILED"
        }
    }

    private fun isInsideAppPrivateStorage(candidate: File): Boolean {
        val root = appPrivateRoot.absolutePath
        val path = candidate.absolutePath
        // The app root itself is never an acceptable storage/deletion target.
        return path.startsWith(root + File.separator)
    }

    private fun revokePreference(): Boolean = prefs.edit().clear().commit()

    private companion object {
        const val PREFS_NAME = "iaogpt_edge_participation_v1"
        const val KEY_ENABLED = "enabled"
        const val KEY_ROOT = "storage_root"
        const val KEY_OFFERED_BYTES = "offered_bytes"
        const val KEY_PUBLISHER_KEY = "trusted_manifest_key"
        const val MAX_DEVICE_BYTES = 500_000L
    }
}
