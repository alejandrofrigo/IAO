package org.iaogpt.edge

import android.content.Context
import android.content.SharedPreferences
import java.io.File

/**
 * Durable owner-controlled consent for the Rust edge node.
 *
 * The caller must invoke enableByOwnerAction only from an explicit owner action,
 * after validating the signed admission offer and pinning its publisher key.
 * Missing/corrupt preferences always mean disabled.
 */
internal class EdgeParticipationController(
    context: Context,
    private val transport: RustEdgeP2PTransport,
) {
    private val appPrivateRoot: File = context.filesDir.canonicalFile
    private val prefs: SharedPreferences = context.getSharedPreferences(
        PREFS_NAME, Context.MODE_PRIVATE
    )

    @Synchronized
    fun enableByOwnerAction(
        storageRoot: File,
        offeredBytes: Long,
        trustedManifestKeyHex: String,
    ) {
        require(offeredBytes in 1..MAX_DEVICE_BYTES) { "EDGE_STORAGE_OFFER_INVALID" }
        require(trustedManifestKeyHex.matches(Regex("^[a-f0-9]{64}$"))) {
            "EDGE_TRUSTED_PUBLISHER_KEY_INVALID"
        }
        val root = storageRoot.canonicalFile
        require(isInsideAppPrivateStorage(root)) { "EDGE_STORAGE_OUTSIDE_PRIVATE_APP_AREA" }
        require(root.isDirectory || root.mkdirs()) { "EDGE_STORAGE_DIRECTORY_UNAVAILABLE" }

        // Persist consent before starting so a process death cannot accidentally
        // widen consent; rollback to disabled if native activation fails.
        prefs.edit()
            .putBoolean(KEY_ENABLED, true)
            .putString(KEY_ROOT, root.absolutePath)
            .putLong(KEY_OFFERED_BYTES, offeredBytes)
            .putString(KEY_PUBLISHER_KEY, trustedManifestKeyHex)
            .commit()
            .also { check(it) { "EDGE_CONSENT_PERSISTENCE_FAILED" } }
        try {
            transport.start()
            transport.enableStorage(root.absolutePath, offeredBytes.toULong(), trustedManifestKeyHex)
        } catch (failure: Exception) {
            revokePreference()
            runCatching { transport.disableStorage() }
            runCatching { transport.stop() }
            throw failure
        }
    }

    /** Rehydrates only a previously accepted owner offer; never opts a new device in. */
    @Synchronized
    fun resumePreviouslyConsentedNode(): Boolean {
        if (!prefs.getBoolean(KEY_ENABLED, false)) return false
        val rootPath = prefs.getString(KEY_ROOT, null) ?: return failClosed()
        val offeredBytes = prefs.getLong(KEY_OFFERED_BYTES, 0L)
        val publisherKey = prefs.getString(KEY_PUBLISHER_KEY, null) ?: return failClosed()
        if (offeredBytes !in 1..MAX_DEVICE_BYTES ||
            !publisherKey.matches(Regex("^[a-f0-9]{64}$"))) return failClosed()

        return try {
            val root = File(rootPath).canonicalFile
            if (!isInsideAppPrivateStorage(root) || !root.isDirectory || !root.canWrite()) return failClosed()
            transport.start()
            transport.enableStorage(root.absolutePath, offeredBytes.toULong(), publisherKey)
            true
        } catch (_: Exception) {
            failClosed()
        }
    }

    /** Revoke locally first, then stop serving and terminate the native host. */
    @Synchronized
    fun pauseAndRevoke() {
        revokePreference()
        runCatching { transport.disableStorage() }
        transport.stop()
    }

    @Synchronized
    fun isOwnerConsentActive(): Boolean = prefs.getBoolean(KEY_ENABLED, false)

    private fun failClosed(): Boolean {
        revokePreference()
        runCatching { transport.disableStorage() }
        runCatching { transport.stop() }
        return false
    }

    private fun isInsideAppPrivateStorage(candidate: File): Boolean {
        val root = appPrivateRoot.absolutePath
        val path = candidate.absolutePath
        return path == root || path.startsWith(root + File.separator)
    }

    private fun revokePreference() {
        check(prefs.edit().clear().commit()) { "EDGE_CONSENT_REVOCATION_PERSISTENCE_FAILED" }
    }

    private companion object {
        const val PREFS_NAME = "iaogpt_edge_participation_v1"
        const val KEY_ENABLED = "enabled"
        const val KEY_ROOT = "storage_root"
        const val KEY_OFFERED_BYTES = "offered_bytes"
        const val KEY_PUBLISHER_KEY = "trusted_manifest_key"
        const val MAX_DEVICE_BYTES = 500_000L
    }
}
