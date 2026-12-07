package org.iaogpt.edge

import android.content.Context
import android.os.BatteryManager
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.util.concurrent.TimeUnit

/**
 * Storage-only edge participant. Its hard total IAOGPT allocation is 500,000 bytes (0.5 MB decimal). It accepts opaque ciphertext, never plaintext
 * model content, never executes received data, and has no access to personal
 * media, contacts, messages, location or microphone.
 */
class EdgeConsentStore(context: Context) {
    private val prefs = context.getSharedPreferences("edge-consent-v1", Context.MODE_PRIVATE)

    fun enabled(): Boolean = prefs.getBoolean("explicit_storage_opt_in", false)
    fun setEnabled(value: Boolean) {
        prefs.edit()
            .putBoolean("explicit_storage_opt_in", value)
            .putLong("consent_updated_at", System.currentTimeMillis())
            .apply()
    }
}

class EdgeShardVault(context: Context) {
    private val root = File(context.noBackupFilesDir, "iaogpt-edge-ciphertext")
    private val maxBytes = 500_000L
    private val maxObjects = 256

    init {
        require(!root.exists() || !root.isSymbolicLinkCompat()) {
            "EDGE_VAULT_PATH_UNSAFE"
        }
        if (!root.exists() && !root.mkdirs()) error("EDGE_VAULT_CREATE_FAILED")
        require(root.canonicalFile.parentFile == context.noBackupFilesDir.canonicalFile) {
            "EDGE_VAULT_PATH_UNSAFE"
        }
    }

    @Synchronized
    fun store(expectedSha256: String, ciphertext: ByteArray, consent: EdgeConsentStore): Boolean {
        require(consent.enabled()) { "EDGE_OWNER_CONSENT_REQUIRED" }
        require(expectedSha256.matches(Regex("^[a-f0-9]{64}$"))) { "EDGE_SHARD_ID_INVALID" }
        require(ciphertext.size in 33..(256 * 1024 + 64)) { "EDGE_CIPHERTEXT_SIZE_INVALID" }
        val actual = MessageDigest.getInstance("SHA-256")
            .digest(ciphertext).joinToString("") { "%02x".format(it) }
        require(actual == expectedSha256) { "EDGE_SHARD_HASH_MISMATCH" }

        val target = File(root, expectedSha256)
        if (target.exists()) {
            require(target.isFile && !target.isSymbolicLinkCompat()) { "EDGE_EXISTING_SHARD_CONFLICT" }
            require(target.readBytes().contentEquals(ciphertext)) { "EDGE_EXISTING_SHARD_CONFLICT" }
            return false
        }
        val current = root.listFiles()?.filter { it.isFile } ?: emptyList()
        require(current.size < maxObjects) { "EDGE_STORAGE_OBJECT_QUOTA_EXCEEDED" }
        require(current.sumOf { it.length() } + ciphertext.size <= maxBytes) { "EDGE_STORAGE_BYTE_QUOTA_EXCEEDED" }

        val temp = File.createTempFile(".incoming-", ".tmp", root)
        try {
            temp.outputStream().use { output ->
                output.write(ciphertext)
                output.flush()
                output.fd.sync()
            }
            if (!temp.renameTo(target)) {
                if (target.exists() && target.readBytes().contentEquals(ciphertext)) return false
                error("EDGE_SHARD_ATOMIC_COMMIT_FAILED")
            }
            target.setReadable(false, false)
            target.setWritable(false, false)
            target.setReadable(true, true)
            target.setWritable(true, true)
            return true
        } finally {
            temp.delete()
        }
    }

    @Synchronized
    fun clearAll(): Int {
        val entries = root.listFiles() ?: return 0
        var removed = 0
        entries.forEach { entry ->
            require(entry.isFile && !entry.isSymbolicLinkCompat()) {
                "EDGE_VAULT_ENTRY_UNSAFE"
            }
            require(entry.delete()) { "EDGE_VAULT_DELETE_FAILED" }
            removed += 1
        }
        return removed
    }

    @Synchronized
    fun remove(expectedSha256: String): Boolean {
        require(expectedSha256.matches(Regex("^[a-f0-9]{64}$")))
        val target = File(root, expectedSha256)
        return !target.exists() || target.delete()
    }

    private fun File.isSymbolicLinkCompat(): Boolean = try {
        canonicalFile != absoluteFile
    } catch (_: Exception) { true }
}

data class EdgeResourceLimits(
    val maxStorageBytes: Long = 500_000L,
    val maxObjects: Int = 256,
    val minBatteryPercent: Int = 35,
    val maxCpuPercent: Int = 0,
    val computeOptIn: Boolean = false,
) {
    init {
        require(maxStorageBytes in 0..500_000L)
        require(maxObjects in 0..256)
        require(minBatteryPercent in 0..100)
        require(maxCpuPercent == 0 && !computeOptIn) {
            "ANDROID_CLIENT_STORAGE_ONLY_IN_THIS_RELEASE"
        }
    }
}

/** Protocol frame codec compatible with the IAOGPT libp2p JSON framing. */
object EdgeProtocolFrame {
    const val MAX_FRAME_BYTES = 1024 * 1024

    fun encode(document: JSONObject): ByteArray = encodeJson(document.toString())

    fun encodeJson(document: String): ByteArray {
        val body = document.toByteArray(Charsets.UTF_8)
        require(body.isNotEmpty() && body.size <= MAX_FRAME_BYTES) { "P2P_FRAME_SIZE_INVALID" }
        val frame = ByteArray(body.size + 4)
        val size = body.size
        frame[0] = (size ushr 24).toByte()
        frame[1] = (size ushr 16).toByte()
        frame[2] = (size ushr 8).toByte()
        frame[3] = size.toByte()
        body.copyInto(frame, 4)
        return frame
    }

    fun decode(frame: ByteArray): JSONObject = JSONObject(decodeJson(frame))

    fun decodeJson(frame: ByteArray): String {
        require(frame.size >= 5) { "P2P_FRAME_TRUNCATED" }
        val size = ((frame[0].toInt() and 255) shl 24) or
            ((frame[1].toInt() and 255) shl 16) or
            ((frame[2].toInt() and 255) shl 8) or
            (frame[3].toInt() and 255)
        require(size in 1..MAX_FRAME_BYTES && frame.size == size + 4) {
            "P2P_FRAME_SIZE_INVALID"
        }
        return String(frame, 4, size, Charsets.UTF_8)
    }
}

/**
 * Transport seam for a native libp2p host. A concrete Android libp2p transport
 * must implement this interface before this client can join the live overlay.
 * The app deliberately does not silently fall back to a central HTTP service.
 */
interface EdgeP2PTransport {
    suspend fun advertiseAndServeCiphertext()
}

class EdgeNodeWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {
    override suspend fun doWork(): Result {
        val consent = EdgeConsentStore(applicationContext)
        if (!consent.enabled()) return Result.success()
        val battery = applicationContext.getSystemService(Context.BATTERY_SERVICE) as BatteryManager
        val percent = battery.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY)
        if (percent < 35) return Result.retry()

        // No network service is started until a concrete native libp2p transport
        // is installed. This fail-closed state avoids claiming fake participation.
        return Result.success()
    }
}

object EdgeNodeScheduler {
    fun update(context: Context, enabled: Boolean) {
        val work = WorkManager.getInstance(context)
        if (!enabled) {
            work.cancelUniqueWork("iaogpt-edge-storage")
            return
        }
        val constraints = Constraints.Builder()
            .setRequiredNetworkType(NetworkType.UNMETERED)
            .setRequiresBatteryNotLow(true)
            .build()
        val request = PeriodicWorkRequestBuilder<EdgeNodeWorker>(15, TimeUnit.MINUTES)
            .setConstraints(constraints)
            .build()
        work.enqueueUniquePeriodicWork(
            "iaogpt-edge-storage",
            ExistingPeriodicWorkPolicy.UPDATE,
            request,
        )
    }
}
