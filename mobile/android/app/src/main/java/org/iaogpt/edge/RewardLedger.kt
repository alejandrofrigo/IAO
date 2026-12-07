package org.iaogpt.edge

import android.content.Context
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream

/** Local append-only cache of server-issued reward receipts. */
data class VerifiedRewardReceipt(
    val eventId: String,
    val nodeId: String,
    val credits: Long,
    val issuedAt: Long,
    val policyVersion: String,
    val signature: String,
)

object RewardReceiptVerifier {
    private const val DOMAIN = "IAOGPT_REWARD_RECEIPT_V1\u0000"

    fun canonicalBody(receipt: VerifiedRewardReceipt): String =
        EdgeResourceOffer.canonicalJson(
            sortedMapOf<String, Any>(
                "credits" to receipt.credits,
                "event_id" to receipt.eventId,
                "issued_at" to receipt.issuedAt,
                "node_id" to receipt.nodeId,
                "policy_version" to receipt.policyVersion,
            )
        )

    fun verify(receipt: VerifiedRewardReceipt, trustedIssuerPublicKey: ByteArray): Boolean {
        if (trustedIssuerPublicKey.size != 32) return false
        if (!receipt.eventId.matches(Regex("^[a-f0-9]{32,64}$"))) return false
        if (!receipt.nodeId.matches(Regex("^[a-f0-9]{64}$"))) return false
        if (receipt.credits !in 1..1_000_000L || receipt.issuedAt <= 0) return false
        if (!receipt.policyVersion.matches(Regex("^[A-Za-z0-9._-]{1,64}$"))) return false
        if (!receipt.signature.matches(Regex("^[a-f0-9]{128}$"))) return false
        return try {
            val verifier = Ed25519Signer()
            verifier.init(false, Ed25519PublicKeyParameters(trustedIssuerPublicKey, 0))
            val domain = DOMAIN.toByteArray(Charsets.UTF_8)
            val body = canonicalBody(receipt).toByteArray(Charsets.UTF_8)
            verifier.update(domain, 0, domain.size)
            verifier.update(body, 0, body.size)
            verifier.verifySignature(receipt.signature.hexBytes())
        } catch (_: Exception) {
            false
        }
    }

    private fun String.hexBytes(): ByteArray =
        chunked(2).map { it.toInt(16).toByte() }.toByteArray()
}

class RewardLedger(context: Context) {
    private val directory = context.noBackupFilesDir.canonicalFile
    private val file = File(directory, "iaogpt-reward-ledger.jsonl")
    private val maxLedgerBytes = 4L * 1024L * 1024L

    private fun validatePath() {
        require(
            file.parentFile?.canonicalFile == directory
                && (!file.exists() || file.isFile && file.canonicalFile == file.absoluteFile)
        ) {
            "IAOGPT_REWARD_LEDGER_PATH_UNSAFE"
        }
    }

    private fun readRecords(): List<VerifiedRewardReceipt> {
        validatePath()
        if (!file.exists()) return emptyList()
        require(file.length() <= maxLedgerBytes) { "IAOGPT_REWARD_LEDGER_TOO_LARGE" }
        return file.readLines(Charsets.UTF_8).filter { it.isNotBlank() }.map { line ->
            try {
                val json = JSONObject(line)
                VerifiedRewardReceipt(
                    eventId = json.getString("event_id"),
                    nodeId = json.getString("node_id"),
                    credits = json.getLong("credits"),
                    issuedAt = json.getLong("issued_at"),
                    policyVersion = json.getString("policy_version"),
                    signature = json.getString("signature"),
                )
            } catch (_: Exception) {
                throw IllegalStateException("IAOGPT_REWARD_LEDGER_CORRUPT")
            }
        }
    }

    @Synchronized
    fun appendVerified(receipt: VerifiedRewardReceipt, trustedIssuerPublicKey: ByteArray): Boolean {
        require(RewardReceiptVerifier.verify(receipt, trustedIssuerPublicKey)) {
            "IAOGPT_REWARD_RECEIPT_SIGNATURE_INVALID"
        }
        val existing = readRecords()
        require(existing.none { it.eventId == receipt.eventId }) {
            "IAOGPT_REWARD_EVENT_DUPLICATE"
        }
        val record = JSONObject()
            .put("event_id", receipt.eventId)
            .put("node_id", receipt.nodeId)
            .put("credits", receipt.credits)
            .put("issued_at", receipt.issuedAt)
            .put("policy_version", receipt.policyVersion)
            .put("signature", receipt.signature)
            .toString()
        val bytes = (record + "\n").toByteArray(Charsets.UTF_8)
        require((if (file.exists()) file.length() else 0L) + bytes.size <= maxLedgerBytes) {
            "IAOGPT_REWARD_LEDGER_LIMIT_REACHED"
        }

        // Append in place: replacing a temp file is not portable across Android filesystems
        // and would weaken the append-only property of this receipt log.
        FileOutputStream(file, true).use { output ->
            output.write(bytes)
            output.flush()
            output.fd.sync()
        }
        file.setReadable(false, false)
        file.setWritable(false, false)
        file.setReadable(true, true)
        file.setWritable(true, true)
        return true
    }

    /** Credits are displayed only when a trusted issuer key is provisioned. */
    @Synchronized
    fun totalVerifiedCredits(trustedIssuerPublicKey: ByteArray?): Long {
        if (trustedIssuerPublicKey == null || trustedIssuerPublicKey.size != 32) return 0L
        return readRecords().fold(0L) { total, receipt ->
            require(RewardReceiptVerifier.verify(receipt, trustedIssuerPublicKey)) {
                "IAOGPT_REWARD_LEDGER_SIGNATURE_INVALID"
            }
            Math.addExact(total, receipt.credits)
        }
    }

    @Synchronized
    fun containsEvent(eventId: String): Boolean =
        readRecords().any { it.eventId == eventId }
}
