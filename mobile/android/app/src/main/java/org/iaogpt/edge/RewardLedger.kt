package org.iaogpt.edge

import android.content.Context
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest

/**
 * Local, append-only cache of server-issued reward receipts.
 *
 * A receipt is accepted only when its Ed25519 signature verifies against a
 * separately provisioned trusted issuer key. No issuer key is bundled in this
 * client yet, so the UI must remain in "not connected / no credits earned" state.
 */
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
    private val file = File(context.noBackupFilesDir, "iaogpt-reward-ledger.jsonl")

    @Synchronized
    fun appendVerified(receipt: VerifiedRewardReceipt, trustedIssuerPublicKey: ByteArray): Boolean {
        require(RewardReceiptVerifier.verify(receipt, trustedIssuerPublicKey)) {
            "IAOGPT_REWARD_RECEIPT_SIGNATURE_INVALID"
        }
        require(!file.exists() || file.isFile && file.canonicalFile == file.absoluteFile) {
            "IAOGPT_REWARD_LEDGER_PATH_UNSAFE"
        }
        val existing = if (file.exists()) file.readLines(Charsets.UTF_8) else emptyList()
        require(existing.none { line ->
            try { JSONObject(line).optString("event_id") == receipt.eventId }
            catch (_: Exception) { false }
        }) { "IAOGPT_REWARD_EVENT_DUPLICATE" }

        val record = JSONObject()
            .put("event_id", receipt.eventId)
            .put("node_id", receipt.nodeId)
            .put("credits", receipt.credits)
            .put("issued_at", receipt.issuedAt)
            .put("policy_version", receipt.policyVersion)
            .put("signature", receipt.signature)
            .toString()
        val temp = File.createTempFile(".iao-rewards-", ".tmp", file.parentFile)
        try {
            temp.outputStream().use { out ->
                existing.forEach { out.write((it + "\n").toByteArray(Charsets.UTF_8)) }
                out.write((record + "\n").toByteArray(Charsets.UTF_8))
                out.flush()
                out.fd.sync()
            }
            require(temp.renameTo(file)) { "IAOGPT_REWARD_LEDGER_COMMIT_FAILED" }
            file.setReadable(false, false)
            file.setWritable(false, false)
            file.setReadable(true, true)
            file.setWritable(true, true)
        } finally {
            temp.delete()
        }
        return true
    }

    @Synchronized
    fun totalVerifiedCredits(): Long {
        if (!file.exists()) return 0L
        return file.readLines(Charsets.UTF_8).filter { it.isNotBlank() }.sumOf { line ->
            JSONObject(line).getLong("credits")
        }
    }

    @Synchronized
    fun containsEvent(eventId: String): Boolean {
        if (!file.exists()) return false
        return file.readLines(Charsets.UTF_8).any { line ->
            JSONObject(line).optString("event_id") == eventId
        }
    }
}
