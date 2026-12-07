package org.iaogpt.edge

import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest

/** Verified, storage-only owner admission offer. Instances are created only by verifyStorageOffer. */
data class VerifiedStorageAdmission internal constructor(
    val nodeId: String,
    val storageBytes: Long,
    val publisherPublicKeyHex: String,
    val expiresAt: Long,
    val bandwidthBps: Long,
    val batteryOptIn: Boolean,
    val batteryMinPercent: Int,
)

object EdgeAdmissionOfferVerifier {
    private val requiredFields = setOf(
        "schema", "version", "node_id", "public_key", "role", "storage_bytes",
        "memory_bytes", "cpu_percent", "bandwidth_bps", "battery_min_percent",
        "battery_opt_in", "consent", "compute_opt_in", "issued_at", "expires_at", "nonce",
        "remote_code_execution", "private_data_access", "signature",
    )
    private val domain = "IAOGPT_EDGE_RESOURCE_OFFER_V1\u0000".toByteArray(Charsets.UTF_8)

    /** Verifies canonical JSON, Ed25519 signature, identity binding, lease and storage-only policy. */
    fun verifyStorageOffer(encoded: ByteArray, nowSeconds: Long = System.currentTimeMillis() / 1000): VerifiedStorageAdmission {
        require(encoded.isNotEmpty() && encoded.size <= 16_384) { "EDGE_OFFER_SIZE_INVALID" }
        val parsed = JSONObject(String(encoded, Charsets.UTF_8))
        val values = parsed.toNativeMap()
        require(values.keys == requiredFields) { "EDGE_OFFER_FIELDS_INVALID" }

        fun string(name: String): String = values[name] as? String ?: error("EDGE_OFFER_FIELD_INVALID:$name")
        fun long(name: String): Long {
            val value = values[name] as? Number ?: error("EDGE_OFFER_FIELD_INVALID:$name")
            return value.toLong().also { require(value.toDouble() == it.toDouble()) { "EDGE_OFFER_INTEGER_INVALID:$name" } }
        }
        fun bool(name: String): Boolean = values[name] as? Boolean ?: error("EDGE_OFFER_FIELD_INVALID:$name")

        require(string("schema") == "iaogpt-edge-resource-offer") { "EDGE_OFFER_SCHEMA_INVALID" }
        require(long("version") == 1L) { "EDGE_OFFER_VERSION_INVALID" }
        require(string("role") == "storage") { "EDGE_OFFER_ROLE_INVALID" }
        require(bool("consent")) { "EDGE_OFFER_EXPLICIT_CONSENT_REQUIRED" }
        require(!bool("compute_opt_in")) { "EDGE_STORAGE_COMPUTE_OPT_IN_FORBIDDEN" }
        require(!bool("remote_code_execution") && !bool("private_data_access")) {
            "EDGE_OFFER_POLICY_UNSAFE"
        }

        val storageBytes = long("storage_bytes")
        require(storageBytes in 1..500_000) { "EDGE_OFFER_STORAGE_LIMIT_INVALID" }
        require(long("memory_bytes") == 0L && long("cpu_percent") == 0L) {
            "EDGE_OFFER_STORAGE_SCOPE_INVALID"
        }
        require(long("bandwidth_bps") == 0L) { "EDGE_OFFER_NETWORK_RESOURCE_NOT_OPTED_IN" }
        val bandwidthBps = long("bandwidth_bps")
        require(bandwidthBps in 0..10_000_000_000L) { "EDGE_OFFER_BANDWIDTH_LIMIT_INVALID" }
        val batteryOptIn = bool("battery_opt_in")
        val batteryMinLong = long("battery_min_percent")
        require(batteryMinLong in 0..100) { "EDGE_OFFER_BATTERY_LIMIT_INVALID" }
        val batteryMinPercent = batteryMinLong.toInt()

        val issuedAt = long("issued_at")
        val expiresAt = long("expires_at")
        require(expiresAt > nowSeconds && issuedAt <= nowSeconds + 60) { "EDGE_OFFER_LEASE_EXPIRED_OR_FUTURE" }
        require(expiresAt - issuedAt in 60..604_800) { "EDGE_OFFER_LEASE_INVALID" }
        val nonce = string("nonce")
        require(nonce.matches(Regex("^[a-f0-9]{64}$"))) { "EDGE_OFFER_NONCE_INVALID" }

        val publicKeyHex = string("public_key")
        val publicKey = publicKeyHex.decodeHex()
        require(publicKey.size == 32) { "EDGE_OFFER_PUBLIC_KEY_INVALID" }
        val nodeId = MessageDigest.getInstance("SHA-256").digest(publicKey).toHex()
        require(string("node_id") == nodeId) { "EDGE_OFFER_IDENTITY_INVALID" }

        val signature = string("signature").decodeHex()
        require(signature.size == 64) { "EDGE_OFFER_SIGNATURE_INVALID" }
        val unsigned = values - "signature"
        val canonical = EdgeResourceOffer.canonicalJson(unsigned).toByteArray(Charsets.UTF_8)
        val verifier = Ed25519Signer()
        verifier.init(false, Ed25519PublicKeyParameters(publicKey, 0))
        verifier.update(domain, 0, domain.size)
        verifier.update(canonical, 0, canonical.size)
        require(verifier.verifySignature(signature)) { "EDGE_OFFER_SIGNATURE_INVALID" }

        return VerifiedStorageAdmission(
            nodeId, storageBytes, publicKeyHex, expiresAt,
            bandwidthBps, batteryOptIn, batteryMinPercent
        )
    }

    private fun String.decodeHex(): ByteArray {
        require(length % 2 == 0 && matches(Regex("^[a-f0-9]*$"))) { "EDGE_OFFER_HEX_INVALID" }
        return chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    }

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }
}

private fun JSONObject.toNativeMap(): Map<String, Any?> {
    val result = linkedMapOf<String, Any?>()
    val iterator = keys()
    while (iterator.hasNext()) {
        val key = iterator.next()
        result[key] = opt(key).toNativeValue()
    }
    return result
}

private fun Any?.toNativeValue(): Any? = when (this) {
    is JSONObject -> toNativeMap()
    is JSONArray -> (0 until length()).map { opt(it).toNativeValue() }
    JSONObject.NULL -> null
    else -> this
}
