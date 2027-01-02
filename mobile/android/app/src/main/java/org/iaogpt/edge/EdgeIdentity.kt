package org.iaogpt.edge

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Cross-platform implementation of omega.edge_admission.create_resource_offer.
 * The private Ed25519 seed is encrypted with an Android Keystore AES-256 key;
 * the seed and AES key never leave this application/device.
 */
class EdgeIdentityStore(context: Context) {
    private val appContext = context.applicationContext
    private val alias = "iaogpt-edge-identity-wrap-v1"
    private val keyFile = File(appContext.noBackupFilesDir, "iaogpt-edge-identity.ed25519.enc")

    fun hasExistingIdentity(): Boolean = keyFile.isFile && keyFile.length() in 29..128

    @Synchronized
    fun loadOrCreateSeed(): ByteArray {
        require(!keyFile.isSymbolicLinkCompat()) { "EDGE_IDENTITY_PATH_UNSAFE" }
        if (keyFile.exists()) {
            val packed = keyFile.readBytes()
            require(packed.size in 29..128) { "EDGE_IDENTITY_CIPHERTEXT_INVALID" }
            val ivSize = packed[0].toInt() and 255
            require(ivSize == 12 && packed.size > 1 + ivSize) { "EDGE_IDENTITY_CIPHERTEXT_INVALID" }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, wrappingKey(), GCMParameterSpec(128, packed.copyOfRange(1, 1 + ivSize)))
            return cipher.doFinal(packed.copyOfRange(1 + ivSize, packed.size)).also {
                require(it.size == 32) { "EDGE_IDENTITY_SEED_INVALID" }
            }
        }
        val seed = ByteArray(32).also(SecureRandom()::nextBytes)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, wrappingKey())
        val encrypted = cipher.doFinal(seed)
        val packed = byteArrayOf(cipher.iv.size.toByte()) + cipher.iv + encrypted
        val temp = File.createTempFile(".iao-identity-", ".tmp", keyFile.parentFile)
        try {
            temp.outputStream().use { out -> out.write(packed); out.flush(); out.fd.sync() }
            require(temp.renameTo(keyFile)) { "EDGE_IDENTITY_ATOMIC_WRITE_FAILED" }
            keyFile.setReadable(false, false)
            keyFile.setWritable(false, false)
            keyFile.setReadable(true, true)
            keyFile.setWritable(true, true)
        } finally { temp.delete() }
        return seed
    }

    private fun wrappingKey(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(alias, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build()
        )
        return generator.generateKey()
    }

    private fun File.isSymbolicLinkCompat(): Boolean = try {
        // Android may expose app-private directories through a canonicalized alias
        // (for example /data/user/0 vs /data/data). Comparing canonicalFile with
        // absoluteFile therefore rejects legitimate app storage. Inspect only the
        // identity file entry itself; its parent is the OS-provided app-private
        // noBackupFilesDir and is not user-selectable.
        // Regression target: canonical path aliases must not block first identity creation.
        java.nio.file.Files.isSymbolicLink(toPath())
    } catch (_: Exception) { true }
}

object EdgeResourceOffer {
    private val domain = "IAOGPT_EDGE_RESOURCE_OFFER_V1\u0000".toByteArray(Charsets.UTF_8)

    /** Canonical JSON matches Python json.dumps(sort_keys=True,separators=(',',':'),ensure_ascii=False). */
    fun canonicalJson(value: Any?): String = when (value) {
        null -> "null"
        is Boolean -> if (value) "true" else "false"
        is Number -> value.toString()
        is String -> quoteJsonString(value)
        is Map<*, *> -> value.entries
            .associate { (key, item) -> (key as String) to item }
            .toSortedMap()
            .entries.joinToString(",", "{", "}") { (key, item) ->
                "${quoteJsonString(key)}:${canonicalJson(item)}"
            }
        is List<*> -> value.joinToString(",", "[", "]") { canonicalJson(it) }
        else -> error("EDGE_CANONICAL_JSON_TYPE_UNSUPPORTED")
    }

    private fun quoteJsonString(value: String): String = buildString {
        append('"')
        value.forEach { ch ->
            when (ch.code) {
                34 -> append("\\\"")
                92 -> append("\\\\")
                8 -> append("\\b")
                12 -> append("\\f")
                10 -> append("\\n")
                13 -> append("\\r")
                9 -> append("\\t")
                else -> if (ch.code < 0x20) append("\\u%04x".format(ch.code)) else append(ch)
            }
        }
        append('"')
    }

    fun createStorageOffer(
        seed: ByteArray,
        nowSeconds: Long = System.currentTimeMillis() / 1000,
        leaseSeconds: Long = 3600,
        storageBytes: Long = 500_000,
        batteryMinPercent: Int = 35,
        bandwidthBps: Long = 0,
        batteryOptIn: Boolean = false,
        nonce: String = ByteArray(32).also(SecureRandom()::nextBytes).hex(),
    ): Map<String, Any> {
        require(seed.size == 32) { "EDGE_IDENTITY_SEED_INVALID" }
        require(leaseSeconds in 60..604800) { "EDGE_OFFER_LEASE_INVALID" }
        require(storageBytes in 1..500_000) { "EDGE_OFFER_STORAGE_LIMIT_INVALID" }
        require(batteryMinPercent in 0..100) { "EDGE_OFFER_BATTERY_LIMIT_INVALID" }
        require(bandwidthBps in 0..10_000_000_000L) { "EDGE_OFFER_BANDWIDTH_LIMIT_INVALID" }
        require(nonce.matches(Regex("^[a-f0-9]{64}$"))) { "EDGE_OFFER_NONCE_INVALID" }
        val privateKey = Ed25519PrivateKeyParameters(seed, 0)
        val publicKey = privateKey.generatePublicKey().encoded
        val publicHex = publicKey.hex()
        val body = sortedMapOf<String, Any>(
            "schema" to "iaogpt-edge-resource-offer",
            "version" to 1,
            "node_id" to MessageDigest.getInstance("SHA-256").digest(publicKey).hex(),
            "public_key" to publicHex,
            "role" to "storage",
            "storage_bytes" to storageBytes,
            "memory_bytes" to 0,
            "cpu_percent" to 0,
            "bandwidth_bps" to bandwidthBps,
            "battery_min_percent" to batteryMinPercent,
            "battery_opt_in" to batteryOptIn,
            "consent" to true,
            "compute_opt_in" to false,
            "issued_at" to nowSeconds,
            "expires_at" to (nowSeconds + leaseSeconds),
            "nonce" to nonce,
            "remote_code_execution" to false,
            "private_data_access" to false,
        )
        val signer = Ed25519Signer()
        signer.init(true, privateKey)
        signer.update(domain, 0, domain.size)
        val canonical = canonicalJson(body).toByteArray(Charsets.UTF_8)
        signer.update(canonical, 0, canonical.size)
        return body + ("signature" to signer.generateSignature().hex())
    }

    fun publicKeyHex(seed: ByteArray): String {
        require(seed.size == 32) { "EDGE_IDENTITY_SEED_INVALID" }
        return Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().encoded.hex()
    }

    fun encodeOffer(offer: Map<String, Any>): ByteArray =
        canonicalJson(offer).toByteArray(Charsets.UTF_8)

    private fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }
}


/** Owner-signed revocation document compatible with omega.libp2p_federation. */
object EdgeResourceRevocation {
    private val domain = "IAOGPT_EDGE_RESOURCE_REVOCATION_V1\u0000".toByteArray(Charsets.UTF_8)

    fun create(
        seed: ByteArray,
        nowSeconds: Long = System.currentTimeMillis() / 1000,
        requestId: String = ByteArray(16).also(SecureRandom()::nextBytes).hex(),
        nonce: String = ByteArray(32).also(SecureRandom()::nextBytes).hex(),
    ): Map<String, Any> {
        require(seed.size == 32) { "EDGE_IDENTITY_SEED_INVALID" }
        require(requestId.matches(Regex("^[a-f0-9]{32}$"))) { "EDGE_REVOCATION_REQUEST_ID_INVALID" }
        require(nonce.matches(Regex("^[a-f0-9]{64}$"))) { "EDGE_REVOCATION_NONCE_INVALID" }
        val privateKey = Ed25519PrivateKeyParameters(seed, 0)
        val publicKey = privateKey.generatePublicKey().encoded
        val body = sortedMapOf<String, Any>(
            "schema" to "iaogpt-edge-resource-revocation",
            "version" to 1,
            "node_id" to MessageDigest.getInstance("SHA-256").digest(publicKey).hex(),
            "public_key" to publicKey.hex(),
            "request_id" to requestId,
            "issued_at" to nowSeconds,
            "nonce" to nonce,
        )
        val signer = Ed25519Signer()
        signer.init(true, privateKey)
        signer.update(domain, 0, domain.size)
        val canonical = EdgeResourceOffer.canonicalJson(body).toByteArray(Charsets.UTF_8)
        signer.update(canonical, 0, canonical.size)
        return body + ("signature" to signer.generateSignature().hex())
    }

    private fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }
}


/**
 * Signed, bounded network-only owner consent. It is intentionally separate
 * from the storage offer: accepting P2P identity exchange grants no storage,
 * compute, inference, or private-data permissions.
 */
object EdgeNetworkConsent {
    private val domain = "IAOGPT_EDGE_NETWORK_CONSENT_V1\u0000".toByteArray(Charsets.UTF_8)
    private val fields = setOf(
        "schema", "version", "node_id", "public_key", "network_opt_in",
        "bandwidth_bps", "storage_opt_in", "compute_opt_in",
        "remote_code_execution", "private_data_access", "issued_at",
        "expires_at", "nonce", "signature"
    )

    fun create(
        seed: ByteArray,
        nowSeconds: Long = System.currentTimeMillis() / 1000,
        leaseSeconds: Long = 86_400,
        bandwidthBps: Long = 1_000_000L,
        nonce: String = ByteArray(32).also(SecureRandom()::nextBytes).joinToString("") { "%02x".format(it) },
    ): ByteArray {
        require(seed.size == 32) { "EDGE_IDENTITY_SEED_INVALID" }
        require(leaseSeconds in 60..604_800) { "EDGE_NETWORK_CONSENT_LEASE_INVALID" }
        require(bandwidthBps in 1..1_000_000L) { "EDGE_NETWORK_BANDWIDTH_LIMIT_INVALID" }
        require(nonce.matches(Regex("^[a-f0-9]{64}$"))) { "EDGE_NETWORK_NONCE_INVALID" }
        val privateKey = Ed25519PrivateKeyParameters(seed, 0)
        val publicKey = privateKey.generatePublicKey().encoded
        val body = sortedMapOf<String, Any>(
            "schema" to "iaogpt-edge-network-consent",
            "version" to 1,
            "node_id" to MessageDigest.getInstance("SHA-256").digest(publicKey).joinToString("") { "%02x".format(it) },
            "public_key" to publicKey.joinToString("") { "%02x".format(it) },
            "network_opt_in" to true,
            "bandwidth_bps" to bandwidthBps,
            "storage_opt_in" to false,
            "compute_opt_in" to false,
            "remote_code_execution" to false,
            "private_data_access" to false,
            "issued_at" to nowSeconds,
            "expires_at" to (nowSeconds + leaseSeconds),
            "nonce" to nonce,
        )
        val signer = Ed25519Signer()
        signer.init(true, privateKey)
        signer.update(domain, 0, domain.size)
        val canonical = EdgeResourceOffer.canonicalJson(body).toByteArray(Charsets.UTF_8)
        signer.update(canonical, 0, canonical.size)
        val signed = body + ("signature" to signer.generateSignature().joinToString("") { "%02x".format(it) })
        return EdgeResourceOffer.canonicalJson(signed).toByteArray(Charsets.UTF_8)
    }

    fun verify(
        encoded: ByteArray,
        expectedPublicKeyHex: String,
        nowSeconds: Long = System.currentTimeMillis() / 1000,
    ): Boolean {
        require(encoded.isNotEmpty() && encoded.size <= 8_192) { "EDGE_NETWORK_CONSENT_SIZE_INVALID" }
        require(expectedPublicKeyHex.matches(Regex("^[a-f0-9]{64}$"))) { "EDGE_NETWORK_PUBLIC_KEY_INVALID" }
        val json = JSONObject(String(encoded, Charsets.UTF_8))
        val values = linkedMapOf<String, Any?>()
        val iterator = json.keys()
        while (iterator.hasNext()) {
            val key = iterator.next()
            values[key] = json.get(key)
        }
        require(values.keys == fields) { "EDGE_NETWORK_CONSENT_FIELDS_INVALID" }
        fun string(name: String) = values[name] as? String ?: error("EDGE_NETWORK_FIELD_INVALID:$name")
        fun long(name: String): Long {
            val value = values[name] as? Number ?: error("EDGE_NETWORK_FIELD_INVALID:$name")
            return value.toLong().also { require(value.toDouble() == it.toDouble()) { "EDGE_NETWORK_INTEGER_INVALID:$name" } }
        }
        fun bool(name: String) = values[name] as? Boolean ?: error("EDGE_NETWORK_FIELD_INVALID:$name")
        require(string("schema") == "iaogpt-edge-network-consent" && long("version") == 1L) {
            "EDGE_NETWORK_CONSENT_SCHEMA_INVALID"
        }
        require(bool("network_opt_in") && !bool("storage_opt_in") && !bool("compute_opt_in") &&
            !bool("remote_code_execution") && !bool("private_data_access")) {
            "EDGE_NETWORK_CONSENT_SCOPE_INVALID"
        }
        require(long("bandwidth_bps") in 1..1_000_000L) { "EDGE_NETWORK_BANDWIDTH_LIMIT_INVALID" }
        val issued = long("issued_at")
        val expires = long("expires_at")
        require(issued <= nowSeconds + 60 && expires > nowSeconds && expires - issued in 60..604_800) {
            "EDGE_NETWORK_CONSENT_EXPIRED_OR_INVALID"
        }
        require(string("nonce").matches(Regex("^[a-f0-9]{64}$"))) { "EDGE_NETWORK_NONCE_INVALID" }
        val publicKeyHex = string("public_key")
        require(publicKeyHex == expectedPublicKeyHex) { "EDGE_NETWORK_IDENTITY_MISMATCH" }
        val publicKey = publicKeyHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        val nodeId = MessageDigest.getInstance("SHA-256").digest(publicKey).joinToString("") { "%02x".format(it) }
        require(string("node_id") == nodeId) { "EDGE_NETWORK_NODE_ID_INVALID" }
        val signatureHex = string("signature")
        require(signatureHex.matches(Regex("^[a-f0-9]{128}$"))) { "EDGE_NETWORK_SIGNATURE_INVALID" }
        val signature = signatureHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        val unsigned = values - "signature"
        val canonical = EdgeResourceOffer.canonicalJson(unsigned).toByteArray(Charsets.UTF_8)
        val verifier = Ed25519Signer()
        verifier.init(false, Ed25519PublicKeyParameters(publicKey, 0))
        verifier.update(domain, 0, domain.size)
        verifier.update(canonical, 0, canonical.size)
        require(verifier.verifySignature(signature)) { "EDGE_NETWORK_SIGNATURE_INVALID" }
        return true
    }
}
