package org.iaogpt.edge

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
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

    private fun File.isSymbolicLinkCompat(): Boolean = try { exists() && canonicalFile != absoluteFile } catch (_: Exception) { true }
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
        nonce: String = ByteArray(32).also(SecureRandom()::nextBytes).hex(),
    ): Map<String, Any> {
        require(seed.size == 32) { "EDGE_IDENTITY_SEED_INVALID" }
        require(leaseSeconds in 60..604800) { "EDGE_OFFER_LEASE_INVALID" }
        require(storageBytes in 0..500_000) { "EDGE_OFFER_STORAGE_LIMIT_INVALID" }
        require(batteryMinPercent in 0..100) { "EDGE_OFFER_BATTERY_LIMIT_INVALID" }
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
            "bandwidth_bps" to 0,
            "battery_min_percent" to batteryMinPercent,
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

    fun encodeOffer(offer: Map<String, Any>): ByteArray =
        canonicalJson(offer).toByteArray(Charsets.UTF_8)

    private fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }
}


/**
 * Creates an independent-peer retrieval attestation. Call only after this
 * verifier has fetched the complete ciphertext from the assigned target over
 * the native P2P transport and locally checked its SHA-256 and exact length.
 * The API requires two different enrolled verifiers before issuing credits.
 */
object EdgePlacementAttestation {
    private val domain = "IAOGPT_EDGE_PLACEMENT_PROOF_V1\u0000".toByteArray(Charsets.UTF_8)

    fun create(
        seed: ByteArray,
        challenge: Map<String, Any>,
        retrievedCiphertext: ByteArray,
        nowSeconds: Long = System.currentTimeMillis() / 1000,
    ): Map<String, Any> {
        require(seed.size == 32) { "EDGE_IDENTITY_SEED_INVALID" }
        val assignmentId = challenge["assignment_id"] as? String
            ?: error("EDGE_CHALLENGE_INVALID")
        val challengeId = challenge["challenge_id"] as? String
            ?: error("EDGE_CHALLENGE_INVALID")
        val nonce = challenge["nonce"] as? String
            ?: error("EDGE_CHALLENGE_INVALID")
        val targetNodeId = challenge["target_node_id"] as? String
            ?: error("EDGE_CHALLENGE_INVALID")
        val expectedHash = challenge["shard_sha256"] as? String
            ?: error("EDGE_CHALLENGE_INVALID")
        val expectedSize = (challenge["size_bytes"] as? Number)?.toLong()
            ?: error("EDGE_CHALLENGE_INVALID")
        require(assignmentId.matches(Regex("^[a-f0-9]{32}$")) &&
            challengeId.matches(Regex("^[a-f0-9]{32}$")) &&
            nonce.matches(Regex("^[a-f0-9]{64}$")) &&
            targetNodeId.matches(Regex("^[a-f0-9]{64}$")) &&
            expectedHash.matches(Regex("^[a-f0-9]{64}$"))) {
            "EDGE_CHALLENGE_INVALID"
        }
        require(retrievedCiphertext.size == expectedSize && expectedSize in 33..500_000L) {
            "EDGE_RETRIEVED_SHARD_SIZE_MISMATCH"
        }
        val actualHash = MessageDigest.getInstance("SHA-256")
            .digest(retrievedCiphertext).joinToString("") { "%02x".format(it) }
        require(actualHash == expectedHash) { "EDGE_RETRIEVED_SHARD_HASH_MISMATCH" }

        val privateKey = Ed25519PrivateKeyParameters(seed, 0)
        val publicKey = privateKey.generatePublicKey().encoded
        val verifierNodeId = MessageDigest.getInstance("SHA-256")
            .digest(publicKey).joinToString("") { "%02x".format(it) }
        val body = sortedMapOf<String, Any>(
            "assignment_id" to assignmentId,
            "challenge_id" to challengeId,
            "nonce" to nonce,
            "shard_sha256" to actualHash,
            "size_bytes" to retrievedCiphertext.size,
            "target_node_id" to targetNodeId,
            "verified_at" to nowSeconds,
            "verifier_node_id" to verifierNodeId,
        )
        val signer = Ed25519Signer()
        signer.init(true, privateKey)
        signer.update(domain, 0, domain.size)
        val canonical = EdgeResourceOffer.canonicalJson(body).toByteArray(Charsets.UTF_8)
        signer.update(canonical, 0, canonical.size)
        return body.filterKeys { it != "nonce" } +
            ("signature" to signer.generateSignature().joinToString("") { "%02x".format(it) })
    }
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
