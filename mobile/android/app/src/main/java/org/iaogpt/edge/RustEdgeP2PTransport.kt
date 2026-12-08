package org.iaogpt.edge

import uniffi.iaogpt_mobile_edge_core.EdgeNode
import uniffi.iaogpt_mobile_edge_core.EdgeNodeStatus
import uniffi.iaogpt_mobile_edge_core.verifyReplicaReceipt as verifyReplicaReceiptNative
import uniffi.iaogpt_mobile_edge_core.deriveMeshNetworkId
import java.io.File
import java.io.FileOutputStream

/**
 * Android bridge to the shared Rust libp2p Swarm.
 * It exposes native Swarm lifecycle, consent-gated storage and shard transfer.
 * Storage remains disabled until the owner explicitly calls enableStorage.
 */
class RustEdgeP2PTransport(private val identity: EdgeIdentityStore) {
    companion object {
        init {
            System.loadLibrary("iaogpt_mobile_edge_core")
        }

        private const val MAX_CACHED_BOOTSTRAP_PEERS = 32
    }

    private var node: EdgeNode? = null
    private var peerCacheFile: File? = null

    @Synchronized
    fun start(): EdgeNodeStatus {
        node?.let { return it.status() }
        val seed = identity.loadOrCreateSeed()
        val host = EdgeNode(seed)
        return try {
            val status = host.startNode()
            // Replay explicitly pinned direct bootstrap peers. Tor's ephemeral
            // loopback bridge remains dial()-only and is never persisted.
            loadBootstrapPeers().forEach { address ->
                runCatching { host.bootstrapPeer(address) }
            }
            node = host
            status
        } catch (error: Exception) {
            runCatching { host.stopNode() }
            throw error
        } finally {
            seed.fill(0)
        }
    }

    @Synchronized
    fun configurePeerCache(path: String) {
        require(path.startsWith("/")) { "EDGE_PEER_CACHE_PATH_MUST_BE_ABSOLUTE" }
        peerCacheFile = File(path).canonicalFile
    }

    private fun loadBootstrapPeers(): List<String> {
        val file = peerCacheFile ?: return emptyList()
        if (!file.isFile || !file.canRead()) return emptyList()
        return runCatching {
            file.readLines().asSequence()
                .map(String::trim)
                .filter(::isCanonicalBootstrapHint)
                .distinct()
                .take(MAX_CACHED_BOOTSTRAP_PEERS)
                .toList()
        }.getOrDefault(emptyList())
    }

    private fun persistBootstrapPeer(address: String) {
        if (!isCanonicalBootstrapHint(address)) return
        val file = peerCacheFile ?: return
        val peers = (loadBootstrapPeers() + address).distinct()
        if (peers.size > MAX_CACHED_BOOTSTRAP_PEERS) {
            throw IllegalStateException("EDGE_BOOTSTRAP_CACHE_FULL")
        }
        val parent = file.parentFile ?: throw IllegalStateException("EDGE_BOOTSTRAP_CACHE_PARENT_MISSING")
        check(parent.isDirectory || parent.mkdirs()) { "EDGE_BOOTSTRAP_CACHE_DIRECTORY_FAILED" }
        val temporary = File.createTempFile(".iaogpt-peers-", ".tmp", parent)
        try {
            FileOutputStream(temporary).use { output ->
                output.write((peers.joinToString("\n") + "\n").toByteArray(Charsets.UTF_8))
                output.fd.sync()
            }
            check(temporary.renameTo(file)) { "EDGE_BOOTSTRAP_CACHE_ATOMIC_RENAME_FAILED" }
        } finally {
            temporary.delete()
        }
    }

    private fun isCanonicalBootstrapHint(address: String): Boolean {
        if (address.length !in 1..512 || address.any(Char::isWhitespace)) return false
        val peerId = address.substringAfterLast("/p2p/", "")
        if (peerId.isBlank() || !peerId.matches(Regex("^[A-Za-z0-9]{20,120}$"))) return false
        return address.contains("/ip4/") || address.contains("/ip6/") ||
            address.contains("/dns/") || address.contains("/dns4/") || address.contains("/dns6/")
    }

    /** Derive the shared protocol network identifier from the canonical genesis manifest. */
    fun networkId(): String = deriveMeshNetworkId(
        """{"crypto":"ed25519","network":"opaque-peer-mesh","protocol":1}"""
    )

    /** Challenge a connected peer and verify its self-signature against the authenticated PeerID. */
    @Synchronized
    fun authenticatePeerIdentity(peerId: String, networkId: String, nonce: String, nowSeconds: Long): String =
        checkNotNull(node) { "EDGE_NODE_NOT_RUNNING" }.authenticatePeerIdentity(
            peerId, networkId, nonce, nowSeconds
        )

    @Synchronized
    fun bootstrapPeer(multiaddress: String) {
        val current = checkNotNull(node) { "EDGE_NODE_NOT_RUNNING" }
        current.bootstrapPeer(multiaddress)
        persistBootstrapPeer(multiaddress)
    }

    /** Requests a circuit-relay v2 reservation through an owner-selected relay peer. */
    @Synchronized
    fun enableRelay(multiaddress: String) {
        checkNotNull(node) { "EDGE_NODE_NOT_RUNNING" }.enableRelay(multiaddress)
    }

    @Synchronized
    fun dial(multiaddress: String) {
        checkNotNull(node) { "EDGE_NODE_NOT_RUNNING" }.dial(multiaddress)
    }

    @Synchronized
    fun findShardProviders(manifestId: String, shardIndex: UInt): List<String> =
        checkNotNull(node) { "EDGE_NODE_NOT_RUNNING" }.findShardProviders(manifestId, shardIndex)

    @Synchronized
    fun enableStorage(root: String, offeredBytes: ULong, trustedManifestKeyHex: String) {
        checkNotNull(node) { "EDGE_NODE_NOT_RUNNING" }.enableStorage(root, offeredBytes, trustedManifestKeyHex)
    }

    @Synchronized
    fun disableStorage() {
        checkNotNull(node) { "EDGE_NODE_NOT_RUNNING" }.disableStorage()
    }

    @Synchronized
    fun storeShard(peerId: String, manifestJson: String, shardIndex: UInt, ciphertext: ByteArray): String =
        checkNotNull(node) { "EDGE_NODE_NOT_RUNNING" }.storeShardOnPeer(
            peerId, manifestJson, shardIndex, ciphertext
        )

    @Synchronized
    fun fetchShard(
        peerId: String,
        manifestId: String,
        shardIndex: UInt,
        expectedSha256: String,
        expectedBytes: ULong,
    ): ByteArray = checkNotNull(node) { "EDGE_NODE_NOT_RUNNING" }.fetchShardFromPeer(
        peerId, manifestId, shardIndex, expectedSha256, expectedBytes
    )

    @Synchronized
    fun status(): EdgeNodeStatus? = node?.status()

    /**
     * Accepts a replica only when its Ed25519 receipt matches the peer key
     * authenticated by the libp2p handshake and the expected shard metadata.
     */
    fun verifyReplicaReceipt(
        receiptJson: String,
        expectedPublicKeyHex: String,
        expectedManifestId: String,
        expectedShardIndex: UInt,
        expectedShardSha256: String,
        expectedPeerId: String,
    ): Boolean = verifyReplicaReceiptNative(
        receiptJson,
        expectedPublicKeyHex,
        expectedManifestId,
        expectedShardIndex,
        expectedShardSha256,
        expectedPeerId,
    )

    @Synchronized
    fun stop() {
        val current = node ?: return
        try {
            current.stopNode()
        } finally {
            node = null
        }
    }\n}
