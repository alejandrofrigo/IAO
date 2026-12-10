package org.iaogpt.edge

import uniffi.iaogpt_mobile_edge_core.EdgeNode
import uniffi.iaogpt_mobile_edge_core.EdgeNodeStatus
import uniffi.iaogpt_mobile_edge_core.verifyReplicaReceipt as verifyReplicaReceiptNative
import uniffi.iaogpt_mobile_edge_core.deriveMeshNetworkId
import java.io.File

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

    }

    private var node: EdgeNode? = null
    private var peerCacheFile: File? = null

    @Synchronized
    fun start(): EdgeNodeStatus {
        node?.let { return it.status() }
        val seed = identity.loadOrCreateSeed()
        val host = EdgeNode(seed)
        return try {
            // The Rust Swarm owns durable bootstrap replay and retry. The path
            // is app-private; Tor's ephemeral loopback bridge is dial()-only.
            peerCacheFile?.let { host.configurePeerCache(it.absolutePath) }
            host.startNode().also { node = host }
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

    /** Request remote GPT reasoning over the signed libp2p federation protocol. */
    @Synchronized
    fun requestGptReasoning(peerId: String, prompt: String, model: String): String =
        checkNotNull(node) { "EDGE_NODE_NOT_RUNNING" }.requestGptReasoning(peerId, prompt, model)

    @Synchronized
    fun bootstrapPeer(multiaddress: String) {
        checkNotNull(node) { "EDGE_NODE_NOT_RUNNING" }.bootstrapPeer(multiaddress)
    }

    /** Add multiple independent public bootstrap peers after validating the whole batch. */
    @Synchronized
    fun bootstrapPeers(multiaddresses: List<String>): UInt =
        checkNotNull(node) { "EDGE_NODE_NOT_RUNNING" }.bootstrapPeers(multiaddresses)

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

    /** Discover untrusted GPT provider PeerIDs using the Python-compatible DHT key. */
    @Synchronized
    fun findGptProviders(networkId: String): List<String> =
        checkNotNull(node) { "EDGE_NODE_NOT_RUNNING" }.findGptProviders(networkId)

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
    }
}
