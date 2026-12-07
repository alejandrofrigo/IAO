package org.iaogpt.edge

import uniffi.iaogpt_mobile_edge_core.EdgeNode
import uniffi.iaogpt_mobile_edge_core.EdgeNodeStatus
import uniffi.iaogpt_mobile_edge_core.verifyReplicaReceipt as verifyReplicaReceiptNative

/**
 * Android bridge to the shared Rust libp2p Swarm.
 * It exposes host lifecycle and dialing only; shard serving/replication is not
 * enabled until the authenticated edge-resource protocol is implemented.
 */
class RustEdgeP2PTransport(private val identity: EdgeIdentityStore) {
    companion object {
        init {
            System.loadLibrary("iaogpt_mobile_edge_core")
        }
    }

    private var node: EdgeNode? = null

    @Synchronized
    fun start(): EdgeNodeStatus {
        node?.let { return it.status() }
        val seed = identity.loadOrCreateSeed()
        val host = EdgeNode(seed.map { it.toUByte() })
        return try {
            host.start().also { node = host }
        } catch (error: Exception) {
            runCatching { host.stop() }
            throw error
        } finally {
            seed.fill(0)
        }
    }

    @Synchronized
    fun dial(multiaddress: String) {
        checkNotNull(node) { "EDGE_NODE_NOT_RUNNING" }.dial(multiaddress)
    }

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
            current.stop()
        } finally {
            node = null
        }
    }
}
