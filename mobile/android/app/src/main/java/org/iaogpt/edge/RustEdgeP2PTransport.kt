package org.iaogpt.edge

import uniffi.iaogpt_mobile_edge_core.EdgeNode

class RustEdgeP2PTransport(identity: EdgeIdentityStore) {
    private val seed = identity.loadOrCreateSeed()
    private val node = EdgeNode(seed)
    init { seed.fill(0) }
    fun start(): String {
        val status = node.startNode()
        return status.peerId
    }
    /** Join a signed peer hint in the live Kademlia routing mesh; no disk cache is configured. */
    fun bootstrapPeer(address: String) { node.bootstrapPeer(address) }
    fun dial(address: String) { node.dial(address) }
    fun status(): uniffi.iaogpt_mobile_edge_core.EdgeNodeStatus = node.status()
    /** Drain signed session attestations from native memory; nothing is persisted. */
    fun takeSignedConnectionEvidence(): List<String> = node.takeSignedConnectionEvidence()
    fun stop() { try { node.stopNode() } catch (_: Exception) {} }
}
