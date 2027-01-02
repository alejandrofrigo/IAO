package org.iaogpt.edge

import uniffi.iaogpt_mobile_edge_core.EdgeNode
import android.util.Base64

class RustEdgeP2PTransport(identity: EdgeIdentityStore) {
    private val seed = identity.loadOrCreateSeed()
    private val node = EdgeNode(seed)
    init { seed.fill(0) }
    fun configurePeerCache(path: String) { node.configure_peer_cache(path) }
    fun start(): String {
        val status = node.start_node()
        return status.peerId
    }
    fun dial(address: String) { node.dial(address) }
    fun status(): uniffi.iaogpt_mobile_edge_core.EdgeNodeStatus = node.status()
    fun stop() { try { node.stop_node() } catch (_: Exception) {} }
}
