package org.iaogpt.edge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.net.ServerSocket

class TorOnionPeerBridgeTest {
    private val onion = "a".repeat(56) + ".onion"
    private val peerId = "12D3KooW" + "A".repeat(40)

    @Test
    fun parsesPinnedTorV3OnionAndPeerIdentity() {
        val target = TorOnionPeerBridge.parseTarget("tor://$onion/$peerId")
        assertEquals(onion, target.onion)
        assertEquals(peerId, target.peerId)
    }

    @Test
    fun rejectsNonV3OnionHostnames() {
        assertThrows(IllegalArgumentException::class.java) {
            TorOnionPeerBridge.parseTarget("tor://example.com/$peerId")
        }
    }

    @Test
    fun rejectsMissingOrMalformedPeerIdentity() {
        assertThrows(IllegalArgumentException::class.java) {
            TorOnionPeerBridge.parseTarget("tor://$onion/not-a-peer")
        }
    }

    @Test
    fun rejectsUnqualifiedAddressSchemes() {
        assertThrows(IllegalArgumentException::class.java) {
            TorOnionPeerBridge.parseTarget("http://$onion/$peerId")
        }
    }

    @Test
    fun verifiesLocalOrbotSocks5NoAuthHandshake() {
        ServerSocket(0).use { server ->
            val responder = Thread {
                server.accept().use { socket ->
                    val greeting = ByteArray(3)
                    var offset = 0
                    while (offset < greeting.size) {
                        val count = socket.getInputStream().read(greeting, offset, greeting.size - offset)
                        check(count > 0)
                        offset += count
                    }
                    check(greeting.contentEquals(byteArrayOf(5, 1, 0)))
                    socket.getOutputStream().write(byteArrayOf(5, 0))
                    socket.getOutputStream().flush()
                }
            }
            responder.start()
            TorOnionPeerBridge(socksPort = server.localPort).verifySocksProxyAvailable()
            responder.join(3000)
            check(!responder.isAlive)
        }
    }
}
