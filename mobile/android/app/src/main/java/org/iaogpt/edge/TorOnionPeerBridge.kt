package org.iaogpt.edge

import java.io.Closeable
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Bridges libp2p TCP dials to Tor v3 onion peers through an owner-installed
 * local SOCKS5 proxy (for example Orbot on 127.0.0.1:9050).
 *
 * The local bridge is loopback-only. SOCKS5 receives the onion hostname as a
 * DOMAINNAME, so no clearnet DNS lookup is performed. libp2p Noise still
 * authenticates the expected PeerID after the TCP stream is established.
 */
internal class TorOnionPeerBridge(
    private val socksHost: String = "127.0.0.1",
    private val socksPort: Int = 9050,
) : Closeable {
    internal data class Target(val onion: String, val port: Int, val peerId: String)

    private data class LocalBridge(
        val server: ServerSocket,
        val running: AtomicBoolean,
        val executor: ExecutorService,
        val clients: MutableSet<Socket>,
        val acceptThread: Thread,
        val multiaddress: String,
    ) : Closeable {
        override fun close() {
            running.set(false)
            runCatching { server.close() }
            clients.toList().forEach { runCatching { it.close() } }
            executor.shutdownNow()
            acceptThread.interrupt()
        }
    }

    private val bridges = ConcurrentHashMap<String, LocalBridge>()

    fun dial(address: String, transport: RustEdgeP2PTransport): String {
        val target = parseTarget(address)
        preflightSocks()
        val key = "${target.onion}/${target.port}/${target.peerId}"
        val bridge = bridges[key] ?: run {
            val created = createBridge(target)
            val previous = bridges.putIfAbsent(key, created)
            if (previous != null) {
                created.close()
                previous
            } else {
                created
            }
        }
        try {
            // The loopback port is ephemeral. Dial it for this session only;
            // never persist it as a bootstrap hint across Android restarts.
            transport.dial(bridge.multiaddress)
        } catch (failure: Exception) {
            bridges.remove(key, bridge)
            bridge.close()
            throw failure
        }
        return bridge.multiaddress
    }

    private fun createBridge(target: Target): LocalBridge {
        val server = ServerSocket()
        server.reuseAddress = false
        server.bind(InetSocketAddress("127.0.0.1", 0), 8)
        val running = AtomicBoolean(true)
        val executor = Executors.newFixedThreadPool(4)
        val clients = ConcurrentHashMap.newKeySet<Socket>()
        val multiaddress = "/ip4/127.0.0.1/tcp/${server.localPort}/p2p/${target.peerId}"
        val acceptThread = Thread({
            while (running.get()) {
                try {
                    val local = server.accept()
                    clients.add(local)
                    try {
                        executor.execute { relay(local, target, clients) }
                    } catch (_: Exception) {
                        clients.remove(local)
                        runCatching { local.close() }
                    }
                } catch (_: SocketException) {
                    if (running.get()) continue
                } catch (_: Exception) {
                    if (running.get()) continue
                }
            }
        }, "iaogpt-tor-onion-accept").apply { isDaemon = true }
        val bridge = LocalBridge(server, running, executor, clients, acceptThread, multiaddress)
        acceptThread.start()
        return bridge
    }

    internal fun verifySocksProxyAvailable() = preflightSocks()

    private fun preflightSocks() {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(socksHost, socksPort), 3000)
            socket.soTimeout = 3000
            val input = socket.getInputStream()
            val output = socket.getOutputStream()
            output.write(byteArrayOf(5, 1, 0))
            output.flush()
            val reply = readExact(input, 2)
            check(reply[0].toInt() == 5 && reply[1].toInt() == 0) {
                "TOR_SOCKS5_PROXY_NOT_READY"
            }
        }
    }

    private fun relay(
        local: Socket,
        target: Target,
        clients: MutableSet<Socket>,
    ) {
        var remote: Socket? = null
        try {
            val remoteSocket = Socket()
            remote = remoteSocket
            remoteSocket.connect(InetSocketAddress(socksHost, socksPort), 10_000)
            remoteSocket.soTimeout = 15_000
            clients.add(remoteSocket)
            val input = remoteSocket.getInputStream()
            val output = remoteSocket.getOutputStream()
            output.write(byteArrayOf(5, 1, 0))
            output.flush()
            val greeting = readExact(input, 2)
            check(greeting[0].toInt() == 5 && greeting[1].toInt() == 0) {
                "TOR_SOCKS5_AUTH_NEGOTIATION_FAILED"
            }

            val host = target.onion.toByteArray(Charsets.US_ASCII)
            val port = target.port
            val request = byteArrayOf(5, 1, 0, 3, host.size.toByte()) +
                host + byteArrayOf((port shr 8).toByte(), port.toByte())
            output.write(request)
            output.flush()
            val response = readExact(input, 4)
            check(response[0].toInt() == 5 && response[1].toInt() == 0 && response[2].toInt() == 0) {
                "TOR_SOCKS5_ONION_CONNECT_FAILED"
            }
            when (response[3].toInt() and 0xff) {
                1 -> readExact(input, 6)
                4 -> readExact(input, 18)
                3 -> readExact(input, (readExact(input, 1)[0].toInt() and 0xff) + 2)
                else -> error("TOR_SOCKS5_ADDRESS_TYPE_INVALID")
            }
            local.soTimeout = 0
            remoteSocket.soTimeout = 0
            val up = Thread({ copy(local.getInputStream(), remoteSocket.getOutputStream(), remoteSocket) }, "iaogpt-tor-up")
            val down = Thread({ copy(remoteSocket.getInputStream(), local.getOutputStream(), local) }, "iaogpt-tor-down")
            up.isDaemon = true
            down.isDaemon = true
            up.start()
            down.start()
            up.join()
            down.join()
        } catch (_: Exception) {
            // A failed Tor route never falls back to a clear-net dial.
        } finally {
            clients.remove(local)
            runCatching { local.close() }
            val remoteToClose = remote
            if (remoteToClose != null) {
                clients.remove(remoteToClose)
                runCatching { remoteToClose.close() }
            }
        }
    }

    private fun copy(input: InputStream, output: OutputStream, destination: Socket) {
        try {
            val buffer = ByteArray(32 * 1024)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                output.write(buffer, 0, count)
                output.flush()
            }
        } catch (_: Exception) {
            // Socket closure is the signal to the opposite direction.
        } finally {
            runCatching { destination.shutdownOutput() }
        }
    }

    private fun readExact(input: InputStream, size: Int): ByteArray {
        require(size in 1..512) { "TOR_SOCKS5_REPLY_SIZE_INVALID" }
        val bytes = ByteArray(size)
        var offset = 0
        while (offset < size) {
            val count = input.read(bytes, offset, size - offset)
            if (count < 0) throw IllegalStateException("TOR_SOCKS5_REPLY_TRUNCATED")
            offset += count
        }
        return bytes
    }

    override fun close() {
        bridges.values.toList().forEach { it.close() }
        bridges.clear()
    }

    companion object {
        private val onionPattern = Regex("^([a-z2-7]{56}\\.onion)(?::([0-9]{1,5}))?$")
        private val peerPattern = Regex("^[1-9A-HJ-NP-Za-km-z]{20,100}$")
        private const val DEFAULT_ONION_PORT = 4001

        internal fun parseTarget(address: String): Target {
            require(address.startsWith("tor://")) { "TOR_ONION_URI_REQUIRED" }
            val value = address.removePrefix("tor://")
            val separator = value.lastIndexOf('/')
            require(separator > 0 && separator < value.lastIndex) { "TOR_ONION_URI_INVALID" }
            val authority = value.substring(0, separator)
            val peerId = value.substring(separator + 1)
            val match = onionPattern.matchEntire(authority)
                ?: throw IllegalArgumentException("TOR_V3_ONION_ADDRESS_INVALID")
            val port = match.groupValues[2].takeIf { it.isNotEmpty() }?.toInt()
                ?: DEFAULT_ONION_PORT
            require(port in 1..65535) { "TOR_ONION_PORT_INVALID" }
            require(peerPattern.matches(peerId)) { "TOR_LIBP2P_PEER_ID_INVALID" }
            return Target(match.groupValues[1], port, peerId)
        }
    }
}