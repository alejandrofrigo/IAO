package org.iaogpt.edge

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.IBinder
import androidx.core.app.NotificationCompat

class EdgeNodeService : Service() {
    private lateinit var transport: RustEdgeP2PTransport
    private val renewalHandler = Handler(Looper.getMainLooper())
    private val torMonitorTask = object : Runnable {
        override fun run() {
            val ready = TorClientController.isSocksReady()
            publish(this@EdgeNodeService, EdgeNodeService.EXTRA_TOR_STATUS,
                when {
                    ready -> "Listener SOCKS5 local disponible; bootstrap Tor y peer remoto aún no acreditados"
                    TorClientController.isInstalled(this@EdgeNodeService) -> "Orbot instalado; esperando inicio de Tor"
                    else -> "Orbot no instalado; los peers .onion esperan el cliente Tor"
                })
            renewalHandler.postDelayed(this, 30_000L)
        }
    }
    private val renewalTask = object : Runnable {
        override fun run() {
            runCatching {
                EdgeParticipationController.renewNetworkConsentIfNeeded(
                    this@EdgeNodeService,
                    EdgeIdentityStore(this@EdgeNodeService)
                )
            }
            if (!EdgeParticipationController.isNetworkConsentActive(this@EdgeNodeService)) {
                stopSelf()
                return
            }
            renewalHandler.postDelayed(this, 6L * 60L * 60L * 1000L)
        }
    }
    override fun onCreate() {
        super.onCreate()
        val channel = "iaogpt-genesis-node"
        if (Build.VERSION.SDK_INT >= 26) getSystemService(NotificationManager::class.java).createNotificationChannel(NotificationChannel(channel, "IAOGPT Genesis Mesh", NotificationManager.IMPORTANCE_LOW))
        val notification = NotificationCompat.Builder(this, channel).setSmallIcon(android.R.drawable.stat_sys_upload).setContentTitle("IAOGPT Genesis Mesh").setContentText("Genesis Solo: descubrimiento y conexión P2P automáticos").setOngoing(true).build()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(8701, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE)
        } else {
            startForeground(8701, notification)
        }
        val identity = EdgeIdentityStore(this)
        EdgeParticipationController.renewNetworkConsentIfNeeded(this, identity)
        if (!EdgeParticipationController.isNetworkConsentActive(this)) {
            stopSelf()
            return
        }
        // Start the optional local Tor client only after verifying the owner's
        // signed network-only consent. No Tor traffic starts without that opt-in.
        TorClientController.requestStart(this.applicationContext)
        renewalHandler.post(torMonitorTask)
        transport = RustEdgeP2PTransport(identity)
        val peerId = transport.start()
        publish(this, EdgeNodeService.EXTRA_PEER_ID, peerId)
        publish(this, EdgeNodeService.EXTRA_MESSAGE, "Swarm libp2p iniciado; descubrimiento automático por relays reemplazables, mDNS y DHT.")
        renewalHandler.postDelayed(renewalTask, 6L * 60L * 60L * 1000L)
    }
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (::transport.isInitialized && intent?.action == EdgeNodeService.ACTION_BOOTSTRAP) {
            try {
                val address = intent.getStringExtra(EdgeNodeService.EXTRA_ADDRESS) ?: error("P2P_BOOTSTRAP_ADDRESS_REQUIRED")
                transport.bootstrapPeer(address)
                publish(this, EdgeNodeService.EXTRA_MESSAGE, "Bootstrap DHT solicitado; se intentará autenticar el peer y descubrir más nodos.")
            } catch (e: Exception) {
                publish(this, EdgeNodeService.EXTRA_ERROR, e.message ?: "P2P_BOOTSTRAP_FAILED")
            }
        }
        if (::transport.isInitialized && intent?.action == EdgeNodeService.ACTION_DIAL) {
            try { transport.dial(intent.getStringExtra(EdgeNodeService.EXTRA_ADDRESS) ?: error("P2P_ADDRESS_REQUIRED")); publish(this, EdgeNodeService.EXTRA_MESSAGE, "Dial iniciado; esperando autenticación Noise/Ed25519.") }
            catch (e: Exception) { publish(this, EdgeNodeService.EXTRA_ERROR, e.message ?: "P2P_DIAL_FAILED") }
        }
        if (::transport.isInitialized && intent?.action == EdgeNodeService.ACTION_STATUS) {
            val s = transport.status(); publish(this, EdgeNodeService.EXTRA_PEER_ID, s.peerId); publish(this, EdgeNodeService.EXTRA_LISTEN_ADDRESS, s.listenAddress); publish(this, EdgeNodeService.EXTRA_CONNECTIONS, s.activeConnections.toInt()); publishPeers(this, s.connectedPeerIds)
        }
        if (::transport.isInitialized && intent?.action == EdgeNodeService.ACTION_EXPORT_EVIDENCE) {
            val records = transport.takeSignedConnectionEvidence()
            sendBroadcast(Intent(ACTION_STATUS).setPackage(packageName)
                .putStringArrayListExtra(EXTRA_EVIDENCE, ArrayList(records)))
        }
        return START_STICKY
    }
    override fun onBind(intent: Intent?): IBinder? = null
    override fun onDestroy() {
        renewalHandler.removeCallbacks(renewalTask)
        renewalHandler.removeCallbacks(torMonitorTask)
        if (::transport.isInitialized) transport.stop()
        super.onDestroy()
    }
    companion object {
        const val ACTION_STATUS = "org.iaogpt.edge.STATUS"
        const val ACTION_EXPORT_EVIDENCE = "org.iaogpt.edge.EXPORT_EVIDENCE"
        const val ACTION_DIAL = "org.iaogpt.edge.DIAL"
        const val ACTION_BOOTSTRAP = "org.iaogpt.edge.BOOTSTRAP"
        const val EXTRA_ERROR = "error"
        const val EXTRA_MESSAGE = "message"
        const val EXTRA_PEER_ID = "peer_id"
        const val EXTRA_LISTEN_ADDRESS = "listen_address"
        const val EXTRA_CONNECTIONS = "connections"
        const val EXTRA_CONNECTED_PEERS = "connected_peers"
        const val EXTRA_EVIDENCE = "signed_connection_evidence"
        const val EXTRA_TOR_STATUS = "tor_status"
        const val EXTRA_ADDRESS = "address"
        fun start(context: Context) { context.startForegroundService(Intent(context, EdgeNodeService::class.java)) }
        fun stop(context: Context) { context.stopService(Intent(context, EdgeNodeService::class.java)) }
        fun startNetworkOnly(context: Context) = start(context)
        fun requestStatus(context: Context) { context.startService(Intent(context, EdgeNodeService::class.java).setAction(ACTION_STATUS)) }
        fun exportEvidence(context: Context) { context.startService(Intent(context, EdgeNodeService::class.java).setAction(ACTION_EXPORT_EVIDENCE)) }
        fun dial(context: Context, address: String) { context.startService(Intent(context, EdgeNodeService::class.java).setAction(EdgeNodeService.ACTION_DIAL).putExtra(EdgeNodeService.EXTRA_ADDRESS,address)) }
        fun bootstrap(context: Context, address: String) { context.startService(Intent(context, EdgeNodeService::class.java).setAction(ACTION_BOOTSTRAP).putExtra(EXTRA_ADDRESS,address)) }
        private fun publish(c: Context, key: String, value: String) { c.sendBroadcast(Intent(ACTION_STATUS).setPackage(c.packageName).putExtra(key,value)) }
        private fun publish(c: Context, key: String, value: Int) { c.sendBroadcast(Intent(ACTION_STATUS).setPackage(c.packageName).putExtra(key,value)) }
        private fun publishPeers(c: Context, peers: List<String>) { c.sendBroadcast(Intent(ACTION_STATUS).setPackage(c.packageName).putStringArrayListExtra(EdgeNodeService.EXTRA_CONNECTED_PEERS, ArrayList(peers))) }
    }
}
