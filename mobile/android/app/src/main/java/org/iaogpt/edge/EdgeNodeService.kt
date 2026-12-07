package org.iaogpt.edge

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import java.util.ArrayList
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat

/**
 * Owner-consented P2P node process anchor.
 *
 * The service never enrolls a device. It resumes only a previously verified,
 * locally persisted owner-signed storage offer. No boot receiver is installed:
 * participation starts from an explicit foreground user action.
 */
class EdgeNodeService : Service() {
    private lateinit var identity: EdgeIdentityStore
    private lateinit var transport: RustEdgeP2PTransport
    private lateinit var participation: EdgeParticipationController
    private var nodeReady = false

    override fun onCreate() {
        super.onCreate()
        identity = EdgeIdentityStore(this)
        transport = RustEdgeP2PTransport(identity)
        participation = EdgeParticipationController(this, transport)
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action ?: ACTION_START) {
            ACTION_START -> {
                if (!nodeReady) {
                    startVisibleForeground()
                    if (!restoreConsentedNode(startId)) return START_NOT_STICKY
                }
                publishStatus()
                return START_STICKY
            }
            ACTION_STATUS_QUERY -> {
                if (!ensureNodeStarted(startId)) return START_NOT_STICKY
                publishStatus()
                return START_STICKY
            }
            ACTION_DIAL -> {
                if (!ensureNodeStarted(startId)) return START_NOT_STICKY
                val address = intent?.getStringExtra(EXTRA_MULTIADDRESS)?.trim().orEmpty()
                try {
                    require(address.contains("/p2p/")) { "MULTIADDRESS_WITH_PEER_ID_REQUIRED" }
                    transport.bootstrapPeer(address)
                    publishStatus(message = "Solicitud de conexión enviada; esperando autenticación del PeerID remoto.")
                } catch (failure: Exception) {
                    publishStatus(error = failure.message ?: "EDGE_DIAL_FAILED")
                }
                return START_STICKY
            }
            ACTION_STOP -> {
                nodeReady = false
                if (::participation.isInitialized) runCatching { participation.pauseAndRevoke() }
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf(startId)
                return START_NOT_STICKY
            }
            else -> return START_NOT_STICKY
        }
    }

    private fun ensureNodeStarted(startId: Int): Boolean {
        if (nodeReady) return true
        startVisibleForeground()
        return restoreConsentedNode(startId)
    }

    private fun restoreConsentedNode(startId: Int): Boolean {
        val restored = runCatching { participation.resumePreviouslyConsentedNode() }.getOrDefault(false)
        if (!restored) {
            publishStatus(error = "No existe consentimiento firmado vigente; nodo detenido.")
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf(startId)
            return false
        }
        nodeReady = true
        return true
    }

    private fun startVisibleForeground() {
        val notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_notify_sync)
            .setContentTitle("IAOGPT Edge")
            .setContentText("Verificando consentimiento y preparando nodo P2P")
            .setOngoing(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
        val type = if (Build.VERSION.SDK_INT >= 34) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else 0
        ServiceCompat.startForeground(this, NOTIFICATION_ID, notification, type)
    }

    private fun publishStatus(message: String? = null, error: String? = null) {
        val status = runCatching { transport.status() }.getOrNull()
        sendBroadcast(Intent(ACTION_STATUS).setPackage(packageName).apply {
            putExtra(EXTRA_MESSAGE, message)
            putExtra(EXTRA_ERROR, error)
            putExtra(EXTRA_PEER_ID, status?.peerId?.toString())
            putExtra(EXTRA_LISTEN_ADDRESS, status?.listenAddress?.toString())
            putExtra(EXTRA_CONNECTIONS, status?.activeConnections?.toInt() ?: 0)
            putStringArrayListExtra(EXTRA_CONNECTED_PEERS, ArrayList(status?.connectedPeerIds ?: emptyList()))
        })
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "IAOGPT P2P node",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Visible status while this owner-consented storage node participates in the P2P network"
                setShowBadge(false)
            }
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onDestroy() {
        nodeReady = false
        if (::transport.isInitialized) runCatching { transport.stop() }
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "org.iaogpt.edge.action.START"
        const val ACTION_DIAL = "org.iaogpt.edge.action.DIAL"
        const val ACTION_STOP = "org.iaogpt.edge.action.STOP"
        const val ACTION_STATUS = "org.iaogpt.edge.action.STATUS"
        const val ACTION_STATUS_QUERY = "org.iaogpt.edge.action.STATUS_QUERY"
        const val EXTRA_MULTIADDRESS = "multiaddress"
        const val EXTRA_MESSAGE = "message"
        const val EXTRA_ERROR = "error"
        const val EXTRA_PEER_ID = "peer_id"
        const val EXTRA_LISTEN_ADDRESS = "listen_address"
        const val EXTRA_CONNECTIONS = "connections"
        const val EXTRA_CONNECTED_PEERS = "connected_peer_ids"
        private const val CHANNEL_ID = "iaogpt_edge_node"
        private const val NOTIFICATION_ID = 8701

        fun start(context: Context) {
            val intent = Intent(context, EdgeNodeService::class.java).setAction(ACTION_START)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) context.startForegroundService(intent)
            else context.startService(intent)
        }

        fun dial(context: Context, multiaddress: String) {
            context.startService(
                Intent(context, EdgeNodeService::class.java)
                    .setAction(ACTION_DIAL)
                    .putExtra(EXTRA_MULTIADDRESS, multiaddress)
            )
        }

        fun requestStatus(context: Context) {
            context.startService(Intent(context, EdgeNodeService::class.java).setAction(ACTION_STATUS_QUERY))
        }

        fun stop(context: Context) {
            context.startService(Intent(context, EdgeNodeService::class.java).setAction(ACTION_STOP))
        }
    }
}
