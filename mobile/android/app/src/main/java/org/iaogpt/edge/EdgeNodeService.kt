package org.iaogpt.edge

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.wifi.WifiManager
import java.io.File
import java.util.ArrayList
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.IBinder
import androidx.core.content.ContextCompat
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat

/**
 * Owner-consented P2P node process anchor.
 *
 * IAOGPT presents the invitation in the app. The service accepts only a
 * locally persisted, cryptographically verified network or storage consent.
 * Network-only sessions are non-sticky; storage recovery requires its own
 * valid owner-signed offer. No boot receiver or silent enrollment is installed.
 */
class EdgeNodeService : Service() {
    private lateinit var identity: EdgeIdentityStore
    private lateinit var transport: RustEdgeP2PTransport
    private lateinit var participation: EdgeParticipationController
    private var nodeReady = false
    private var foregroundStarted = false
    private var batteryReceiverRegistered = false
    private var mdnsMulticastLock: WifiManager.MulticastLock? = null
    private var torBridge: TorOnionPeerBridge? = null
    private val consentHandler = Handler(Looper.getMainLooper())
    private var consentExpiryCheck: Runnable? = null
    private var peerAdmissionSweep: Runnable? = null
    // Long.MAX_VALUE marks a peer whose signed IAOGPT descriptor was verified.
    // Failed attempts are retried after a bounded cooldown.
    private val peerAdmissionAttempts = ConcurrentHashMap<String, Long>()

    private val batteryReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action == Intent.ACTION_BATTERY_CHANGED) updateBatteryGate()
        }
    }

    override fun onCreate() {
        super.onCreate()
        identity = EdgeIdentityStore(this)
        transport = RustEdgeP2PTransport(identity)
        transport.configurePeerCache(File(filesDir, "iaogpt-admitted-bootstrap-peers-v2.txt").absolutePath)
        participation = EdgeParticipationController(this, transport)
        createNotificationChannel()
        ContextCompat.registerReceiver(
            this, batteryReceiver, IntentFilter(Intent.ACTION_BATTERY_CHANGED),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
        batteryReceiverRegistered = true
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action ?: ACTION_START) {
            ACTION_START -> {
                if (!foregroundStarted) startVisibleForeground()
                // Re-verify even when a network-only Swarm is already running:
                // an explicit storage upgrade must apply its separate signed offer.
                if (!restoreConsentedNode(startId)) {
                    return if (participation.isOwnerConsentActive()) START_STICKY else START_NOT_STICKY
                }
                publishStatus()
                return START_STICKY
            }
            ACTION_NETWORK_START -> {
                if (!participation.isNetworkConsentActive()) {
                    publishStatus(error = "EDGE_SIGNED_NETWORK_CONSENT_REQUIRED")
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
                if (!nodeReady) {
                    startVisibleForeground()
                    val started = runCatching { transport.start(); nodeReady = true; acquireMdnsMulticastLock(); true }.getOrElse {
                        publishStatus(error = "NETWORK_ONLY_NODE_START_FAILED: ${it.message ?: "unknown"}")
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        foregroundStarted = false
                        stopSelf(startId)
                        false
                    }
                    if (!started) return START_NOT_STICKY
                }
                schedulePeerAdmissionSweep()
                scheduleNetworkConsentExpiryCheck()
                publishStatus(message = "Consentimiento de red firmado y verificado. Nodo P2P persistente durante la vigencia del permiso; almacenamiento, CPU e inferencia desactivados.")
                return START_STICKY
            }
            ACTION_GPT_REQUEST -> {
                val peerId = intent?.getStringExtra(EXTRA_GPT_PEER_ID)?.trim().orEmpty()
                val prompt = intent?.getStringExtra(EXTRA_GPT_PROMPT)?.trim().orEmpty()
                val model = intent?.getStringExtra(EXTRA_GPT_MODEL)?.trim().orEmpty()
                if (!participation.isNetworkConsentActive()) {
                    publishGptResult(error = "EDGE_NETWORK_CONSENT_REQUIRED")
                    return START_NOT_STICKY
                }
                if (peerId.isBlank() || prompt.isBlank() || prompt.length > 16000 || model.length > 120) {
                    publishGptResult(error = "GPT_REQUEST_INPUT_INVALID")
                    return START_NOT_STICKY
                }
                if (!ensureNodeStartedForExplicitDial(startId)) {
                    publishGptResult(error = "EDGE_NODE_START_FAILED")
                    return START_NOT_STICKY
                }
                if (!participation.isOwnerConsentActive()) scheduleNetworkConsentExpiryCheck()
                Thread({
                    try {
                        val signedResponse = requestGptReasoning(peerId, prompt, model)
                        val answer = org.json.JSONObject(signedResponse).optString("result")
                        check(answer.isNotBlank()) { "GPT_RESPONSE_EMPTY" }
                        publishGptResult(peerId = peerId, answer = answer)
                    } catch (failure: Exception) {
                        publishGptResult(peerId = peerId, error = failure.message ?: "GPT_PEER_REQUEST_FAILED")
                    }
                }, "iaogpt-android-gpt-request").apply { isDaemon = true }.start()
                return if (EdgeServiceRecoveryPolicy.shouldStartSticky(
                    participation.isOwnerConsentActive(), participation.isNetworkConsentActive()
                )) START_STICKY else START_NOT_STICKY
            }
            ACTION_STATUS_QUERY -> {
                if (nodeReady) {
                    if (!participation.isNetworkConsentActive()) {
                        nodeReady = false
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        foregroundStarted = false
                        stopSelf(startId)
                        publishStatus(error = "EDGE_NETWORK_CONSENT_EXPIRED_OR_REVOKED")
                        return START_NOT_STICKY
                    }
                    publishStatus()
                    return START_STICKY
                }
                if (participation.isOwnerConsentActive() || participation.isNetworkConsentActive()) {
                    if (!ensureNodeStarted(startId)) return START_NOT_STICKY
                    publishStatus()
                    return START_STICKY
                }
                publishStatus(message = "Sin consentimiento firmado activo; nodo detenido.")
                return START_NOT_STICKY
            }
            ACTION_BOOTSTRAP_PEERS -> {
                if (!participation.isNetworkConsentActive()) {
                    publishStatus(error = "EDGE_SIGNED_NETWORK_CONSENT_REQUIRED")
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
                if (!ensureNodeStartedForExplicitDial(startId)) return START_NOT_STICKY
                if (!participation.isOwnerConsentActive()) scheduleNetworkConsentExpiryCheck()
                val addresses = intent?.getStringArrayListExtra(EXTRA_MULTIADDRESSES)?.toList().orEmpty()
                try {
                    val accepted = transport.bootstrapPeers(addresses)
                    schedulePeerAdmissionSweep()
                    publishStatus(message = "Lote de $accepted pares bootstrap independientes enviado; la admisión criptográfica se ejecutará al establecer cada conexión.")
                } catch (failure: Exception) {
                    publishStatus(error = failure.message ?: "EDGE_BOOTSTRAP_BATCH_FAILED")
                }
                return if (EdgeServiceRecoveryPolicy.shouldStartSticky(
                    participation.isOwnerConsentActive(), participation.isNetworkConsentActive()
                )) START_STICKY else START_NOT_STICKY
            }
            ACTION_DIAL -> {
                if (!participation.isNetworkConsentActive()) {
                    publishStatus(error = "EDGE_SIGNED_NETWORK_CONSENT_REQUIRED")
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
                // A direct owner-initiated dial is a separate, foreground network
                // action. It must not require opting into shard storage: identity
                // discovery and challenge-response work with storage disabled.
                if (!ensureNodeStartedForExplicitDial(startId)) {
                    return START_NOT_STICKY
                }
                if (!participation.isOwnerConsentActive()) scheduleNetworkConsentExpiryCheck()
                val address = intent?.getStringExtra(EXTRA_MULTIADDRESS)?.trim().orEmpty()
                try {
                    if (address.startsWith("tor://")) {
                        val bridge = torBridge ?: TorOnionPeerBridge().also { torBridge = it }
                        val localMultiaddress = bridge.dial(address, transport)
                        publishStatus(message = "Conexión onion enviada por Tor SOCKS5 mediante $localMultiaddress; verificando identidad criptográfica del par.")
                        schedulePeerAdmissionSweep()
                    } else {
                        require(address.contains("/p2p/")) { "MULTIADDRESS_WITH_PEER_ID_REQUIRED" }
                        transport.bootstrapPeer(address)
                        publishStatus(message = "Solicitud de conexión P2P enviada; verificando identidad criptográfica del par.")
                        schedulePeerAdmissionSweep()
                    }
                } catch (failure: Exception) {
                    publishStatus(error = failure.message ?: "EDGE_DIAL_FAILED")
                }
                return if (EdgeServiceRecoveryPolicy.shouldStartSticky(
                    participation.isOwnerConsentActive(), participation.isNetworkConsentActive()
                )) START_STICKY else START_NOT_STICKY
            }
            ACTION_STOP -> {
                nodeReady = false
                peerAdmissionSweep?.let(consentHandler::removeCallbacks)
                peerAdmissionSweep = null
                consentExpiryCheck?.let(consentHandler::removeCallbacks)
                consentExpiryCheck = null
                runCatching { torBridge?.close() }
                torBridge = null
                val revoked = runCatching { participation.pauseAndRevoke() }
                if (revoked.isSuccess) {
                    publishStatus(message = "Consentimiento revocado; servicio detenido y almacenamiento cifrado local eliminado.")
                } else {
                    publishStatus(error = "REVOCATION_LOCAL_CLEANUP_FAILED: ${revoked.exceptionOrNull()?.message ?: "unknown"}")
                }
                stopForeground(STOP_FOREGROUND_REMOVE)
                foregroundStarted = false
                stopSelf(startId)
                return START_NOT_STICKY
            }
            else -> return START_NOT_STICKY
        }
    }

    /**
     * Sweep only established connections. Dial/bootstrap commands are asynchronous;
     * challenging before ConnectionEstablished races the request-response channel.
     */
    private fun schedulePeerAdmissionSweep() {
        if (!nodeReady || !participation.isNetworkConsentActive()) return
        peerAdmissionSweep?.let(consentHandler::removeCallbacks)
        val sweep = object : Runnable {
            override fun run() {
                if (!nodeReady || !participation.isNetworkConsentActive()) {
                    peerAdmissionSweep = null
                    return
                }
                val status = runCatching { transport.status() }.getOrNull()
                status?.connectedPeerIds.orEmpty()
                    .asSequence()
                    .filter { it.isNotBlank() && it != status?.peerId }
                    .distinct()
                    .take(16)
                    .forEach(::authenticatePeerInBackground)
                consentHandler.postDelayed(this, PEER_ADMISSION_SWEEP_MS)
            }
        }
        peerAdmissionSweep = sweep
        consentHandler.post(sweep)
    }

    /** Challenge a connected peer; only a verified network-bound signature admits it to the durable seed cache. */
    private fun authenticatePeerInBackground(peerId: String) {
        if (peerId.isBlank()) return
        val now = System.currentTimeMillis()
        val previous = peerAdmissionAttempts[peerId]
        if (previous == Long.MAX_VALUE) return
        if (previous != null && now - previous < PEER_ADMISSION_RETRY_MS) return
        if (previous == null) {
            if (peerAdmissionAttempts.putIfAbsent(peerId, now) != null) return
        } else if (!peerAdmissionAttempts.replace(peerId, previous, now)) {
            return
        }
        Thread({
            try {
                val nonce = ByteArray(32).also(SecureRandom()::nextBytes)
                    .joinToString("") { "%02x".format(it) }
                val networkId = transport.networkId()
                val issuedAt = System.currentTimeMillis() / 1000
                transport.authenticatePeerIdentity(peerId, networkId, nonce, issuedAt)
                peerAdmissionAttempts[peerId] = Long.MAX_VALUE
                publishStatus(message = "Identidad Ed25519 y pertenencia a la red IAOGPT verificadas para $peerId; admitido sin permisos adicionales.")
            } catch (failure: Exception) {
                peerAdmissionAttempts[peerId] = System.currentTimeMillis()
                publishStatus(error = "PEER_SELF_CERTIFICATION_FAILED ($peerId): ${failure.message ?: "unknown"}")
            }
        }, "iaogpt-peer-self-certification").apply { isDaemon = true }.start()
    }

    /**
     * Re-check network-only consent while the foreground node is alive. A
     * signed 24-hour lease must not leave an already-open Swarm running forever.
     */
    private fun scheduleNetworkConsentExpiryCheck() {
        if (participation.isOwnerConsentActive()) return
        consentExpiryCheck?.let(consentHandler::removeCallbacks)
        val checkConsent = object : Runnable {
            override fun run() {
                if (participation.isOwnerConsentActive()) {
                    consentExpiryCheck = null
                    return
                }
                if (!participation.isNetworkConsentActive()) {
                    nodeReady = false
                    peerAdmissionSweep?.let(consentHandler::removeCallbacks)
                    peerAdmissionSweep = null
                    runCatching { torBridge?.close() }
                    torBridge = null
                    runCatching { transport.stop() }
                    releaseMdnsMulticastLock()
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    foregroundStarted = false
                    publishStatus(error = "EDGE_NETWORK_CONSENT_EXPIRED_OR_REVOKED")
                    stopSelf()
                    consentExpiryCheck = null
                    return
                }
                consentHandler.postDelayed(this, 60_000L)
            }
        }
        consentExpiryCheck = checkConsent
        consentHandler.postDelayed(checkConsent, 60_000L)
    }

    private fun ensureNodeStarted(startId: Int): Boolean {
        if (nodeReady) return true
        startVisibleForeground()
        return restoreConsentedNode(startId)
    }

    /**
     * A foreground user-initiated dial uses the already persisted, signed
     * network-only lease. Android may restart the service while that lease is
     * valid; this never creates or restores a storage offer. Storage and
     * compute remain disabled unless separately consented.
     */
    /** Discover GPT-serving candidates only while the signed network lease is active. */
    internal fun findGptProviders(networkId: String = "iaogpt-mainnet-v1"): List<String> {
        check(nodeReady && participation.isNetworkConsentActive()) {
            "EDGE_NETWORK_CONSENT_REQUIRED"
        }
        return transport.findGptProviders(networkId)
    }

    /** Consume remote GPT reasoning only while a signed network-only or owner lease is active. */
    internal fun requestGptReasoning(peerId: String, prompt: String, model: String): String {
        check(nodeReady && participation.isNetworkConsentActive()) {
            "EDGE_NETWORK_CONSENT_REQUIRED"
        }
        return transport.requestGptReasoning(peerId, prompt, model)
    }

    private fun ensureNodeStartedForExplicitDial(startId: Int): Boolean {
        if (nodeReady) return true
        startVisibleForeground()
        if (participation.isOwnerConsentActive()) {
            return restoreConsentedNode(startId)
        }
        return runCatching {
            transport.start()
            nodeReady = true
            acquireMdnsMulticastLock()
            schedulePeerAdmissionSweep()
            publishStatus(message = "Nodo conectado en modo de red temporal; almacenamiento, cómputo e inferencia permanecen desactivados.")
            true
        }.getOrElse {
            publishStatus(error = "NETWORK_ONLY_NODE_START_FAILED: ${it.message ?: "unknown"}")
            stopForeground(STOP_FOREGROUND_REMOVE)
            foregroundStarted = false
            stopSelf(startId)
            false
        }
    }

    private fun restoreConsentedNode(startId: Int): Boolean {
        if (EdgeServiceRecoveryPolicy.shouldRestoreNetworkOnly(
                participation.isOwnerConsentActive(), participation.isNetworkConsentActive()
            )) {
            return runCatching {
                if (!nodeReady) {
                    transport.start()
                    nodeReady = true
                    acquireMdnsMulticastLock()
                }
                schedulePeerAdmissionSweep()
                scheduleNetworkConsentExpiryCheck()
                publishStatus(message = "Consentimiento de red firmado restaurado; nodo P2P activo sin almacenamiento, CPU ni inferencia.")
                true
            }.getOrElse {
                nodeReady = false
                publishStatus(error = "NETWORK_ONLY_NODE_RESTORE_FAILED: ${it.message ?: "unknown"}")
                stopForeground(STOP_FOREGROUND_REMOVE)
                foregroundStarted = false
                stopSelf(startId)
                false
            }
        }
        if (!participation.isOwnerConsentActive()) {
            publishStatus(error = "No existe consentimiento firmado vigente; nodo detenido.")
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf(startId)
            return false
        }
        if (!participation.isBatteryAboveMinimum()) {
            nodeReady = false
            publishStatus(error = "Nodo pausado: batería por debajo del mínimo autorizado; se reanudará al recuperarse.")
            return false
        }
        val restored = runCatching { participation.resumePreviouslyConsentedNode() }.getOrDefault(false)
        if (!restored) {
            if (!participation.isOwnerConsentActive()) {
                publishStatus(error = "Consentimiento inválido o caducado; nodo detenido.")
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf(startId)
            } else {
                publishStatus(error = "Nodo en pausa segura; verificando permisos y estado de batería.")
            }
            return false
        }
        nodeReady = true
        acquireMdnsMulticastLock()
        schedulePeerAdmissionSweep()
        return true
    }

    private fun updateBatteryGate() {
        // Never start the P2P runtime from the sticky battery broadcast before
        // Android has accepted the foreground-service notification.
        if (!foregroundStarted || !::participation.isInitialized || !participation.isOwnerConsentActive()) return
        if (!participation.isBatteryAboveMinimum()) {
            if (nodeReady) runCatching { participation.pauseForBatteryLimit() }
            runCatching { torBridge?.close() }
            torBridge = null
            nodeReady = false
            releaseMdnsMulticastLock()
            publishStatus(error = "Nodo pausado automáticamente: batería por debajo del mínimo firmado.")
            return
        }
        if (!nodeReady) {
            if (participation.resumePreviouslyConsentedNode()) {
                nodeReady = true
                acquireMdnsMulticastLock()
                schedulePeerAdmissionSweep()
                publishStatus(message = "Batería dentro del límite autorizado; nodo P2P reanudado.")
            } else if (!participation.isOwnerConsentActive()) {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
        }
    }

    private fun acquireMdnsMulticastLock() {
        if (mdnsMulticastLock?.isHeld == true) return
        val wifi = applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager ?: return
        mdnsMulticastLock = runCatching {
            wifi.createMulticastLock("iaogpt-mdns").apply {
                setReferenceCounted(false)
                acquire()
            }
        }.getOrNull()
    }

    private fun releaseMdnsMulticastLock() {
        mdnsMulticastLock?.let { lock ->
            if (lock.isHeld) runCatching { lock.release() }
        }
        mdnsMulticastLock = null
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
        foregroundStarted = true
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

    private fun publishGptResult(peerId: String? = null, answer: String? = null, error: String? = null) {
        val result = Intent(ACTION_GPT_RESULT).setPackage(packageName)
            .putExtra(EXTRA_GPT_PEER_ID, peerId)
            .putExtra(EXTRA_GPT_ANSWER, answer)
            .putExtra(EXTRA_ERROR, error)
        sendBroadcast(result)
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onDestroy() {
        peerAdmissionSweep?.let(consentHandler::removeCallbacks)
        peerAdmissionSweep = null
        consentExpiryCheck?.let(consentHandler::removeCallbacks)
        consentExpiryCheck = null
        nodeReady = false
        runCatching { torBridge?.close() }
        torBridge = null
        if (batteryReceiverRegistered) {
            runCatching { unregisterReceiver(batteryReceiver) }
            batteryReceiverRegistered = false
        }
        if (::transport.isInitialized) runCatching { transport.stop() }
        releaseMdnsMulticastLock()
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "org.iaogpt.edge.action.START"
        const val ACTION_DIAL = "org.iaogpt.edge.action.DIAL"
        const val ACTION_BOOTSTRAP_PEERS = "org.iaogpt.edge.action.BOOTSTRAP_PEERS"
        const val ACTION_NETWORK_START = "org.iaogpt.edge.action.NETWORK_START"
        const val ACTION_STOP = "org.iaogpt.edge.action.STOP"
        const val ACTION_STATUS = "org.iaogpt.edge.action.STATUS"
        const val ACTION_GPT_REQUEST = "org.iaogpt.edge.action.GPT_REQUEST"
        const val ACTION_GPT_RESULT = "org.iaogpt.edge.action.GPT_RESULT"
        const val EXTRA_GPT_PEER_ID = "gpt_peer_id"
        const val EXTRA_GPT_PROMPT = "gpt_prompt"
        const val EXTRA_GPT_MODEL = "gpt_model"
        const val EXTRA_GPT_ANSWER = "gpt_answer"
        const val ACTION_STATUS_QUERY = "org.iaogpt.edge.action.STATUS_QUERY"
        const val EXTRA_MULTIADDRESS = "multiaddress"
        const val EXTRA_MULTIADDRESSES = "multiaddresses"
        const val EXTRA_MESSAGE = "message"
        const val EXTRA_ERROR = "error"
        const val EXTRA_PEER_ID = "peer_id"
        const val EXTRA_LISTEN_ADDRESS = "listen_address"
        const val EXTRA_CONNECTIONS = "connections"
        const val EXTRA_CONNECTED_PEERS = "connected_peer_ids"
        private const val CHANNEL_ID = "iaogpt_edge_node"
        private const val NOTIFICATION_ID = 8701
        private const val PEER_ADMISSION_SWEEP_MS = 15_000L
        private const val PEER_ADMISSION_RETRY_MS = 60_000L

        fun start(context: Context) {
            val intent = Intent(context, EdgeNodeService::class.java).setAction(ACTION_START)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) context.startForegroundService(intent)
            else context.startService(intent)
        }

        fun startNetworkOnly(context: Context) {
            val intent = Intent(context, EdgeNodeService::class.java).setAction(ACTION_NETWORK_START)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) context.startForegroundService(intent)
            else context.startService(intent)
        }

        /** Submit a batch of independent public bootstrap peers using existing signed network consent. */
        fun bootstrapPeers(context: Context, multiaddresses: List<String>) {
            val intent = Intent(context, EdgeNodeService::class.java)
                .setAction(ACTION_BOOTSTRAP_PEERS)
                .putStringArrayListExtra(EXTRA_MULTIADDRESSES, ArrayList(multiaddresses))
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun dial(context: Context, multiaddress: String) {
            val intent = Intent(context, EdgeNodeService::class.java)
                .setAction(ACTION_DIAL)
                .putExtra(EXTRA_MULTIADDRESS, multiaddress)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun requestGptReasoning(context: Context, peerId: String, prompt: String, model: String = "") {
            val intent = Intent(context, EdgeNodeService::class.java)
                .setAction(ACTION_GPT_REQUEST)
                .putExtra(EXTRA_GPT_PEER_ID, peerId)
                .putExtra(EXTRA_GPT_PROMPT, prompt)
                .putExtra(EXTRA_GPT_MODEL, model)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun requestStatus(context: Context) {
            context.startService(Intent(context, EdgeNodeService::class.java).setAction(ACTION_STATUS_QUERY))
        }

        fun stop(context: Context) {
            context.startService(Intent(context, EdgeNodeService::class.java).setAction(ACTION_STOP))
        }
    }
}


/** Pure policy for recovering a previously signed network-only Android node. */
internal object EdgeServiceRecoveryPolicy {
    fun shouldRestoreNetworkOnly(ownerConsentActive: Boolean, networkConsentActive: Boolean): Boolean =
        !ownerConsentActive && networkConsentActive

    fun shouldStartSticky(ownerConsentActive: Boolean, networkConsentActive: Boolean): Boolean =
        ownerConsentActive || networkConsentActive
}
