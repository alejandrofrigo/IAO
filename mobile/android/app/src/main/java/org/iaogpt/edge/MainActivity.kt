package org.iaogpt.edge

import android.Manifest
import android.app.Activity
import android.widget.CheckBox
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.view.Gravity
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.ScrollView
import androidx.core.content.ContextCompat
import java.io.File

class MainActivity : Activity() {
    private lateinit var participation: EdgeParticipationController
    private lateinit var identity: EdgeIdentityStore
    private lateinit var transport: RustEdgeP2PTransport
    private lateinit var peerStatus: TextView
    private lateinit var gptTranscript: TextView
    private var statusReceiverRegistered = false
    private val autoConsentHandler = Handler(Looper.getMainLooper())

    private val statusReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action == EdgeNodeService.ACTION_GPT_RESULT) {
                val error = intent.getStringExtra(EdgeNodeService.EXTRA_ERROR)
                val answer = intent.getStringExtra(EdgeNodeService.EXTRA_GPT_ANSWER)
                val peer = intent.getStringExtra(EdgeNodeService.EXTRA_GPT_PEER_ID).orEmpty()
                runOnUiThread {
                    gptTranscript.append(
                        if (error != null) "\nIAOGPT · $peer · Error: $error"
                        else "\nIAOGPT_ANDROID_UI_GPT_RESPONSE_VERIFIED\nIAOGPT · $peer\n${answer.orEmpty()}"
                    )
                }
                return
            }
            if (intent?.action != EdgeNodeService.ACTION_STATUS) return
            val error = intent.getStringExtra(EdgeNodeService.EXTRA_ERROR)
            val message = intent.getStringExtra(EdgeNodeService.EXTRA_MESSAGE)
            val peerId = intent.getStringExtra(EdgeNodeService.EXTRA_PEER_ID)
            val listen = intent.getStringExtra(EdgeNodeService.EXTRA_LISTEN_ADDRESS)
            val connections = intent.getIntExtra(EdgeNodeService.EXTRA_CONNECTIONS, 0)
            val remotePeers = intent.getStringArrayListExtra(EdgeNodeService.EXTRA_CONNECTED_PEERS).orEmpty()
            peerStatus.text = when {
                error != null -> error
                peerId != null -> "PeerID local: $peerId\nDirección de escucha: $listen\nConexiones autenticadas: $connections\nPeerIDs remotos autenticados: ${remotePeers.joinToString().ifBlank { "ninguno" }}"
                else -> message ?: "Servicio P2P activo; esperando estado del Swarm."
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        identity = EdgeIdentityStore(this)
        transport = RustEdgeP2PTransport(identity)
        // Keep DHT records and authenticated bootstrap hints in app-private durable storage.
        transport.configurePeerCache(File(filesDir, "iaogpt-peer-cache.json").absolutePath)
        participation = EdgeParticipationController(this, transport)
        // Reuse only an already persisted and still-valid signed consent.
        // Network-only consent can restore the Swarm without enabling storage.
        val restored = participation.isOwnerConsentActive() || participation.isNetworkConsentActive()

        val offerFile = File(filesDir, "iaogpt-edge-resource-offer.json")
        val revocationOutbox = File(noBackupFilesDir, "iaogpt-edge-revocation-outbox.json")
        val autoConsentPrefs = getSharedPreferences(AUTO_CONSENT_PREFS, MODE_PRIVATE)
        val title = TextView(this).apply {
            text = "IAOGPT — nodo móvil descentralizado"
            textSize = 22f
        }
        val details = TextView(this).apply {
            text = "IAOGPT solicita tu autorización para participar. Puedes empezar solo con identidad y conexiones P2P: " +
                "no se almacena nada, no se ejecuta código y no se habilita cómputo. Si además aceptas almacenamiento, " +
                "el teléfono conservará únicamente fragmentos cifrados opacos, hasta 500.000 bytes en total. " +
                "No accedemos a archivos personales. La invitación de solo red no genera una recompensa. " +
                "En esta versión todavía no se emiten créditos ni pagos: el sistema de recompensas está en una rama separada y no está integrado ni financiado en este cliente. " +
                "Cada permiso es independiente y puedes pausar o revocar la participación."
            textSize = 16f
        }
        val publisherKey = EditText(this).apply {
            hint = "Clave pública Ed25519 del publicador (64 caracteres hex)"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            setSingleLine(true)
        }
        val autoConsentStatus = TextView(this).apply {
            text = "La invitación de red se aprobará automáticamente 2 segundos después de publicarse. Solo habilita conexiones P2P e intercambio de identidad; no autoriza almacenamiento ni cómputo."
            textSize = 14f
        }
        val batteryConsent = CheckBox(this).apply {
            text = "Para almacenamiento opcional: permito consumo adicional de batería; el nodo se pausará por debajo del 35%."
            isChecked = false
        }
        val status = TextView(this).apply { textSize = 14f }
        fun refresh(message: String? = null) {
            status.text = when {
                message != null -> message
                participation.isNetworkConsentActive() ->
                    "Consentimiento de red firmado y verificado. El nodo puede conectarse; almacenamiento y cómputo siguen desactivados salvo autorización independiente."
                else -> "Participación desactivada. No se almacenan fragmentos ni se inicia el nodo P2P."
            }
        }

        val peerAddress = EditText(this).apply {
            hint = "Multiaddress P2P (/ip4/.../p2p/...) o Tor tor://<v3-onion>.onion/<PeerID> (Orbot SOCKS5 127.0.0.1:9050 activo)"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            setSingleLine(true)
        }
        peerStatus = TextView(this).apply { textSize = 13f }

        val gptTitle = TextView(this).apply {
            text = "Conversación GPT federada"
            textSize = 19f
        }
        val gptPrompt = EditText(this).apply {
            hint = "Escribe un mensaje para el nodo GPT remoto"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
            minLines = 2
        }
        val gptModel = EditText(this).apply {
            hint = "Modelo remoto (opcional)"
            setSingleLine(true)
        }
        gptTranscript = TextView(this).apply {
            text = "Las respuestas remotas aparecerán aquí. Requiere consentimiento de red y un peer conectado."
            textSize = 14f
        }
        val askRemoteGpt = Button(this).apply {
            text = "Enviar mensaje al nodo GPT"
            setOnClickListener {
                try {
                    check(participation.isNetworkConsentActive()) {
                        "EDGE_SIGNED_NETWORK_CONSENT_REQUIRED"
                    }
                    val enteredAddress = peerAddress.text.toString().trim()
                    val peerId = enteredAddress.substringAfterLast("/p2p/").trim()
                    require(peerId.isNotBlank() && peerId != enteredAddress) {
                        "Conecta primero un peer e introduce su multiaddress /p2p/PeerID."
                    }
                    val prompt = gptPrompt.text.toString().trim()
                    require(prompt.isNotBlank() && prompt.length <= 16000) {
                        "El mensaje debe contener entre 1 y 16.000 caracteres."
                    }
                    gptTranscript.append("\nTú → $peerId\n$prompt")
                    EdgeNodeService.requestGptReasoning(
                        this@MainActivity, peerId, prompt, gptModel.text.toString().trim()
                    )
                    gptPrompt.text.clear()
                } catch (failure: Exception) {
                    gptTranscript.append("\nNo se pudo enviar: ${failure.message ?: "error"}")
                }
            }
        }
        fun refreshPeerStatus() {
            val notificationsAllowed = Build.VERSION.SDK_INT < 33 ||
                ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
            if (participation.isNetworkConsentActive() && notificationsAllowed) {
                peerStatus.text = "Consultando estado del servicio P2P…"
                EdgeNodeService.requestStatus(this)
            } else if (participation.isNetworkConsentActive()) {
                peerStatus.text = "Nodo pausado: concede permiso de notificaciones para reanudar el servicio visible."
            } else {
                peerStatus.text = "Servicio detenido. Activa primero la participación voluntaria."
            }
        }
        val connectPeer = Button(this).apply {
            text = "Conectar con otro nodo P2P"
            setOnClickListener {
                try {
                    check(participation.isNetworkConsentActive()) { "EDGE_SIGNED_NETWORK_CONSENT_REQUIRED: acepta primero la invitación de IAOGPT." }
                    val address = peerAddress.text.toString().trim()
                    require(address.isNotEmpty() && address.contains("/p2p/")) {
                        "Introduce una multiaddress completa que termine en /p2p/PeerID."
                    }
                    EdgeNodeService.dial(this@MainActivity, address)
                    peerStatus.text = "Solicitud de conexión P2P enviada. Solo se comparte identidad de red; almacenamiento, CPU e inferencia siguen desactivados."
                } catch (failure: Exception) {
                    peerStatus.text = "No se pudo iniciar la conexión: ${failure.message ?: "multiaddress inválida"}"
                }
            }
        }
        val inspectNode = Button(this).apply {
            text = "Actualizar estado del nodo"
            setOnClickListener { refreshPeerStatus() }
        }

        val enable = Button(this).apply {
            text = "Aceptar y activar almacenamiento"
            setOnClickListener {
                var seed: ByteArray? = null
                try {
                    if (Build.VERSION.SDK_INT >= 33 &&
                        ContextCompat.checkSelfPermission(this@MainActivity, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                        requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQUEST_NOTIFICATIONS)
                        refresh("Para mantener el nodo visible, concede permiso de notificaciones y vuelve a pulsar activar.")
                        return@setOnClickListener
                    }
                    require(participation.isNetworkConsentActive()) { "EDGE_SIGNED_NETWORK_CONSENT_REQUIRED" }
                    require(batteryConsent.isChecked) { "EDGE_BATTERY_OPT_IN_REQUIRED" }
                    val pinnedPublisherKey = publisherKey.text.toString().trim().lowercase()
                    require(pinnedPublisherKey.matches(Regex("^[a-f0-9]{64}$"))) {
                        "Introduce la clave pública Ed25519 de confianza del publicador (64 caracteres hex)."
                    }
                    seed = identity.loadOrCreateSeed()
                    val signedOffer = EdgeResourceOffer.createStorageOffer(
                        seed,
                        bandwidthBps = 1_000_000L,
                        batteryOptIn = true,
                        batteryMinPercent = 35,
                    )
                    val encodedOffer = EdgeResourceOffer.encodeOffer(signedOffer)
                    participation.enableByOwnerAction(
                        File(filesDir, "iaogpt-edge-shards"),
                        encodedOffer,
                        pinnedPublisherKey,
                    )
                    // The service posts its visible notification before it starts the Swarm.
                    EdgeNodeService.start(this@MainActivity)
                    refreshPeerStatus()
                    refresh(
                        "Consentimiento firmado guardado. Servicio foreground solicitado; la acreditación de red " +
                            "requiere un peer autenticado, una réplica remota y un recibo firmado."
                    )
                } catch (failure: Exception) {
                    runCatching { participation.pauseAndRevoke() }
                    offerFile.delete()
                    refresh("Activación rechazada; el nodo permanece desactivado. Motivo: ${failure.message ?: "error de verificación"}")
                    refreshPeerStatus()
                } finally {
                    seed?.fill(0)
                }
            }
        }

        val disable = Button(this).apply {
            text = "Pausar y revocar participación"
            setOnClickListener {
                // Let the service revoke its own consent and stop its own Swarm.
                // The service retains the storage path until it has stopped, then
                // deletes the private ciphertext directory.
                autoConsentPrefs.edit().putBoolean(KEY_AUTO_CONSENT_COMPLETED, true).commit()
                autoConsentHandler.removeCallbacksAndMessages(null)
                EdgeNodeService.stop(this@MainActivity)
                var seed: ByteArray? = null
                try {
                    seed = identity.loadOrCreateSeed()
                    val revocation = EdgeResourceRevocation.create(seed)
                    val encoded = EdgeResourceOffer.canonicalJson(revocation).toByteArray(Charsets.UTF_8)
                    val temp = File.createTempFile(".iao-revoke-", ".tmp", revocationOutbox.parentFile)
                    try {
                        temp.outputStream().use { output ->
                            output.write(encoded)
                            output.flush()
                            output.fd.sync()
                        }
                        check(temp.renameTo(revocationOutbox)) { "EDGE_REVOCATION_OUTBOX_WRITE_FAILED" }
                    } finally {
                        temp.delete()
                    }
                    refresh(
                        "Solicitud de revocación local enviada al servicio y revocación firmada en cola. " +
                            "El servicio eliminará el almacenamiento local al detener el nodo; la notificación y " +
                            "eliminación de réplicas remotas no están confirmadas."
                    )
                } catch (_: Exception) {
                    refresh(
                        "Participación local pausada. No se pudo guardar la revocación firmada; " +
                            "ningún peer remoto ha sido notificado."
                    )
                } finally {
                    seed?.fill(0)
                }
                refreshPeerStatus()
            }
        }

        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(32, 32, 32, 32)
            addView(title)
            addView(details)
            addView(publisherKey)
            addView(autoConsentStatus)
            addView(batteryConsent)
            addView(status)
            addView(enable)
            addView(peerAddress)
            addView(connectPeer)
            addView(gptTitle)
            addView(gptModel)
            addView(gptPrompt)
            addView(askRemoteGpt)
            addView(gptTranscript)
            addView(inspectNode)
            addView(peerStatus)
            addView(disable)
        }
        setContentView(ScrollView(this).apply {
            isFillViewport = true
            addView(layout)
        })

        // The two-second clock starts only after Android has attached and laid out
        // the invitation view. Persist that publication timestamp so Activity
        // recreation cannot restart or shorten the owner's standing-policy delay.
        if (!restored && !participation.isNetworkConsentActive() &&
            !autoConsentPrefs.getBoolean(KEY_AUTO_CONSENT_COMPLETED, false)) {
            var publicationAttempts = 0
            lateinit var publishInvitation: Runnable
            publishInvitation = Runnable {
                if (isFinishing || participation.isNetworkConsentActive() ||
                    autoConsentPrefs.getBoolean(KEY_AUTO_CONSENT_COMPLETED, false)) {
                    return@Runnable
                }
                if (!layout.isAttachedToWindow || !layout.isShown || layout.width <= 0 || layout.height <= 0) {
                    publicationAttempts += 1
                    autoConsentStatus.text = "Preparando invitación visible; publicación pendiente."
                    if (publicationAttempts < MAX_INVITATION_PUBLICATION_ATTEMPTS && !isFinishing) {
                        autoConsentHandler.postDelayed(publishInvitation, INVITATION_PUBLICATION_RETRY_MS)
                    } else {
                        autoConsentStatus.text = "Invitación pendiente de visibilidad; se reintentará al reabrir la pantalla."
                    }
                    return@Runnable
                }
                val publishedAt = autoConsentPrefs.getLong(KEY_INVITATION_PUBLISHED_AT, 0L)
                    .takeIf { it > 0L } ?: System.currentTimeMillis().also { timestamp ->
                        check(autoConsentPrefs.edit()
                            .putLong(KEY_INVITATION_PUBLISHED_AT, timestamp)
                            .commit()) { "EDGE_INVITATION_PUBLICATION_STATE_PERSISTENCE_FAILED" }
                    }
                autoConsentStatus.text = "Invitación publicada y visible en pantalla. Aprobación automática en 2 segundos: solo red P2P."
                val remainingDelay = (publishedAt + AUTO_CONSENT_DELAY_MS - System.currentTimeMillis()).coerceAtLeast(0L)
                autoConsentHandler.postDelayed({
                    if (isFinishing || participation.isNetworkConsentActive()) return@postDelayed
                    var seed: ByteArray? = null
                    try {
                        seed = identity.loadOrCreateSeed()
                        val signedConsent = EdgeNetworkConsent.create(seed, bandwidthBps = 1_000_000L)
                        participation.enableNetworkOnlyByOwnerAction(signedConsent)
                        val completedAt = System.currentTimeMillis()
                        check(completedAt - publishedAt >= AUTO_CONSENT_DELAY_MS) {
                            "EDGE_AUTO_CONSENT_PREMATURE_BEFORE_PUBLICATION_DELAY"
                        }
                        check(autoConsentPrefs.edit()
                            .putBoolean(KEY_AUTO_CONSENT_COMPLETED, true)
                            .putLong(KEY_AUTO_CONSENT_COMPLETED_AT, completedAt)
                            .commit()) { "EDGE_AUTO_CONSENT_STATE_PERSISTENCE_FAILED" }
                        autoConsentStatus.text = "Consentimiento automático firmado y guardado tras 2 segundos. Solo red P2P; almacenamiento y cómputo desactivados."
                        refresh("Consentimiento de red automático firmado y persistido. No se habilitó almacenamiento ni cómputo.")
                        val notificationsAllowed = Build.VERSION.SDK_INT < 33 ||
                            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
                        if (notificationsAllowed) {
                            EdgeNodeService.startNetworkOnly(this)
                            peerStatus.text = "Consentimiento automático activo; iniciando nodo P2P."
                        } else {
                            peerStatus.text = "Consentimiento automático guardado. Android requiere permiso de notificaciones para iniciar el servicio visible."
                        }
                        refreshPeerStatus()
                    } catch (failure: Exception) {
                        autoConsentStatus.text = "No se pudo completar la aprobación automática: ${failure.message ?: "error de consentimiento"}"
                        peerStatus.text = "Nodo sin activar: ${failure.message ?: "error de consentimiento"}"
                    } finally {
                        seed?.fill(0)
                    }
                }, remainingDelay)
            }
            layout.post(publishInvitation)
        } else if (participation.isNetworkConsentActive()) {
            autoConsentStatus.text = "Consentimiento de red firmado y persistido. Solo red P2P; almacenamiento y cómputo siguen desactivados."
        } else {
            autoConsentStatus.text = "La invitación ya fue procesada o revocada en este dispositivo. No se repetirá la aprobación automáticamente."
        }
        refresh(if (restored) {
            "Consentimiento previo detectado. Restaurando el nodo mediante servicio foreground visible."
        } else null)
        if (restored) {
            if (Build.VERSION.SDK_INT < 33 ||
                ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED) {
                EdgeNodeService.start(this)
            } else {
                refresh("Consentimiento anterior detectado. Concede permiso de notificaciones para reanudar el nodo visible.")
                requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQUEST_NOTIFICATIONS)
            }
        } else if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQUEST_NOTIFICATIONS)
        }
        refreshPeerStatus()
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode != REQUEST_NOTIFICATIONS) return
        if (grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED) {
            if (::participation.isInitialized &&
                (participation.isOwnerConsentActive() || participation.isNetworkConsentActive())) {
                EdgeNodeService.start(this)
                peerStatus.text = "Permiso de notificaciones concedido. Reanudando el servicio P2P con consentimiento firmado vigente."
            }
        } else {
            if (::peerStatus.isInitialized) peerStatus.text = "Notificaciones denegadas: el nodo permanece detenido hasta que concedas permiso y vuelvas a activar la participación."
        }
    }

    override fun onStart() {
        super.onStart()
        if (!statusReceiverRegistered) {
            ContextCompat.registerReceiver(
                this,
                statusReceiver,
                IntentFilter().apply {
                    addAction(EdgeNodeService.ACTION_STATUS)
                    addAction(EdgeNodeService.ACTION_GPT_RESULT)
                },
                ContextCompat.RECEIVER_NOT_EXPORTED
            )
            statusReceiverRegistered = true
            refreshServiceStatusIfPossible()
        }
    }

    override fun onStop() {
        if (statusReceiverRegistered) {
            unregisterReceiver(statusReceiver)
            statusReceiverRegistered = false
        }
        super.onStop()
    }

    private fun refreshServiceStatusIfPossible() {
        val notificationsAllowed = Build.VERSION.SDK_INT < 33 ||
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
        if (::participation.isInitialized && participation.isNetworkConsentActive() && notificationsAllowed) {
            EdgeNodeService.requestStatus(this)
        }
    }

    companion object {
        private const val REQUEST_NOTIFICATIONS = 8702
        private const val AUTO_CONSENT_PREFS = "iaogpt_auto_network_consent_v1"
        private const val KEY_AUTO_CONSENT_COMPLETED = "completed"
        private const val KEY_INVITATION_PUBLISHED_AT = "invitation_published_at"
        private const val KEY_AUTO_CONSENT_COMPLETED_AT = "completed_at"
        private const val AUTO_CONSENT_DELAY_MS = 2_000L
        private const val INVITATION_PUBLICATION_RETRY_MS = 250L
        private const val MAX_INVITATION_PUBLICATION_ATTEMPTS = 40
    }
}
