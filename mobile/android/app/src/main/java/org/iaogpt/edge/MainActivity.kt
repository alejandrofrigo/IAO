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
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import androidx.core.content.ContextCompat
import java.io.File

class MainActivity : Activity() {
    private lateinit var participation: EdgeParticipationController
    private lateinit var identity: EdgeIdentityStore
    private lateinit var transport: RustEdgeP2PTransport
    private lateinit var peerStatus: TextView
    private var statusReceiverRegistered = false

    private val statusReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action != EdgeNodeService.ACTION_STATUS) return
            val error = intent.getStringExtra(EdgeNodeService.EXTRA_ERROR)
            val message = intent.getStringExtra(EdgeNodeService.EXTRA_MESSAGE)
            val peerId = intent.getStringExtra(EdgeNodeService.EXTRA_PEER_ID)
            val listen = intent.getStringExtra(EdgeNodeService.EXTRA_LISTEN_ADDRESS)
            val connections = intent.getIntExtra(EdgeNodeService.EXTRA_CONNECTIONS, 0)
            val remotePeers = intent.getStringArrayListExtra(EdgeNodeService.EXTRA_CONNECTED_PEERS).orEmpty()
            val evidence = intent.getStringArrayListExtra(EdgeNodeService.EXTRA_EVIDENCE)
            if (evidence != null) {
                if (evidence.isEmpty()) {
                    peerStatus.text = "Todavía no hay evidencia firmada: se requiere completar un handshake autenticado y, para acreditar hole punching, recibir el evento DCUtR."
                } else {
                    val share = Intent(Intent.ACTION_SEND).apply {
                        type = "text/plain"
                        putExtra(Intent.EXTRA_SUBJECT, "IAOGPT Genesis Mesh — evidencia firmada")
                        putExtra(Intent.EXTRA_TEXT, evidence.joinToString("\n\n"))
                    }
                    startActivity(Intent.createChooser(share, "Compartir evidencia firmada de Genesis Solo"))
                }
                return
            }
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
        val restored = participation.isOwnerConsentActive()

        val offerFile = File(filesDir, "iaogpt-edge-resource-offer.json")
        val revocationOutbox = File(noBackupFilesDir, "iaogpt-edge-revocation-outbox.json")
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
        // A publisher trust key belongs only to the separate optional storage flow.
        // Never show it during network-only onboarding: this device generates its own
        // Ed25519 identity locally and signs its own network consent.
        val storageOptIn = CheckBox(this).apply {
            text = "Quiero habilitar almacenamiento opcional (requiere permisos y verificación adicionales)."
            isChecked = false
        }
        val publisherKey = EditText(this).apply {
            hint = "Clave pública Ed25519 del publicador de almacenamiento de confianza (64 caracteres hex)"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            setSingleLine(true)
            visibility = View.GONE
        }
        val networkConsent = CheckBox(this).apply {
            text = "Autorizo conexiones P2P e intercambio de identidad por Internet (1 Mbps declarado; limitación técnica efectiva aún no acreditada; sin almacenamiento, cómputo ni inferencia)."
            isChecked = false
        }
        val batteryConsent = CheckBox(this).apply {
            text = "Para almacenamiento opcional: permito consumo adicional de batería; el nodo se pausará por debajo del 35%."
            isChecked = false
            visibility = View.GONE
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
        val acceptNetwork = Button(this).apply {
            text = "Aceptar invitación de IAOGPT y activar P2P"
            setOnClickListener {
                var seed: ByteArray? = null
                try {
                    check(networkConsent.isChecked) { "EDGE_NETWORK_OPT_IN_REQUIRED: marca la autorización de red." }
                    if (Build.VERSION.SDK_INT >= 33 &&
                        ContextCompat.checkSelfPermission(this@MainActivity, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                        requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQUEST_NOTIFICATIONS)
                        refresh("Concede notificaciones para activar el nodo visible y vuelve a aceptar la invitación.")
                        return@setOnClickListener
                    }
                    // This identity is generated on-device; no publisher trust key is used in network-only mode.
                    seed = identity.loadOrCreateSeed()
                    val signedConsent = EdgeNetworkConsent.create(seed, bandwidthBps = 1_000_000L)
                    participation.enableNetworkOnlyByOwnerAction(signedConsent)
                    EdgeNodeService.startNetworkOnly(this@MainActivity)
                    refresh("Aceptación explícita firmada y guardada. IAOGPT activa el nodo P2P en modo solo red; no se almacena nada y no se habilita CPU ni inferencia.")
                    peerStatus.text = "Nodo de red iniciado; introduce una dirección de otro peer para completar el intercambio autenticado."
                } catch (failure: Exception) {
                    refresh("No se pudo aceptar la invitación: ${failure.message ?: "error de consentimiento"}")
                } finally {
                    seed?.fill(0)
                }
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
                    EdgeNodeService.bootstrap(this@MainActivity, address)
                    peerStatus.text = "Bootstrap P2P/DHT solicitado. Se guardará la dirección pública y se intentará incorporarse a Kademlia; esto aún no confirma una conexión autenticada."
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
            text = "Aceptar almacenamiento opcional"
            isEnabled = false
            setOnClickListener {
                var seed: ByteArray? = null
                try {
                    if (Build.VERSION.SDK_INT >= 33 &&
                        ContextCompat.checkSelfPermission(this@MainActivity, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                        requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQUEST_NOTIFICATIONS)
                        refresh("Para mantener el nodo visible, concede permiso de notificaciones y vuelve a pulsar activar.")
                        return@setOnClickListener
                    }
                    require(networkConsent.isChecked) { "EDGE_NETWORK_OPT_IN_REQUIRED" }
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
                    error("EDGE_STORAGE_NOT_IMPLEMENTED: el almacenamiento opcional no está disponible en esta versión; el modo solo red sigue siendo el único flujo operativo.")
                    // The service posts its visible notification before it starts the Swarm.
                    EdgeNodeService.start(this@MainActivity)
                    refreshPeerStatus()
                    refresh(
                        "Consentimiento firmado guardado. Servicio foreground solicitado; la acreditación de red " +
                            "requiere un peer autenticado, una réplica remota y un recibo firmado."
                    )
                } catch (failure: Exception) {
                    runCatching { participation.revoke() }
                    offerFile.delete()
                    refresh("Activación rechazada; el nodo permanece desactivado. Motivo: ${failure.message ?: "error de verificación"}")
                    refreshPeerStatus()
                } finally {
                    seed?.fill(0)
                }
            }
        }

        storageOptIn.setOnCheckedChangeListener { _, enabled ->
            publisherKey.visibility = if (enabled) View.VISIBLE else View.GONE
            batteryConsent.visibility = if (enabled) View.VISIBLE else View.GONE
            enable.isEnabled = enabled
            if (!enabled) {
                publisherKey.text.clear()
                batteryConsent.isChecked = false
                status.text = "Modo solo red: no se requiere clave pública de un publicador. Almacenamiento y cómputo permanecen desactivados."
            } else {
                status.text = "Almacenamiento opcional seleccionado. La clave solicitada corresponde al publicador de confianza, no a la identidad de este teléfono."
            }
        }

        val exportEvidence = Button(this).apply {
            text = "Exportar evidencia firmada de Genesis Solo"
            setOnClickListener {
                EdgeNodeService.exportEvidence(this@MainActivity)
            }
        }

        val disable = Button(this).apply {
            text = "Pausar y revocar participación"
            setOnClickListener {
                // Let the service revoke its own consent and stop its own Swarm.
                // The service retains the storage path until it has stopped, then
                // deletes the private ciphertext directory.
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
            addView(storageOptIn)
            addView(publisherKey)
            addView(networkConsent)
            addView(acceptNetwork)
            addView(batteryConsent)
            addView(status)
            addView(enable)
            addView(peerAddress)
            addView(connectPeer)
            addView(inspectNode)
            addView(exportEvidence)
            addView(peerStatus)
            addView(disable)
        }
        setContentView(layout)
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
            if (::participation.isInitialized && participation.isOwnerConsentActive()) {
                EdgeNodeService.start(this)
                peerStatus.text = "Permiso de notificaciones concedido. Reanudando el servicio P2P con consentimiento previo."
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
                IntentFilter(EdgeNodeService.ACTION_STATUS),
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
    }
}
