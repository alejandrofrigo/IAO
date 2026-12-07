package org.iaogpt.edge

import android.app.Activity
import android.os.Bundle
import android.text.InputType
import android.view.Gravity
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import java.io.File

class MainActivity : Activity() {
    private lateinit var participation: EdgeParticipationController
    private lateinit var identity: EdgeIdentityStore
    private lateinit var transport: RustEdgeP2PTransport

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        identity = EdgeIdentityStore(this)
        transport = RustEdgeP2PTransport(identity)
        participation = EdgeParticipationController(this, transport)

        // Restore only an earlier, synchronously persisted owner decision.
        // Invalid or missing state fails closed inside the controller.
        val restored = participation.resumePreviouslyConsentedNode()

        val offerFile = File(filesDir, "iaogpt-edge-resource-offer.json")
        val revocationOutbox = File(noBackupFilesDir, "iaogpt-edge-revocation-outbox.json")
        val title = TextView(this).apply {
            text = "IAOGPT — nodo móvil descentralizado"
            textSize = 22f
        }
        val details = TextView(this).apply {
            text = "Participación voluntaria de almacenamiento. Este teléfono solo conserva fragmentos cifrados opacos, " +
                "hasta 500.000 bytes en total. No ejecuta fragmentos, no procesa IA y no accede a archivos personales. " +
                "El uso de CPU y memoria para cómputo permanece desactivado. La activación requiere una oferta firmada " +
                "por este dispositivo y una clave pública Ed25519 del publicador fijada expresamente por el propietario."
            textSize = 16f
        }
        val publisherKey = EditText(this).apply {
            hint = "Clave pública Ed25519 del publicador (64 caracteres hex)"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            setSingleLine(true)
        }
        val status = TextView(this).apply { textSize = 14f }
        val peerAddress = EditText(this).apply {
            hint = "Multiaddress completo del peer remoto (/ip4/.../tcp/.../p2p/...)"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            setSingleLine(true)
        }
        val peerStatus = TextView(this).apply { textSize = 13f }
        fun refreshPeerStatus() {
            val current = transport.status()
            peerStatus.text = if (current == null) {
                "Swarm detenido. Activa primero la participación voluntaria."
            } else {
                "PeerID local: ${current.peerId}\nDirección de escucha: ${current.listenAddress}\n" +
                    "Conexiones autenticadas: ${current.activeConnections}"
            }
        }
        val connectPeer = Button(this).apply {
            text = "Conectar con peer"
            setOnClickListener {
                try {
                    check(participation.isOwnerConsentActive()) { "EDGE_OWNER_CONSENT_REQUIRED" }
                    val address = peerAddress.text.toString().trim()
                    require(address.isNotEmpty() && address.contains("/p2p/")) {
                        "Introduce una multiaddress completa que termine en /p2p/PeerID."
                    }
                    transport.bootstrapPeer(address)
                    refreshPeerStatus()
                    refresh("Solicitud de conexión enviada al Swarm. Solo se considerará peer conectado " +
                        "cuando el runtime informe una conexión autenticada con su PeerID.")
                } catch (failure: Exception) {
                    refresh("No se pudo iniciar la conexión: ${failure.message ?: "multiaddress inválida"}")
                }
            }
        }
        val inspectNode = Button(this).apply {
            text = "Actualizar estado del nodo"
            setOnClickListener { refreshPeerStatus() }
        }
        fun refresh(message: String? = null) {
            status.text = when {
                message != null -> message
                participation.isOwnerConsentActive() ->
                    "Consentimiento local verificado y nodo Rust activo. La conexión federada y la réplica remota " +
                        "aún requieren un peer autenticado y un recibo firmado; este estado no cuenta como teléfono acreditado."
                else ->
                    "Participación desactivada. No se almacenan fragmentos ni se inicia el nodo P2P."
            }
        }

        val enable = Button(this).apply {
            text = "Aceptar y activar almacenamiento"
            setOnClickListener {
                var seed: ByteArray? = null
                try {
                    val pinnedPublisherKey = publisherKey.text.toString().trim().lowercase()
                    require(pinnedPublisherKey.matches(Regex("^[a-f0-9]{64}$"))) {
                        "Introduce la clave pública Ed25519 de confianza del publicador (64 caracteres hex)."
                    }

                    seed = identity.loadOrCreateSeed()
                    val signedOffer = EdgeResourceOffer.createStorageOffer(seed)
                    val encodedOffer = EdgeResourceOffer.encodeOffer(signedOffer)
                    val verifiedOffer = EdgeAdmissionOfferVerifier.verifyStorageOffer(encodedOffer)

                    // Preserve the signed owner offer atomically before starting the native host.
                    val temp = File.createTempFile(".iao-offer-", ".tmp", offerFile.parentFile)
                    try {
                        temp.outputStream().use { output ->
                            output.write(encodedOffer)
                            output.flush()
                            output.fd.sync()
                        }
                        check(temp.renameTo(offerFile)) { "EDGE_OFFER_ATOMIC_WRITE_FAILED" }
                    } finally {
                        temp.delete()
                    }

                    participation.enableByOwnerAction(
                        File(filesDir, "iaogpt-edge-shards"),
                        verifiedOffer.storageBytes,
                        pinnedPublisherKey,
                    )
                    refresh(
                        "Oferta Ed25519 del propietario verificada. Consentimiento guardado y Swarm Rust iniciado. " +
                            "Todavía no hay acreditación de red: se requiere conexión autenticada, almacenamiento remoto, " +
                            "recibo firmado y descarga verificada."
                    )
                } catch (failure: Exception) {
                    runCatching { participation.pauseAndRevoke() }
                    offerFile.delete()
                    refresh("Activación rechazada; el nodo permanece desactivado. Motivo: ${failure.message ?: "error de verificación"}")
                } finally {
                    seed?.fill(0)
                }
            }
        }

        val disable = Button(this).apply {
            text = "Pausar y revocar participación"
            setOnClickListener {
                // Local revocation is applied before attempting to queue its signed notice.
                participation.pauseAndRevoke()
                offerFile.delete()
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
                        "Participación local pausada y revocación firmada en cola. " +
                            "La notificación remota y la eliminación de réplicas remotas no están confirmadas."
                    )
                } catch (_: Exception) {
                    refresh(
                        "Participación local pausada. No se pudo guardar la revocación firmada; " +
                            "ningún peer remoto ha sido notificado."
                    )
                } finally {
                    seed?.fill(0)
                }
            }
        }

        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(32, 32, 32, 32)
            addView(title)
            addView(details)
            addView(publisherKey)
            addView(status)
            addView(enable)
            addView(peerAddress)
            addView(connectPeer)
            addView(inspectNode)
            addView(peerStatus)
            addView(disable)
        }
        setContentView(layout)
        refreshPeerStatus()
        refresh(if (restored) {
            "Consentimiento previo restaurado. El Swarm Rust se ha reiniciado localmente; no se presume conexión con peers."
        } else null)
    }
}
