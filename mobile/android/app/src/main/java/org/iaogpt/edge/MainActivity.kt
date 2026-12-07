package org.iaogpt.edge

import android.app.Activity
import android.os.Bundle
import android.view.Gravity
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import java.io.File

class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val consent = EdgeConsentStore(this)
        val offerFile = File(filesDir, "iaogpt-edge-resource-offer.json")
        val revocationOutbox = File(noBackupFilesDir, "iaogpt-edge-revocation-outbox.json")
        val title = TextView(this).apply {
            text = "IAOGPT — actualización ligera del nodo"
            textSize = 22f
        }
        val details = TextView(this).apply {
            text = "IAOGPT solicita habilitar su módulo de almacenamiento descentralizado. " +
                "Tras activarlo una vez, este dispositivo podrá conservar automáticamente " +
                "fragmentos cifrados de IAOGPT, con un máximo total de 0,5 MB (500.000 bytes). " +
                "Los fragmentos son opacos, no se ejecutan y no permiten acceder a tus archivos personales. " +
                "Este módulo no utiliza CPU para procesar IA. La instalación y las actualizaciones " +
                "de la aplicación se realizan mediante los mecanismos oficiales de esta plataforma."
            textSize = 16f
        }
        val status = TextView(this).apply { textSize = 14f }
        fun refresh() {
            status.text = if (consent.enabled()) {
                "Consentimiento local activado. Cuota máxima: 500.000 bytes. " +
                    "El transporte P2P nativo todavía no está disponible en esta compilación; " +
                    "este dispositivo aún no está conectado a la federación."
            } else {
                "Participación desactivada. No se almacena ningún fragmento ni se inicia participación de red."
            }
        }
        val enable = Button(this).apply {
            text = "Activar almacenamiento IAOGPT"
            setOnClickListener {
                try {
                    val seed = EdgeIdentityStore(this@MainActivity).loadOrCreateSeed()
                    val offer = EdgeResourceOffer.createStorageOffer(seed)
                    offerFile.writeBytes(EdgeResourceOffer.encodeOffer(offer))
                    consent.setEnabled(true)
                    EdgeNodeScheduler.update(this@MainActivity, true)
                    refresh()
                    status.text = status.text.toString() + " Oferta Ed25519 creada y almacenada localmente; todavía no enviada a ningún nodo."
                } catch (_: Exception) {
                    consent.setEnabled(false)
                    offerFile.delete()
                    EdgeNodeScheduler.update(this@MainActivity, false)
                    status.text = "No se pudo crear la identidad criptográfica. La participación permanece desactivada."
                }
            }
        }
        val disable = Button(this).apply {
            text = "Pausar y revocar participación"
            setOnClickListener {
                consent.setEnabled(false)
                EdgeNodeScheduler.update(this@MainActivity, false)
                offerFile.delete()
                try {
                    val seed = EdgeIdentityStore(this@MainActivity).loadOrCreateSeed()
                    val revocation = EdgeResourceRevocation.create(seed)
                    val temp = File.createTempFile(".iao-revoke-", ".tmp", revocationOutbox.parentFile)
                    try {
                        val encoded = EdgeResourceOffer.canonicalJson(revocation).toByteArray(Charsets.UTF_8)
                        temp.outputStream().use { output ->
                            output.write(encoded)
                            output.fd.sync()
                        }
                        check(temp.renameTo(revocationOutbox)) { "EDGE_REVOCATION_OUTBOX_WRITE_FAILED" }
                    } finally {
                        temp.delete()
                    }
                    refresh()
                    status.text = status.text.toString() +
                        " Revocación firmada guardada en cola local; se enviará cuando exista transporte P2P. La revocación remota aún no está confirmada."
                } catch (_: Exception) {
                    refresh()
                    status.text = status.text.toString() +
                        " No se pudo guardar la revocación firmada; la pausa local sí está aplicada, pero ningún peer remoto ha sido notificado."
                }
            }
        }
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(32, 32, 32, 32)
            addView(title)
            addView(details)
            addView(status)
            addView(enable)
            addView(disable)
        }
        setContentView(layout)
        refresh()
    }
}
