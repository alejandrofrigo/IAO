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
        val rewards = RewardLedger(this)
        val title = TextView(this).apply { text = "IAOGPT — nodo Android y recompensas"; textSize = 22f }
        val offerTitle = TextView(this).apply { text = "Tu participación puede obtener beneficios"; textSize = 18f }
        val details = TextView(this).apply {
            text = "Al participar voluntariamente, puedes optar a la insignia de miembro fundador y a créditos de servicios IAOGPT cuando exista un programa financiado y el almacenamiento sea verificado. " +
                "Los créditos no tienen valor monetario ni se pueden canjear en esta versión. No prometemos ingresos ni recompensas todavía disponibles. " +
                "IAOGPT solicita únicamente almacenamiento de fragmentos cifrados, con un máximo total de 500.000 bytes (0,5 MB). Los fragmentos no se ejecutan y no permiten acceder a tus archivos personales. No se utiliza CPU para procesar IA."
            textSize = 15f
        }
        val wallet = TextView(this).apply { textSize = 16f }
        val status = TextView(this).apply { textSize = 14f }
        fun refresh() {
            val credits = rewards.totalVerifiedCredits(null)
            val badge = if (consent.enabled()) "participación activada (provisional)" else "sin activar"
            wallet.text = "Cartera IAOGPT\\nCréditos verificados: $credits\\nInsignia: $badge\\nCanjes: todavía no disponibles"
            status.text = if (consent.enabled()) {
                "Consentimiento local activado. Cuota máxima: 500.000 bytes. La oferta Ed25519 se guarda localmente. El transporte P2P y el emisor de recompensas aún no están conectados; no se han acreditado créditos."
            } else {
                "Participación desactivada. No se almacena ningún fragmento ni se inicia participación de red."
            }
        }
        val enable = Button(this).apply {
            text = "Aceptar y activar almacenamiento"
            setOnClickListener {
                try {
                    val seed = EdgeIdentityStore(this@MainActivity).loadOrCreateSeed()
                    val offer = EdgeResourceOffer.createStorageOffer(seed)
                    offerFile.writeBytes(EdgeResourceOffer.encodeOffer(offer))
                    consent.setEnabled(true)
                    EdgeNodeScheduler.update(this@MainActivity, true)
                    refresh()
                    status.text = status.text.toString() + " Oferta firmada guardada en el dispositivo; aún no enviada a la red."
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
                val deletedShards = try {
                    EdgeShardVault(this@MainActivity).clearAll()
                } catch (_: Exception) {
                    -1
                }
                val shardDeletionStatus = if (deletedShards >= 0) {
                    "$deletedShards"
                } else {
                    "fallida; requiere revisión local"
                }
                try {
                    val seed = EdgeIdentityStore(this@MainActivity).loadOrCreateSeed()
                    val revocation = EdgeResourceRevocation.create(seed)
                    val temp = File.createTempFile(".iao-revoke-", ".tmp", revocationOutbox.parentFile)
                    try {
                        val encoded = EdgeResourceOffer.canonicalJson(revocation).toByteArray(Charsets.UTF_8)
                        temp.outputStream().use { output -> output.write(encoded); output.fd.sync() }
                        check(temp.renameTo(revocationOutbox)) { "EDGE_REVOCATION_OUTBOX_WRITE_FAILED" }
                    } finally { temp.delete() }
                    refresh()
                    status.text = status.text.toString() + " Revocación firmada guardada en cola local; se enviará cuando exista transporte P2P. La revocación remota aún no está confirmada. Limpieza de fragmentos locales: $shardDeletionStatus."
                } catch (_: Exception) {
                    refresh()
                    status.text = status.text.toString() + " No se pudo guardar la revocación firmada; la pausa local sí está aplicada, pero ningún peer remoto ha sido notificado. Fragmentos locales eliminados: $deletedShards."
                }
            }
        }
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(32, 32, 32, 32)
            addView(title); addView(offerTitle); addView(details); addView(wallet); addView(status); addView(enable); addView(disable)
        }
        setContentView(layout)
        refresh()
    }
}