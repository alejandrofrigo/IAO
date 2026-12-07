package org.iaogpt.edge

import android.app.Activity
import android.os.Bundle
import android.view.Gravity
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val consent = EdgeConsentStore(this)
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
                "Participación activada en este dispositivo. Cuota máxima: 500.000 bytes. " +
                    "El transporte P2P nativo todavía no está disponible en esta compilación."
            } else {
                "Participación desactivada. No se almacena ningún fragmento ni se inicia participación de red."
            }
        }
        val enable = Button(this).apply {
            text = "Activar almacenamiento IAOGPT"
            setOnClickListener {
                consent.setEnabled(true)
                EdgeNodeScheduler.update(this@MainActivity, true)
                refresh()
            }
        }
        val disable = Button(this).apply {
            text = "Pausar y revocar participación"
            setOnClickListener {
                consent.setEnabled(false)
                EdgeNodeScheduler.update(this@MainActivity, false)
                refresh()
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
