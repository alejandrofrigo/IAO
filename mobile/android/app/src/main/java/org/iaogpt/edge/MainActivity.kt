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
            text = "IAOGPT Edge node"
            textSize = 24f
        }
        val details = TextView(this).apply {
            text = "Storage-only participation. This device stores opaque encrypted fragments. " +
                "It does not execute received content or access personal files."
            textSize = 16f
        }
        val status = TextView(this).apply {
            textSize = 14f
        }
        fun refresh() {
            status.text = if (consent.enabled()) {
                "Consent: enabled locally. Live P2P transport is not yet available in this Android build."
            } else {
                "Consent: disabled. No storage or network participation."
            }
        }
        val enable = Button(this).apply {
            text = "Enable voluntary storage participation"
            setOnClickListener {
                consent.setEnabled(true)
                EdgeNodeScheduler.update(this@MainActivity, true)
                refresh()
            }
        }
        val disable = Button(this).apply {
            text = "Pause and revoke participation"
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
