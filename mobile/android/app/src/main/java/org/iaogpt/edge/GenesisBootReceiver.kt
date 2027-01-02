package org.iaogpt.edge

import android.Manifest
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.content.ContextCompat

/**
 * Restarts Genesis Solo only when the owner previously granted a still-valid
 * network-only consent. Storage, compute and inference are never enabled here.
 */
class GenesisBootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED &&
            action != Intent.ACTION_MY_PACKAGE_REPLACED) return

        val identity = EdgeIdentityStore(context.applicationContext)
        // Boot may continue only an auto-renewal choice already persisted by the owner.
        // Legacy consent is upgraded only during an owner-visible app launch, never here.
        EdgeParticipationController.renewNetworkConsentIfNeeded(context.applicationContext, identity)

        val consent = context.getSharedPreferences(
            "iaogpt-owner-consent-v1",
            Context.MODE_PRIVATE
        )
        val optedIn = consent.getBoolean("network_opt_in", false)
        val expiresAt = consent.getLong("expires_at", 0L)
        if (!optedIn || expiresAt <= System.currentTimeMillis() / 1000L) return

        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS
            ) != PackageManager.PERMISSION_GRANTED) return

        try {
            EdgeNodeService.startNetworkOnly(context.applicationContext)
        } catch (_: SecurityException) {
            // Android policy or owner settings may prevent background restart.
            // The next visible app launch retries without changing consent.
        } catch (_: IllegalStateException) {
            // The OS may temporarily disallow a background start.
        }
    }
}
