package org.iaogpt.edge

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Uses the user's existing Orbot installation as a replaceable Tor client.
 * IAOGPT never silently installs a VPN app or changes Android VPN settings.
 */
object TorClientController {
    private const val ORBOT_PACKAGE = "org.torproject.android"
    private const val ACTION_START = "org.torproject.android.intent.action.START"
    private const val EXTRA_PACKAGE_NAME = "org.torproject.android.intent.extra.PACKAGE_NAME"
    const val SOCKS_HOST = "127.0.0.1"
    const val SOCKS_PORT = 9050

    fun isInstalled(context: Context): Boolean = try {
        if (Build.VERSION.SDK_INT >= 33) {
            context.packageManager.getPackageInfo(
                ORBOT_PACKAGE, PackageManager.PackageInfoFlags.of(0)
            )
        } else {
            @Suppress("DEPRECATION")
            context.packageManager.getPackageInfo(ORBOT_PACKAGE, 0)
        }
        true
    } catch (_: PackageManager.NameNotFoundException) {
        false
    } catch (_: RuntimeException) {
        false
    }

    /** Ask Orbot to start Tor; Orbot may require its own owner-visible setup. */
    fun requestStart(context: Context): Boolean {
        if (!isInstalled(context)) return false
        return try {
            val intent = Intent(ACTION_START)
                .setPackage(ORBOT_PACKAGE)
                .putExtra(EXTRA_PACKAGE_NAME, context.packageName)
            context.sendBroadcast(intent)
            true
        } catch (_: RuntimeException) {
            false
        }
    }

    /** A TCP connect proves only that the local SOCKS listener accepts sockets. */
    fun isSocksReady(): Boolean = try {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(SOCKS_HOST, SOCKS_PORT), 500)
            true
        }
    } catch (_: Exception) {
        false
    }
}
