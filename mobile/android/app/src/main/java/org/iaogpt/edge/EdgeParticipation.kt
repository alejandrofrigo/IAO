package org.iaogpt.edge

import android.content.Context
import android.util.Base64

class EdgeParticipationController(context: Context, private val transport: RustEdgeP2PTransport) {
    private val prefs = context.getSharedPreferences("iaogpt-owner-consent-v1", Context.MODE_PRIVATE)
    fun isOwnerConsentActive(): Boolean = isNetworkConsentActive()
    fun isNetworkConsentActive(): Boolean = prefs.getBoolean("network_opt_in", false) && prefs.getLong("expires_at", 0L) > System.currentTimeMillis()/1000
    fun enableNetworkOnlyByOwnerAction(signedConsent: ByteArray) {
        require(signedConsent.isNotEmpty() && signedConsent.size <= 8192) { "EDGE_NETWORK_CONSENT_INVALID" }
        val json = org.json.JSONObject(String(signedConsent, Charsets.UTF_8))
        require(json.optBoolean("network_opt_in") && !json.optBoolean("storage_opt_in") && !json.optBoolean("compute_opt_in") && !json.optBoolean("remote_code_execution") && !json.optBoolean("private_data_access")) { "EDGE_NETWORK_CONSENT_SCOPE_INVALID" }
        require(json.optString("signature").matches(Regex("^[a-f0-9]{128}$"))) { "EDGE_NETWORK_CONSENT_SIGNATURE_MISSING" }
        prefs.edit().putBoolean("network_opt_in", true).putLong("expires_at", json.getLong("expires_at")).putString("signed_consent", Base64.encodeToString(signedConsent, Base64.NO_WRAP)).commit()
    }
    fun revoke() { prefs.edit().clear().commit(); transport.stop() }
}
