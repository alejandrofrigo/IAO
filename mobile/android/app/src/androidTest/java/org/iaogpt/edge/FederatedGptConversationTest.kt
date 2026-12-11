package org.iaogpt.edge

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.BySelector
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.TimeUnit

@RunWith(AndroidJUnit4::class)
class FederatedGptConversationTest {
    @Test
    fun explicitSignedNetworkConsentPersistsAndRendersVerifiedReply() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val arguments = InstrumentationRegistry.getArguments()
        val multiaddress = arguments.getString("provider_multiaddr")
            ?: error("ANDROID_GPT_PROVIDER_MULTIADDR_REQUIRED")
        val peerId = multiaddress.substringAfterLast("/p2p/")
        require(peerId.isNotBlank() && peerId != multiaddress) { "ANDROID_GPT_PROVIDER_PEER_ID_MISSING" }

        val device = UiDevice.getInstance(instrumentation)
        fun scrollToAny(selectors: List<BySelector>, failureMessage: String) {
            var attempts = 0
            while (selectors.none { device.findObject(it) != null } && attempts < 12) {
                device.swipe(
                    device.displayWidth / 2,
                    device.displayHeight * 3 / 4,
                    device.displayWidth / 2,
                    device.displayHeight / 4,
                    30,
                )
                device.waitForIdle()
                attempts += 1
            }
            assertTrue(failureMessage, selectors.any { device.findObject(it) != null })
        }
        val context = instrumentation.targetContext
        // Notification permission is an Android OS prerequisite for the foreground
        // P2P service, not the owner's network-consent decision. Pre-grant it in CI
        // so the consent button cannot return early into an unhandled system dialog.
        if (Build.VERSION.SDK_INT >= 33) {
            val grantOutput = device.executeShellCommand(
                "pm grant ${context.packageName} ${Manifest.permission.POST_NOTIFICATIONS}"
            )
            assertTrue(
                "ANDROID_NOTIFICATION_PERMISSION_PREGRANT_FAILED: $grantOutput",
                context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) ==
                    PackageManager.PERMISSION_GRANTED
            )
        }
        val launch = context.packageManager.getLaunchIntentForPackage(context.packageName)
            ?: error("IAOGPT_ANDROID_LAUNCH_INTENT_MISSING")
        launch.addFlags(Intent.FLAG_ACTIVITY_CLEAR_TASK or Intent.FLAG_ACTIVITY_NEW_TASK)
        context.startActivity(launch)

        if (device.wait(Until.hasObject(By.text("Allow")), 5_000)) {
            device.findObject(By.text("Allow"))?.click()
        }
        assertTrue(
            "IAOGPT Android UI did not appear; foreground package=" + device.currentPackageName,
            device.wait(Until.hasObject(By.textContains("nodo móvil descentralizado")), 30_000)
        )
        val consentLabel = "Aceptar participación de solo red P2P"
        val consentDescription = By.desc("iaogpt-network-consent")
        val consentText = By.text(consentLabel)
        scrollToAny(
            listOf(consentDescription, consentText),
            "EXPLICIT_NETWORK_CONSENT_BUTTON_MISSING",
        )
        (device.findObject(consentDescription) ?: device.findObject(consentText))!!.click()
        assertTrue(
            "EXPLICIT_SIGNED_NETWORK_CONSENT_NOT_PERSISTED",
            device.wait(Until.hasObject(By.textContains("Consentimiento de red aceptado explícitamente")), 15_000)
        )
        val signedConsentFile = java.io.File(context.filesDir, "iaogpt-edge-network-consent.json")
        assertTrue("SIGNED_NETWORK_CONSENT_FILE_MISSING", signedConsentFile.isFile && signedConsentFile.length() > 0L)

        val restoredLaunch = context.packageManager.getLaunchIntentForPackage(context.packageName)
            ?: error("IAOGPT_ANDROID_RESTORE_LAUNCH_INTENT_MISSING")
        restoredLaunch.addFlags(Intent.FLAG_ACTIVITY_CLEAR_TASK or Intent.FLAG_ACTIVITY_NEW_TASK)
        context.startActivity(restoredLaunch)
        assertTrue(
            "EXPLICIT_SIGNED_NETWORK_CONSENT_NOT_RESTORED_AFTER_ACTIVITY_RESTART",
            device.wait(Until.hasObject(By.textContains("Consentimiento previo detectado")), 15_000)
        )

        scrollToAny(
            listOf(By.clazz(EditText::class.java).instance(1)),
            "ANDROID_PEER_ADDRESS_FIELD_MISSING",
        )
        val addressField = device.findObjects(By.clazz(EditText::class.java))[1]
        addressField.click()
        addressField.setText(multiaddress)
        device.pressBack()

        scrollToAny(
            listOf(By.text("Conectar con otro nodo P2P")),
            "ANDROID_CONNECT_PEER_BUTTON_MISSING",
        )
        device.findObject(By.text("Conectar con otro nodo P2P")).click()
        assertTrue("Android did not authenticate the independent Python peer $peerId", device.wait(
            Until.hasObject(By.textContains(peerId)), 45_000
        ))

        val prompt = "IAOGPT Android UI end-to-end verification"
        // MainActivity creates EditTexts in this order:
        // publisher key (0), peer address (1), GPT prompt (2), model (3).
        // Selecting index 3 silently typed the prompt into the optional model field.
        scrollToAny(
            listOf(By.clazz(EditText::class.java).instance(2)),
            "ANDROID_GPT_PROMPT_FIELD_MISSING",
        )
        val promptField = device.findObjects(By.clazz(EditText::class.java))[2]
        promptField.click()
        promptField.setText(prompt)
        device.pressBack()

        scrollToAny(
            listOf(By.text("Enviar mensaje al nodo GPT")),
            "ANDROID_SEND_GPT_BUTTON_MISSING",
        )
        device.findObject(By.text("Enviar mensaje al nodo GPT")).click()

        val marker = "IAOGPT_ANDROID_UI_GPT_RESPONSE_VERIFIED"
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(60)
        var transcript: String? = null
        while (System.nanoTime() < deadline) {
            instrumentation.waitForIdleSync()
            transcript = device.findObjects(By.clazz(TextView::class.java))
                .mapNotNull { it.text?.toString() }
                .firstOrNull { it.contains(marker) && it.contains(peerId) }
            if (transcript != null) break
            Thread.sleep(500)
        }
        assertNotNull(
            "Signed GPT response did not reach the Android transcript for expected peer $peerId",
            transcript
        )
        assertTrue("Android transcript did not contain the exact provider response", transcript!!.contains(marker))
        assertTrue("Android transcript did not identify the responding peer", transcript!!.contains(peerId))
        val answer = transcript!!.substringAfter("IAOGPT · $peerId", "").trim()
        assertTrue("Verified provider response body was empty", answer.isNotBlank())
        val evidence = transcript!!.replace("\n", " ").replace("\r", " ")
        println("IAOGPT_ANDROID_E2E_EVIDENCE consent=EXPLICIT_USER_SIGNED_AND_RESTORED peer_id=$peerId marker=$marker response=$answer")
        println("IAOGPT_ANDROID_E2E_TRANSCRIPT $evidence")
    }
}
