package com.qshield.guard

import android.accessibilityservice.AccessibilityService
import android.app.NotificationChannel
import android.app.NotificationManager
import android.os.Build
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import kotlin.concurrent.thread

/**
 * Monitors active URL bar changes inside Chrome, Edge, Brave, Samsung Internet, and Firefox.
 * Sends a lightweight Good / Caution / Bad notification whenever the user navigates to a new host.
 */
class ChromeUrlAccessibilityService : AccessibilityService() {

    private val apiEndpoint = "https://YOUR_QSHIELD_SERVER/api/scan"
    private val channelId = "qshield_url_alerts"
    private var lastCheckedUrl: String? = null

    private val browserUrlBarIds = mapOf(
        "com.android.chrome" to "com.android.chrome:id/url_bar",
        "com.brave.browser" to "com.brave.browser:id/url_bar",
        "com.microsoft.emmx" to "com.microsoft.emmx:id/url_bar",
        "com.sec.android.app.sbrowser" to "com.sec.android.app.sbrowser:id/location_bar_edit_text",
        "org.mozilla.firefox" to "org.mozilla.firefox:id/url_bar_title"
    )

    override fun onServiceConnected() {
        super.onServiceConnected()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                channelId,
                "QShield URL Safety Alerts",
                NotificationManager.IMPORTANCE_HIGH
            )
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        val pkg = event?.packageName?.toString() ?: return
        val viewId = browserUrlBarIds[pkg] ?: return
        val root: AccessibilityNodeInfo = rootInActiveWindow ?: return

        val nodes = root.findAccessibilityNodeInfosByViewId(viewId)
        val rawText = nodes?.firstOrNull()?.text?.toString()?.trim() ?: return
        if (rawText.isEmpty() || !rawText.contains(".") || rawText.contains(" ")) return

        val candidate = if (rawText.startsWith("http")) rawText else "https://$rawText"
        if (candidate == lastCheckedUrl) return
        lastCheckedUrl = candidate

        thread { notifyVerdict(candidate) }
    }

    private fun notifyVerdict(url: String) {
        try {
            val conn = (URL(apiEndpoint).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = 2500
                readTimeout = 2500
                doOutput = true
                setRequestProperty("Content-Type", "application/json")
            }
            val body = JSONObject().put("input", url).put("source", "android_accessibility")
            conn.outputStream.use { it.write(body.toString().toByteArray()) }

            val json = JSONObject(conn.inputStream.bufferedReader().use { it.readText() })
            val verdict = json.optString("verdict", "SAFE")
            val score = json.optInt("score", 0)
            val label = json.optString("label", verdict)

            if (verdict != "SAFE") {
                val nm = getSystemService(NotificationManager::class.java)
                val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    android.app.Notification.Builder(this, channelId)
                } else {
                    @Suppress("DEPRECATION")
                    android.app.Notification.Builder(this)
                }
                nm.notify(
                    url.hashCode(),
                    builder
                        .setSmallIcon(android.R.drawable.ic_dialog_alert)
                        .setContentTitle("QShield: $label ($score/100)")
                        .setContentText(json.optString("summary", url))
                        .setAutoCancel(true)
                        .build()
                )
            }
        } catch (_: Exception) {
            // Silently skip transient network errors while browsing
        }
    }

    override fun onInterrupt() {}
}
