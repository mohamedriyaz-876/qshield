package com.qshield.guard

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import kotlin.concurrent.thread

/**
 * Intercepts tapped links from WhatsApp, SMS, Gmail, etc. BEFORE Chrome opens.
 * Calls the remote QShield /api/scan endpoint and presents a Good / Caution / Bad dialog.
 * Set QShield as the temporary default link handler (or pick "QShield" when tapping links).
 */
class LinkCheckActivity : Activity() {

    private val apiEndpoint = "https://YOUR_QSHIELD_SERVER/api/scan"

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val targetUrl = intent?.data?.toString() ?: run {
            finish()
            return
        }

        thread {
            val (verdict, score, summary) = checkWithRemoteApi(targetUrl)
            runOnUiThread { showVerdictDialog(targetUrl, verdict, score, summary) }
        }
    }

    private fun checkWithRemoteApi(targetUrl: String): Triple<String, Int, String> {
        return try {
            val conn = (URL(apiEndpoint).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = 3000
                readTimeout = 3500
                doOutput = true
                setRequestProperty("Content-Type", "application/json")
            }
            val body = JSONObject()
                .put("input", targetUrl)
                .put("source", "android_interceptor")
                .put("deep_check", true)
            conn.outputStream.use { it.write(body.toString().toByteArray()) }

            val response = conn.inputStream.bufferedReader().use { it.readText() }
            val json = JSONObject(response)
            Triple(
                json.optString("verdict", "SUSPICIOUS"),
                json.optInt("score", 50),
                json.optString("summary", "Inspect URL before continuing.")
            )
        } catch (e: Exception) {
            Triple("SUSPICIOUS", 30, "Could not reach QShield API. Proceed carefully.")
        }
    }

    private fun showVerdictDialog(url: String, verdict: String, score: Int, summary: String) {
        val title = when (verdict) {
            "MALICIOUS" -> "BAD URL Blocked ($score/100)"
            "SUSPICIOUS" -> "Caution URL ($score/100)"
            else -> "Good URL ($score/100)"
        }

        AlertDialog.Builder(this)
            .setTitle("QShield · $title")
            .setMessage("$summary\n\n$url")
            .setNegativeButton(if (verdict == "MALICIOUS") "Stay Safe (Close)" else "Cancel") { _, _ ->
                finish()
            }
            .setPositiveButton(if (verdict == "SAFE") "Open in Chrome" else "Open Anyway") { _, _ ->
                val openIntent = Intent(Intent.ACTION_VIEW, Uri.parse(url)).apply {
                    setPackage("com.android.chrome")
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                startActivity(openIntent)
                finish()
            }
            .setOnCancelListener { finish() }
            .show()
    }
}
