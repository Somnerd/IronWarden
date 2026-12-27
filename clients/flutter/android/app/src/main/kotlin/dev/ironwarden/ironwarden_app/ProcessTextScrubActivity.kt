package dev.ironwarden.ironwarden_app

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.widget.Toast
import java.util.concurrent.Executors

/**
 * Handles Android's in-place "Scrub PII" text selection menu (ACTION_PROCESS_TEXT)
 * and Share-to-Scrub (ACTION_SEND) across any app on the device.
 */
class ProcessTextScrubActivity : Activity() {
    private val executor = Executors.newSingleThreadExecutor()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val isProcessText = intent?.action == Intent.ACTION_PROCESS_TEXT
        val isSend = intent?.action == Intent.ACTION_SEND
        val incoming = when {
            isProcessText -> intent.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT)?.toString()
            isSend -> intent.getStringExtra(Intent.EXTRA_TEXT)
            else -> null
        }

        if (incoming.isNullOrEmpty()) {
            finish()
            return
        }

        val readonly = isProcessText && intent.getBooleanExtra(Intent.EXTRA_PROCESS_TEXT_READONLY, false)
        val config = LoopbackScrubClient.readConfig(this)

        if (!config.running || config.localToken.isEmpty()) {
            val launch = Intent(this, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                putExtra(LoopbackScrubClient.EXTRA_INITIAL_SCRUB_TEXT, incoming)
            }
            startActivity(launch)
            finish()
            return
        }

        executor.execute {
            val result = LoopbackScrubClient.scrub(config, incoming, previewOnly = false)
            runOnUiThread {
                if (!result.ok) {
                    Toast.makeText(
                        this,
                        "IronWarden shield unavailable — open app to restart.",
                        Toast.LENGTH_SHORT,
                    ).show()
                    finish()
                    return@runOnUiThread
                }

                if (isProcessText && !readonly) {
                    val out = Intent().apply {
                        putExtra(Intent.EXTRA_PROCESS_TEXT, result.sanitizedText)
                    }
                    setResult(RESULT_OK, out)
                    Toast.makeText(
                        this,
                        "IronWarden scrubbed ${result.redactionCount} PII item(s).",
                        Toast.LENGTH_SHORT,
                    ).show()
                } else {
                    val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    clipboard.setPrimaryClip(ClipData.newPlainText("IronWarden Scrubbed", result.sanitizedText))
                    Toast.makeText(
                        this,
                        "IronWarden scrubbed ${result.redactionCount} PII item(s) (copied).",
                        Toast.LENGTH_SHORT,
                    ).show()
                }
                finish()
            }
        }
    }

    override fun onDestroy() {
        executor.shutdownNow()
        super.onDestroy()
    }
}
