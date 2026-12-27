package dev.ironwarden.ironwarden_app

import android.accessibilityservice.AccessibilityService
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.WindowManager
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.widget.TextView
import android.widget.Toast
import java.util.concurrent.Executors

/**
 * Optional Grammarly-style live input guard.
 * Uses preview_only loopback scans to detect PII while typing in editable fields and
 * offers a 1-tap floating pill that replaces PII in-place before TLS encryption.
 */
class IronWardenAccessibilityService : AccessibilityService() {
    private val handler = Handler(Looper.getMainLooper())
    private val executor = Executors.newSingleThreadExecutor()
    private var windowManager: WindowManager? = null
    private var pillView: TextView? = null
    private var pendingCheck: Runnable? = null
    private var activeNode: AccessibilityNodeInfo? = null
    private var lastText: String = ""

    override fun onServiceConnected() {
        super.onServiceConnected()
        windowManager = getSystemService(WINDOW_SERVICE) as? WindowManager
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        event ?: return
        if (event.packageName?.toString() == packageName) {
            hidePill()
            return
        }

        val config = LoopbackScrubClient.readConfig(this)
        if (!config.running || !config.liveGuardEnabled || config.localToken.isEmpty()) {
            hidePill()
            return
        }

        when (event.eventType) {
            AccessibilityEvent.TYPE_VIEW_TEXT_CHANGED,
            AccessibilityEvent.TYPE_VIEW_FOCUSED -> {
                val node = event.source ?: return
                if (!node.isEditable || node.isPassword) {
                    hidePill()
                    return
                }
                val text = node.text?.toString() ?: ""
                if (text.length < 5) {
                    hidePill()
                    return
                }
                activeNode = node
                lastText = text
                schedulePreviewCheck(config, text)
            }
            AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED -> hidePill()
            else -> Unit
        }
    }

    private fun schedulePreviewCheck(config: RuntimeConfig, text: String) {
        pendingCheck?.let { handler.removeCallbacks(it) }
        val task = Runnable {
            executor.execute {
                val preview = LoopbackScrubClient.scrub(config, text, previewOnly = true)
                handler.post {
                    if (preview.ok && preview.redactionCount > 0 && lastText == text) {
                        showPill(preview.redactionCount, config, text)
                    } else {
                        hidePill()
                    }
                }
            }
        }
        pendingCheck = task
        handler.postDelayed(task, 450L)
    }

    private fun showPill(count: Int, config: RuntimeConfig, originalText: String) {
        val wm = windowManager ?: return
        val existing = pillView
        if (existing != null) {
            existing.text = "Shield: $count PII — Tap to Scrub"
            existing.setOnClickListener { commitScrub(config, originalText) }
            return
        }

        val bg = GradientDrawable().apply {
            setColor(Color.parseColor("#EE10B981"))
            cornerRadius = 48f
        }
        val pill = TextView(this).apply {
            text = "Shield: $count PII — Tap to Scrub"
            setTextColor(Color.parseColor("#0B0F14"))
            textSize = 13f
            setPadding(36, 20, 36, 20)
            background = bg
            elevation = 12f
            setOnClickListener { commitScrub(config, originalText) }
        }

        val params = WindowManager.LayoutParams(
            WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
            PixelFormat.TRANSLUCENT,
        ).apply {
            gravity = Gravity.TOP or Gravity.CENTER_HORIZONTAL
            y = 140
        }

        try {
            wm.addView(pill, params)
            pillView = pill
        } catch (_: Exception) {
            pillView = null
        }
    }

    private fun commitScrub(config: RuntimeConfig, originalText: String) {
        val targetNode = activeNode
        hidePill()
        executor.execute {
            val result = LoopbackScrubClient.scrub(config, originalText, previewOnly = false)
            handler.post {
                if (!result.ok || targetNode == null) {
                    Toast.makeText(this, "Could not scrub field.", Toast.LENGTH_SHORT).show()
                    return@post
                }
                val args = Bundle().apply {
                    putCharSequence(
                        AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE,
                        result.sanitizedText,
                    )
                }
                val ok = targetNode.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
                Toast.makeText(
                    this,
                    if (ok) {
                        "IronWarden scrubbed ${result.redactionCount} PII item(s)."
                    } else {
                        "Field did not accept replacement."
                    },
                    Toast.LENGTH_SHORT,
                ).show()
            }
        }
    }

    private fun hidePill() {
        val wm = windowManager ?: return
        val view = pillView ?: return
        try {
            wm.removeView(view)
        } catch (_: Exception) {
            // Already detached.
        } finally {
            pillView = null
        }
    }

    override fun onInterrupt() {
        hidePill()
    }

    override fun onDestroy() {
        pendingCheck?.let { handler.removeCallbacks(it) }
        hidePill()
        executor.shutdownNow()
        super.onDestroy()
    }
}
