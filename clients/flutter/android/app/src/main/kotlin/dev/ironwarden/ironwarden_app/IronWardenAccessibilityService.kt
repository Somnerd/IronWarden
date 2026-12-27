package dev.ironwarden.ironwarden_app

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.graphics.Color
import android.graphics.Path
import android.graphics.PixelFormat
import android.graphics.Rect
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.WindowManager
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.widget.TextView
import android.widget.Toast
import java.util.ArrayDeque
import java.util.concurrent.Executors
import kotlin.math.abs

/**
 * 1-Tap AI-Scoped Live Privacy Shield for Android.
 *
 * Protects native AI apps (ChatGPT, Claude, Gemini, Grok, Perplexity, DeepSeek, Mistral,
 * Copilot, Poe, Qwen) and mobile browsers on AI sites using two synchronized mechanisms:
 *
 * 1. **Filter on Send (Synchronous Send-Button Guard)**: The instant preview scanning
 *    detects unscrubbed PII (~150ms debounce, or 0ms on paste), IronWarden arms a
 *    shielded Send overlay directly over the app's Send button. Tapping Send intercepts
 *    the click BEFORE the AI app sees it, scrubs the input field in place via Rust,
 *    and automatically fires the real Send button (~90ms later) so the user's flow is
 *    still a single tap.
 *
 * 2. **Filter on Pause (Auto-Scrub)**: If the user pauses typing (~1100ms), IronWarden
 *    automatically scrubs PII in place, disarms the Send overlay, and displays a brief
 *    Undo pill in case they want to revert.
 */
class IronWardenAccessibilityService : AccessibilityService() {
    companion object {
        private const val PREVIEW_DEBOUNCE_MS = 150L
        private const val PAUSE_AUTOSCRUB_MS = 1100L
        private const val POST_SCRUB_SEND_DELAY_MS = 95L
        private const val UNDO_PILL_DURATION_MS = 3200L

        private val AI_NATIVE_PACKAGES = setOf(
            "com.openai.chatgpt",
            "com.anthropic.claude",
            "com.google.android.apps.bard",
            "com.google.android.googlequicksearchbox",
            "ai.perplexity.app.android",
            "ai.x.grok",
            "com.deepseek.chat",
            "ai.mistral.lechat",
            "com.microsoft.copilot",
            "com.poe.android",
            "com.qwen.chat",
            "ai.qwenlm.chat.android",
            "com.character.ai",
        )

        private val BROWSER_PACKAGES = setOf(
            "com.android.chrome",
            "com.chrome.beta",
            "org.mozilla.firefox",
            "org.mozilla.firefox_beta",
            "com.microsoft.emmx",
            "com.brave.browser",
            "com.sec.android.app.sbrowser",
            "com.opera.browser",
        )

        private val AI_BROWSER_DOMAINS = listOf(
            "chatgpt.com",
            "chat.openai.com",
            "claude.ai",
            "gemini.google.com",
            "aistudio.google.com",
            "grok.com",
            "perplexity.ai",
            "deepseek.com",
            "mistral.ai",
            "copilot.microsoft.com",
            "poe.com",
            "qwen.ai",
        )

        private val SEND_POSITIVE_TOKENS = listOf(
            "send",
            "submit",
            "ask",
            "arrow_up",
            "composer_send",
            "send_button",
            "send_message",
            "send_prompt",
            "αποστολή",
            "αποστολη",
            "υποβολή",
        )

        private val SEND_NEGATIVE_TOKENS = listOf(
            "voice",
            "mic",
            "microphone",
            "audio",
            "record",
            "speak",
            "live",
            "attach",
            "camera",
            "photo",
            "image",
            "gallery",
            "file",
            "upload",
            "stop",
            "cancel",
            "close",
            "back",
            "menu",
            "drawer",
            "new chat",
            "search",
            "copy",
            "share",
            "like",
            "dislike",
            "thumbs",
            "more",
            "option",
            "plus",
            "add",
        )
    }

    private val handler = Handler(Looper.getMainLooper())
    private val executor = Executors.newSingleThreadExecutor()
    private var windowManager: WindowManager? = null

    private var sendOverlayView: TextView? = null
    private var sendOverlayRect: Rect? = null
    private var statusPillView: TextView? = null

    private var pendingPreview: Runnable? = null
    private var pendingPauseScrub: Runnable? = null
    private var pendingHideStatusPill: Runnable? = null

    private var activePackage: String = ""
    private var activeEditNode: AccessibilityNodeInfo? = null
    private var lastObservedText: String = ""
    private var lastAppliedSanitizedText: String = ""
    private var undoSuppressedText: String = ""
    private var isCommittingSend: Boolean = false

    override fun onServiceConnected() {
        super.onServiceConnected()
        windowManager = getSystemService(WINDOW_SERVICE) as? WindowManager
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        event ?: return
        val pkg = event.packageName?.toString() ?: return
        if (pkg == packageName) {
            clearAllOverlays()
            return
        }

        val config = LoopbackScrubClient.readConfig(this)
        if (!config.running || !config.liveGuardEnabled || config.localToken.isEmpty()) {
            clearAllOverlays()
            return
        }

        if (!isProtectedAiContext(pkg)) {
            if (event.eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) {
                clearAllOverlays()
            }
            return
        }

        activePackage = pkg

        when (event.eventType) {
            AccessibilityEvent.TYPE_VIEW_TEXT_CHANGED,
            AccessibilityEvent.TYPE_VIEW_FOCUSED -> {
                if (isCommittingSend) return
                val node = resolveEditableNode(event.source) ?: return
                val text = node.text?.toString() ?: ""

                // Reset undo suppression when user clears the field.
                if (text.trim().isEmpty()) {
                    undoSuppressedText = ""
                    lastAppliedSanitizedText = ""
                    lastObservedText = ""
                    cancelPendingScans()
                    hideSendOverlay()
                    return
                }

                // Ignore the synthetic text-change fired by our own ACTION_SET_TEXT.
                if (text == lastAppliedSanitizedText || text == undoSuppressedText) {
                    activeEditNode = node
                    lastObservedText = text
                    hideSendOverlay()
                    return
                }

                val prevLen = lastObservedText.length
                activeEditNode = node
                lastObservedText = text

                if (text.length < 4) {
                    cancelPendingScans()
                    hideSendOverlay()
                    return
                }

                // Paste detection: scan immediately (0ms delay) so Send Guard arms before thumb moves.
                val looksLikePaste = (text.length - prevLen) >= 6
                scheduleLiveScan(config, text, immediatePreview = looksLikePaste)
            }

            AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED -> {
                // Keep Send-Button Guard aligned if keyboard/composer resizes.
                if (sendOverlayView != null && !isCommittingSend) {
                    repositionSendOverlayIfActive()
                }
            }

            AccessibilityEvent.TYPE_VIEW_CLICKED -> {
                // Emergency fallback if user tapped Send before preview overlay armed.
                if (isCommittingSend) return
                val clicked = event.source ?: return
                if (looksLikeSendButtonNode(clicked, null)) {
                    val editNode = activeEditNode ?: findFocusedEditable(rootInActiveWindow)
                    val liveText = editNode?.text?.toString() ?: lastObservedText
                    if (editNode != null &&
                        liveText.length >= 4 &&
                        liveText != lastAppliedSanitizedText &&
                        liveText != undoSuppressedText
                    ) {
                        cancelPendingScans()
                        commitScrubInPlace(
                            config = config,
                            editNode = editNode,
                            originalText = liveText,
                            triggerSendAfter = false,
                        )
                    }
                }
            }

            AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED -> {
                if (sendOverlayView != null) {
                    repositionSendOverlayIfActive()
                }
            }

            else -> Unit
        }
    }

    private fun isProtectedAiContext(pkg: String): Boolean {
        if (AI_NATIVE_PACKAGES.contains(pkg)) return true
        if (!BROWSER_PACKAGES.contains(pkg)) return false
        val root = rootInActiveWindow ?: return false
        return browserShowsAiDomain(root)
    }

    private fun browserShowsAiDomain(root: AccessibilityNodeInfo): Boolean {
        val queue = ArrayDeque<AccessibilityNodeInfo>()
        queue.add(root)
        var visited = 0
        while (queue.isNotEmpty() && visited < 80) {
            val node = queue.removeFirst()
            visited++
            val id = node.viewIdResourceName?.lowercase() ?: ""
            if (id.contains("url") || id.contains("location") || id.contains("address") || id.contains("toolbar")) {
                val txt = (node.text?.toString() ?: "").lowercase()
                if (AI_BROWSER_DOMAINS.any { txt.contains(it) }) {
                    return true
                }
            }
            for (i in 0 until node.childCount) {
                node.getChild(i)?.let { queue.add(it) }
            }
        }
        return false
    }

    private fun resolveEditableNode(source: AccessibilityNodeInfo?): AccessibilityNodeInfo? {
        if (source != null && source.isEditable && !source.isPassword) {
            return source
        }
        return findFocusedEditable(rootInActiveWindow)
    }

    private fun findFocusedEditable(root: AccessibilityNodeInfo?): AccessibilityNodeInfo? {
        root ?: return null
        val focused = root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT)
        if (focused != null && focused.isEditable && !focused.isPassword) {
            return focused
        }
        val queue = ArrayDeque<AccessibilityNodeInfo>()
        queue.add(root)
        var visited = 0
        while (queue.isNotEmpty() && visited < 120) {
            val n = queue.removeFirst()
            visited++
            if (n.isEditable && !n.isPassword && n.isVisibleToUser) {
                return n
            }
            for (i in 0 until n.childCount) {
                n.getChild(i)?.let { queue.add(it) }
            }
        }
        return null
    }

    private fun cancelPendingScans() {
        pendingPreview?.let { handler.removeCallbacks(it) }
        pendingPauseScrub?.let { handler.removeCallbacks(it) }
        pendingPreview = null
        pendingPauseScrub = null
    }

    private fun scheduleLiveScan(
        config: RuntimeConfig,
        text: String,
        immediatePreview: Boolean,
    ) {
        cancelPendingScans()

        // 1. Fast preview check -> arms Send-Button Guard overlay synchronously before user hits Send.
        val previewTask = Runnable {
            executor.execute {
                val preview = LoopbackScrubClient.scrub(config, text, previewOnly = true)
                handler.post {
                    if (isCommittingSend || lastObservedText != text) return@post
                    if (preview.ok && preview.redactionCount > 0) {
                        armSendGuardOrFallbackPill(config, text, preview.redactionCount)
                    } else {
                        hideSendOverlay()
                        hideStatusPill()
                    }
                }
            }
        }
        pendingPreview = previewTask
        handler.postDelayed(previewTask, if (immediatePreview) 0L else PREVIEW_DEBOUNCE_MS)

        // 2. Filter-on-Pause: after 1.1s typing pause, auto-scrubs in place cleanly.
        val pauseTask = Runnable {
            if (isCommittingSend || lastObservedText != text) return@Runnable
            val editNode = activeEditNode ?: findFocusedEditable(rootInActiveWindow) ?: return@Runnable
            val currentText = editNode.text?.toString() ?: text
            if (currentText != text || currentText == lastAppliedSanitizedText || currentText == undoSuppressedText) {
                return@Runnable
            }
            commitScrubInPlace(
                config = config,
                editNode = editNode,
                originalText = currentText,
                triggerSendAfter = false,
            )
        }
        pendingPauseScrub = pauseTask
        handler.postDelayed(pauseTask, PAUSE_AUTOSCRUB_MS)
    }

    private fun armSendGuardOrFallbackPill(
        config: RuntimeConfig,
        text: String,
        piiCount: Int,
    ) {
        val root = rootInActiveWindow
        val editNode = activeEditNode ?: findFocusedEditable(root)
        val sendNode = if (root != null) findSendButtonNode(root, editNode) else null

        if (sendNode != null) {
            val rect = Rect()
            sendNode.getBoundsInScreen(rect)
            if (rect.width() in 36..360 && rect.height() in 36..360 && rect.left >= 0 && rect.top >= 0) {
                showSendGuardOverlay(rect, config, piiCount)
                return
            }
        }

        // Fallback if this app's Send button cannot be localized: show 1-tap scrub pill.
        hideSendOverlay()
        showInteractiveScrubPill(piiCount, config, text)
    }

    private fun repositionSendOverlayIfActive() {
        val overlay = sendOverlayView ?: return
        val wm = windowManager ?: return
        val root = rootInActiveWindow ?: run {
            hideSendOverlay()
            return
        }
        val editNode = activeEditNode ?: findFocusedEditable(root)
        val sendNode = findSendButtonNode(root, editNode) ?: run {
            hideSendOverlay()
            return
        }
        val rect = Rect()
        sendNode.getBoundsInScreen(rect)
        if (rect.width() !in 36..360 || rect.height() !in 36..360) {
            hideSendOverlay()
            return
        }
        if (sendOverlayRect == rect) return
        sendOverlayRect = Rect(rect)
        val lp = overlay.layoutParams as? WindowManager.LayoutParams ?: return
        lp.x = rect.left
        lp.y = rect.top
        lp.width = rect.width()
        lp.height = rect.height()
        try {
            wm.updateViewLayout(overlay, lp)
        } catch (_: Exception) {
            hideSendOverlay()
        }
    }

    private fun showSendGuardOverlay(rect: Rect, config: RuntimeConfig, piiCount: Int) {
        val wm = windowManager ?: return
        val existing = sendOverlayView
        if (existing != null && sendOverlayRect == rect) {
            existing.contentDescription = "IronWarden Shield Send ($piiCount PII will be scrubbed)"
            existing.setOnClickListener { onShieldSendTapped(config, Rect(rect)) }
            return
        }
        hideSendOverlay()

        val diameter = minOf(rect.width(), rect.height()).toFloat()
        val bg = GradientDrawable().apply {
            setColor(Color.parseColor("#F010B981"))
            cornerRadius = diameter / 2f
            setStroke(3, Color.parseColor("#FFFFFF"))
        }

        val btn = TextView(this).apply {
            text = "✓➤"
            setTextColor(Color.parseColor("#0B0F14"))
            textSize = 14f
            typeface = Typeface.DEFAULT_BOLD
            gravity = Gravity.CENTER
            background = bg
            elevation = 16f
            contentDescription = "IronWarden Shield Send ($piiCount PII will be scrubbed)"
            setOnClickListener { onShieldSendTapped(config, Rect(rect)) }
        }

        val params = WindowManager.LayoutParams(
            rect.width(),
            rect.height(),
            WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN or
                WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS,
            PixelFormat.TRANSLUCENT,
        ).apply {
            gravity = Gravity.TOP or Gravity.START
            x = rect.left
            y = rect.top
        }

        try {
            wm.addView(btn, params)
            sendOverlayView = btn
            sendOverlayRect = Rect(rect)
        } catch (_: Exception) {
            sendOverlayView = null
            sendOverlayRect = null
        }
    }

    private fun onShieldSendTapped(config: RuntimeConfig, capturedSendRect: Rect) {
        if (isCommittingSend) return
        isCommittingSend = true
        cancelPendingScans()
        hideSendOverlay()
        hideStatusPill()

        val root = rootInActiveWindow
        val editNode = findFocusedEditable(root) ?: activeEditNode
        val liveText = editNode?.text?.toString() ?: lastObservedText

        if (editNode == null || liveText.isBlank()) {
            isCommittingSend = false
            triggerRealSend(capturedSendRect)
            return
        }

        commitScrubInPlace(
            config = config,
            editNode = editNode,
            originalText = liveText,
            triggerSendAfter = true,
            fallbackSendRect = capturedSendRect,
        )
    }

    private fun commitScrubInPlace(
        config: RuntimeConfig,
        editNode: AccessibilityNodeInfo,
        originalText: String,
        triggerSendAfter: Boolean,
        fallbackSendRect: Rect? = null,
    ) {
        executor.execute {
            val result = LoopbackScrubClient.scrub(config, originalText, previewOnly = false)
            handler.post {
                if (!result.ok || result.redactionCount == 0 || result.sanitizedText == originalText) {
                    hideSendOverlay()
                    if (triggerSendAfter && fallbackSendRect != null) {
                        triggerRealSend(fallbackSendRect)
                    } else {
                        isCommittingSend = false
                    }
                    return@post
                }

                // Re-resolve live editable node right before applying ACTION_SET_TEXT.
                val freshEdit = findFocusedEditable(rootInActiveWindow) ?: editNode
                val args = Bundle().apply {
                    putCharSequence(
                        AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE,
                        result.sanitizedText,
                    )
                }
                lastAppliedSanitizedText = result.sanitizedText
                lastObservedText = result.sanitizedText
                val replaced = freshEdit.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)

                hideSendOverlay()

                if (triggerSendAfter) {
                    if (replaced) {
                        Toast.makeText(
                            this,
                            "IronWarden scrubbed ${result.redactionCount} PII before Send",
                            Toast.LENGTH_SHORT,
                        ).show()
                        handler.postDelayed({
                            triggerRealSend(fallbackSendRect)
                        }, POST_SCRUB_SEND_DELAY_MS)
                    } else {
                        isCommittingSend = false
                        Toast.makeText(
                            this,
                            "IronWarden blocked send — field refused edit",
                            Toast.LENGTH_SHORT,
                        ).show()
                    }
                } else {
                    isCommittingSend = false
                    if (replaced) {
                        showUndoStatusPill(result.redactionCount, originalText, freshEdit)
                    }
                }
            }
        }
    }

    private fun triggerRealSend(fallbackRect: Rect?) {
        val root = rootInActiveWindow
        val editNode = findFocusedEditable(root) ?: activeEditNode
        val freshSend = if (root != null) findSendButtonNode(root, editNode) else null
        var sent = false

        if (freshSend != null && freshSend.isClickable) {
            sent = freshSend.performAction(AccessibilityNodeInfo.ACTION_CLICK)
        }

        if (!sent && Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            val tapRect = if (freshSend != null) {
                Rect().also { freshSend.getBoundsInScreen(it) }
            } else {
                fallbackRect
            }
            if (tapRect != null && !tapRect.isEmpty) {
                dispatchTapGesture(tapRect.exactCenterX(), tapRect.exactCenterY())
            }
        }

        handler.postDelayed({
            isCommittingSend = false
        }, 250L)
    }

    private fun dispatchTapGesture(x: Float, y: Float) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) return
        val path = Path().apply { moveTo(x, y) }
        val stroke = GestureDescription.StrokeDescription(path, 0L, 45L)
        val gesture = GestureDescription.Builder().addStroke(stroke).build()
        try {
            dispatchGesture(gesture, null, null)
        } catch (_: Exception) {
            // Non-fatal if gesture service unavailable.
        }
    }

    private fun findSendButtonNode(
        root: AccessibilityNodeInfo,
        editNode: AccessibilityNodeInfo?,
    ): AccessibilityNodeInfo? {
        val editRect = Rect()
        val hasEditRect = editNode != null && run {
            editNode.getBoundsInScreen(editRect)
            !editRect.isEmpty
        }

        var bestNode: AccessibilityNodeInfo? = null
        var bestScore = Int.MIN_VALUE

        val queue = ArrayDeque<AccessibilityNodeInfo>()
        queue.add(root)
        var visited = 0
        while (queue.isNotEmpty() && visited < 180) {
            val node = queue.removeFirst()
            visited++
            if (node.isVisibleToUser && node.isEnabled && !node.isEditable) {
                val score = scoreSendButtonCandidate(node, if (hasEditRect) editRect else null)
                if (score > bestScore) {
                    bestScore = score
                    bestNode = node
                }
            }
            for (i in 0 until node.childCount) {
                node.getChild(i)?.let { queue.add(it) }
            }
        }

        return if (bestScore >= 10) bestNode else null
    }

    private fun looksLikeSendButtonNode(
        node: AccessibilityNodeInfo,
        editRect: Rect?,
    ): Boolean = scoreSendButtonCandidate(node, editRect) >= 10

    private fun scoreSendButtonCandidate(
        node: AccessibilityNodeInfo,
        editRect: Rect?,
    ): Int {
        val desc = (node.contentDescription?.toString() ?: "").lowercase()
        val txt = (node.text?.toString() ?: "").lowercase()
        val resId = (node.viewIdResourceName ?: "").lowercase()
        val combined = "$desc $txt $resId"

        if (combined.isBlank()) return -100
        if (SEND_NEGATIVE_TOKENS.any { combined.contains(it) }) return -100
        if (!SEND_POSITIVE_TOKENS.any { combined.contains(it) }) return -100

        val bounds = Rect()
        node.getBoundsInScreen(bounds)
        if (bounds.isEmpty || bounds.width() < 28 || bounds.height() < 28) return -100
        if (bounds.width() > 420 || bounds.height() > 260) return -100

        var score = 10
        if (node.isClickable) score += 8
        if (desc == "send" || desc.startsWith("send ") || resId.contains("send")) score += 10
        if (editRect != null) {
            val dy = abs(bounds.centerY() - editRect.centerY())
            if (dy <= 260) score += 12 else score -= 10
            if (bounds.centerX() >= editRect.centerX()) score += 6
        }
        return score
    }

    private fun showInteractiveScrubPill(count: Int, config: RuntimeConfig, text: String) {
        showStatusPill("Shield: $count PII — Tap to Scrub", autoHide = false) {
            val edit = activeEditNode ?: findFocusedEditable(rootInActiveWindow) ?: return@showStatusPill
            commitScrubInPlace(config, edit, text, triggerSendAfter = false)
        }
    }

    private fun showUndoStatusPill(
        count: Int,
        originalText: String,
        editNode: AccessibilityNodeInfo,
    ) {
        showStatusPill("✓ Scrubbed $count PII • Undo", autoHide = true) {
            undoSuppressedText = originalText
            lastAppliedSanitizedText = ""
            lastObservedText = originalText
            val freshEdit = findFocusedEditable(rootInActiveWindow) ?: editNode
            val args = Bundle().apply {
                putCharSequence(
                    AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE,
                    originalText,
                )
            }
            freshEdit.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
            hideStatusPill()
        }
    }

    private fun showStatusPill(
        label: String,
        autoHide: Boolean,
        onClick: () -> Unit,
    ) {
        val wm = windowManager ?: return
        pendingHideStatusPill?.let { handler.removeCallbacks(it) }
        pendingHideStatusPill = null

        val existing = statusPillView
        if (existing != null) {
            existing.text = label
            existing.setOnClickListener { onClick() }
        } else {
            val bg = GradientDrawable().apply {
                setColor(Color.parseColor("#EE10B981"))
                cornerRadius = 48f
            }
            val pill = TextView(this).apply {
                text = label
                setTextColor(Color.parseColor("#0B0F14"))
                textSize = 13f
                typeface = Typeface.DEFAULT_BOLD
                setPadding(36, 18, 36, 18)
                background = bg
                elevation = 12f
                setOnClickListener { onClick() }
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
                statusPillView = pill
            } catch (_: Exception) {
                statusPillView = null
            }
        }

        if (autoHide) {
            val hideTask = Runnable { hideStatusPill() }
            pendingHideStatusPill = hideTask
            handler.postDelayed(hideTask, UNDO_PILL_DURATION_MS)
        }
    }

    private fun hideSendOverlay() {
        val wm = windowManager ?: return
        val view = sendOverlayView ?: return
        try {
            wm.removeView(view)
        } catch (_: Exception) {
            // Already detached.
        } finally {
            sendOverlayView = null
            sendOverlayRect = null
        }
    }

    private fun hideStatusPill() {
        pendingHideStatusPill?.let { handler.removeCallbacks(it) }
        pendingHideStatusPill = null
        val wm = windowManager ?: return
        val view = statusPillView ?: return
        try {
            wm.removeView(view)
        } catch (_: Exception) {
            // Already detached.
        } finally {
            statusPillView = null
        }
    }

    private fun clearAllOverlays() {
        cancelPendingScans()
        hideSendOverlay()
        hideStatusPill()
    }

    override fun onInterrupt() {
        clearAllOverlays()
    }

    override fun onDestroy() {
        clearAllOverlays()
        executor.shutdownNow()
        super.onDestroy()
    }
}
