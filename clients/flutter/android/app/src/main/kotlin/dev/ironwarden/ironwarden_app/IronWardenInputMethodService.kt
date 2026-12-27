package dev.ironwarden.ironwarden_app

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.inputmethodservice.InputMethodService
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.KeyEvent
import android.view.View
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.ExtractedTextRequest
import android.view.inputmethod.InputMethodManager
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import java.util.concurrent.Executors

/**
 * Play-Store-safe IronWarden Privacy Shield Keyboard (InputMethodService).
 * Works across ChatGPT, Claude, Gemini, WhatsApp, Gmail, and every native Android app
 * with zero AccessibilityService permission: scrubs the active input field in-place
 * via the local on-device Rust engine before you press Send.
 */
class IronWardenInputMethodService : InputMethodService() {
    private val executor = Executors.newSingleThreadExecutor()
    private val mainHandler = Handler(Looper.getMainLooper())

    private var shifted = false
    private var symbolsMode = false
    private var greekMode = false
    private var autoScrubOnEnter = true

    private var rootLayout: LinearLayout? = null
    private var keysContainer: LinearLayout? = null
    private var statusBadge: TextView? = null
    private var autoPill: TextView? = null
    private var langButton: TextView? = null

    private val enRows = listOf(
        listOf("q", "w", "e", "r", "t", "y", "u", "i", "o", "p"),
        listOf("a", "s", "d", "f", "g", "h", "j", "k", "l"),
        listOf("SHIFT", "z", "x", "c", "v", "b", "n", "m", "DEL"),
    )

    private val elRows = listOf(
        listOf(";", "ς", "ε", "ρ", "τ", "υ", "θ", "ι", "ο", "π"),
        listOf("α", "σ", "δ", "φ", "γ", "η", "ξ", "κ", "λ"),
        listOf("SHIFT", "ζ", "χ", "ψ", "ω", "β", "ν", "μ", "DEL"),
    )

    private val symRows = listOf(
        listOf("1", "2", "3", "4", "5", "6", "7", "8", "9", "0"),
        listOf("@", "#", "$", "_", "&", "-", "+", "(", ")", "/"),
        listOf("ABC", "*", "\"", "'", ":", ";", "!", "?", "DEL"),
    )

    override fun onCreateInputView(): View {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#0B1220"))
            setPadding(dp(4), dp(6), dp(4), dp(8))
        }
        rootLayout = root

        // Top IronWarden Shield Toolbar
        val toolbar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(4), dp(2), dp(4), dp(6))
        }

        val badge = makeToolbarPill("SHIELD", "#1E293B", "#34D399")
        statusBadge = badge
        toolbar.addView(badge, LinearLayout.LayoutParams(0, dp(34), 1.0f).apply {
            marginEnd = dp(4)
        })

        val scrubBtn = makeToolbarPill("Scrub Field", "#059669", "#FFFFFF").apply {
            setOnClickListener { scrubCurrentField(sendAfter = false) }
        }
        toolbar.addView(scrubBtn, LinearLayout.LayoutParams(0, dp(34), 1.35f).apply {
            marginEnd = dp(4)
        })

        val restoreBtn = makeToolbarPill("Restore", "#1E293B", "#E2E8F0").apply {
            setOnClickListener { restoreFieldOrClipboard() }
        }
        toolbar.addView(restoreBtn, LinearLayout.LayoutParams(0, dp(34), 0.95f).apply {
            marginEnd = dp(4)
        })

        val autoBtn = makeToolbarPill("Auto: ON", "#065F46", "#A7F3D0").apply {
            setOnClickListener {
                autoScrubOnEnter = !autoScrubOnEnter
                refreshToolbarState()
            }
        }
        autoPill = autoBtn
        toolbar.addView(autoBtn, LinearLayout.LayoutParams(0, dp(34), 0.95f).apply {
            marginEnd = dp(4)
        })

        val switchKbBtn = makeToolbarPill("KB", "#334155", "#F8FAFC").apply {
            setOnClickListener {
                val imm = getSystemService(Context.INPUT_METHOD_SERVICE) as InputMethodManager
                imm.showInputMethodPicker()
            }
        }
        toolbar.addView(switchKbBtn, LinearLayout.LayoutParams(dp(40), dp(34)))

        root.addView(toolbar)

        val keysBox = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        keysContainer = keysBox
        root.addView(keysBox)

        rebuildKeys()
        refreshToolbarState()
        return root
    }

    override fun onStartInputView(info: EditorInfo?, restarting: Boolean) {
        super.onStartInputView(info, restarting)
        refreshToolbarState()
    }

    private fun refreshToolbarState() {
        val cfg = LoopbackScrubClient.readConfig(this)
        statusBadge?.apply {
            text = if (cfg.running) "SHIELD ON" else "PAUSED"
            setTextColor(Color.parseColor(if (cfg.running) "#34D399" else "#FBBF24"))
        }
        autoPill?.apply {
            text = if (autoScrubOnEnter) "Auto: ON" else "Auto: OFF"
            background = pillDrawable(if (autoScrubOnEnter) "#065F46" else "#1E293B", 8)
            setTextColor(Color.parseColor(if (autoScrubOnEnter) "#A7F3D0" else "#94A3B8"))
        }
        langButton?.text = if (greekMode) "ΕΛ" else "EN"
    }

    private fun rebuildKeys() {
        val container = keysContainer ?: return
        container.removeAllViews()

        val rows = when {
            symbolsMode -> symRows
            greekMode -> elRows
            else -> enRows
        }

        for (row in rows) {
            val rowView = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER
            }
            for (token in row) {
                val weight = when (token) {
                    "SHIFT", "DEL", "ABC" -> 1.45f
                    else -> 1.0f
                }
                val label = when (token) {
                    "SHIFT" -> if (shifted) "▲" else "△"
                    "DEL" -> "⌫"
                    "ABC" -> "ABC"
                    else -> if (shifted && !symbolsMode) token.uppercase() else token
                }
                val bg = when (token) {
                    "SHIFT" -> if (shifted) "#059669" else "#1E293B"
                    "DEL", "ABC" -> "#1E293B"
                    else -> "#17253D"
                }
                val key = makeKeyView(label, bg).apply {
                    setOnClickListener { handleKeyTap(token) }
                }
                rowView.addView(
                    key,
                    LinearLayout.LayoutParams(0, dp(42), weight).apply {
                        setMargins(dp(2), dp(2), dp(2), dp(2))
                    },
                )
            }
            container.addView(rowView)
        }

        // Bottom row: 123 | EN/ΕΛ | , | Space | . | Send/Enter
        val bottomRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
        }
        val symKey = makeKeyView(if (symbolsMode) "ABC" else "123", "#1E293B").apply {
            setOnClickListener {
                symbolsMode = !symbolsMode
                rebuildKeys()
            }
        }
        bottomRow.addView(symKey, keyParams(1.25f))

        val langKey = makeKeyView(if (greekMode) "ΕΛ" else "EN", "#1E293B").apply {
            setOnClickListener {
                greekMode = !greekMode
                symbolsMode = false
                rebuildKeys()
                refreshToolbarState()
            }
        }
        langButton = langKey
        bottomRow.addView(langKey, keyParams(1.0f))

        val commaKey = makeKeyView(",", "#17253D").apply {
            setOnClickListener { currentInputConnection?.commitText(",", 1) }
        }
        bottomRow.addView(commaKey, keyParams(0.8f))

        val spaceKey = makeKeyView("IronWarden Space", "#17253D").apply {
            textSize = 12f
            setTextColor(Color.parseColor("#94A3B8"))
            setOnClickListener { currentInputConnection?.commitText(" ", 1) }
        }
        bottomRow.addView(spaceKey, keyParams(3.8f))

        val dotKey = makeKeyView(".", "#17253D").apply {
            setOnClickListener { currentInputConnection?.commitText(".", 1) }
        }
        bottomRow.addView(dotKey, keyParams(0.8f))

        val enterKey = makeKeyView("↵", "#059669").apply {
            setOnClickListener {
                if (autoScrubOnEnter) {
                    scrubCurrentField(sendAfter = true)
                } else {
                    dispatchEnterAction()
                }
            }
        }
        bottomRow.addView(enterKey, keyParams(1.45f))

        container.addView(bottomRow)
    }

    private fun handleKeyTap(token: String) {
        val ic = currentInputConnection ?: return
        when (token) {
            "SHIFT" -> {
                shifted = !shifted
                rebuildKeys()
            }
            "DEL" -> {
                ic.deleteSurroundingText(1, 0)
            }
            "ABC" -> {
                symbolsMode = false
                rebuildKeys()
            }
            else -> {
                val out = if (shifted && !symbolsMode) token.uppercase() else token
                ic.commitText(out, 1)
                if (shifted) {
                    shifted = false
                    rebuildKeys()
                }
            }
        }
    }

    private fun readFullFieldText(): String? {
        val ic = currentInputConnection ?: return null
        val extracted = ic.getExtractedText(ExtractedTextRequest(), 0)
        if (extracted != null && extracted.text != null) {
            return extracted.text.toString()
        }
        val before = ic.getTextBeforeCursor(8192, 0)?.toString() ?: ""
        val after = ic.getTextAfterCursor(8192, 0)?.toString() ?: ""
        return before + after
    }

    private fun replaceFullFieldText(oldText: String, newText: String) {
        val ic = currentInputConnection ?: return
        ic.beginBatchEdit()
        try {
            val extracted = ic.getExtractedText(ExtractedTextRequest(), 0)
            if (extracted != null && extracted.text != null) {
                ic.setSelection(0, extracted.text.length)
                ic.commitText(newText, 1)
            } else {
                val beforeLen = ic.getTextBeforeCursor(8192, 0)?.length ?: oldText.length
                val afterLen = ic.getTextAfterCursor(8192, 0)?.length ?: 0
                ic.deleteSurroundingText(beforeLen, afterLen)
                ic.commitText(newText, 1)
            }
        } finally {
            ic.endBatchEdit()
        }
    }

    private fun scrubCurrentField(sendAfter: Boolean) {
        val config = LoopbackScrubClient.readConfig(this)
        val raw = readFullFieldText() ?: ""
        if (raw.isBlank()) {
            if (sendAfter) dispatchEnterAction()
            return
        }
        if (!config.running || config.localToken.isEmpty()) {
            Toast.makeText(
                this,
                "IronWarden Shield is paused — open app to turn ON.",
                Toast.LENGTH_SHORT,
            ).show()
            if (sendAfter) dispatchEnterAction()
            return
        }

        executor.execute {
            val res = LoopbackScrubClient.scrub(config, raw, previewOnly = false)
            mainHandler.post {
                if (res.ok && res.sanitizedText != raw) {
                    replaceFullFieldText(raw, res.sanitizedText)
                    Toast.makeText(
                        this,
                        "IronWarden scrubbed ${res.redactionCount} PII item(s).",
                        Toast.LENGTH_SHORT,
                    ).show()
                } else if (!sendAfter) {
                    Toast.makeText(
                        this,
                        if (res.ok) "No PII detected in input." else "IronWarden unavailable — reopen app.",
                        Toast.LENGTH_SHORT,
                    ).show()
                }
                if (sendAfter) {
                    dispatchEnterAction()
                }
            }
        }
    }

    private fun restoreFieldOrClipboard() {
        val config = LoopbackScrubClient.readConfig(this)
        if (!config.running || config.localToken.isEmpty()) {
            Toast.makeText(this, "IronWarden Shield is paused.", Toast.LENGTH_SHORT).show()
            return
        }
        val fieldText = readFullFieldText() ?: ""
        val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clipText = clipboard.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString() ?: ""

        val useField = fieldText.contains("[") && fieldText.contains("]")
        val sourceText = if (useField) fieldText else clipText
        if (sourceText.isBlank()) {
            Toast.makeText(this, "Copy an AI reply with [NAME_1] tokens first.", Toast.LENGTH_SHORT).show()
            return
        }

        executor.execute {
            val restored = LoopbackScrubClient.restore(config, sourceText)
            mainHandler.post {
                if (useField) {
                    replaceFullFieldText(fieldText, restored)
                    Toast.makeText(this, "Restored tokens in field.", Toast.LENGTH_SHORT).show()
                } else {
                    clipboard.setPrimaryClip(ClipData.newPlainText("IronWarden Restored", restored))
                    Toast.makeText(this, "Restored clipboard text.", Toast.LENGTH_SHORT).show()
                }
            }
        }
    }

    private fun dispatchEnterAction() {
        val ic = currentInputConnection ?: return
        val imeAction = currentInputEditorInfo?.imeOptions?.and(EditorInfo.IME_MASK_ACTION)
            ?: EditorInfo.IME_ACTION_NONE
        if (imeAction != EditorInfo.IME_ACTION_NONE && imeAction != EditorInfo.IME_ACTION_UNSPECIFIED) {
            ic.performEditorAction(imeAction)
        } else {
            ic.sendKeyEvent(KeyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_ENTER))
            ic.sendKeyEvent(KeyEvent(KeyEvent.ACTION_UP, KeyEvent.KEYCODE_ENTER))
        }
    }

    private fun makeToolbarPill(label: String, bgHex: String, fgHex: String): TextView {
        return TextView(this).apply {
            text = label
            textSize = 11.5f
            setTypeface(Typeface.DEFAULT_BOLD)
            setTextColor(Color.parseColor(fgHex))
            gravity = Gravity.CENTER
            background = pillDrawable(bgHex, 8)
            isSingleLine = true
        }
    }

    private fun makeKeyView(label: String, bgHex: String): TextView {
        return TextView(this).apply {
            text = label
            textSize = 16f
            setTypeface(Typeface.DEFAULT_BOLD)
            setTextColor(Color.parseColor("#F8FAFC"))
            gravity = Gravity.CENTER
            background = pillDrawable(bgHex, 7)
        }
    }

    private fun keyParams(weight: Float): LinearLayout.LayoutParams {
        return LinearLayout.LayoutParams(0, dp(42), weight).apply {
            setMargins(dp(2), dp(3), dp(2), dp(2))
        }
    }

    private fun pillDrawable(bgHex: String, radiusDp: Int): GradientDrawable {
        return GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = dp(radiusDp).toFloat()
            setColor(Color.parseColor(bgHex))
        }
    }

    private fun dp(value: Int): Int {
        return (value * resources.displayMetrics.density).toInt()
    }

    override fun onDestroy() {
        executor.shutdownNow()
        super.onDestroy()
    }
}
