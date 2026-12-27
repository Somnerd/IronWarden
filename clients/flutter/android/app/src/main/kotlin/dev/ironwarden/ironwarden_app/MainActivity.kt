package dev.ironwarden.ironwarden_app

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.provider.Settings
import android.text.TextUtils
import android.view.inputmethod.InputMethodManager
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

class MainActivity : FlutterActivity() {
    private val channelName = "dev.ironwarden.app/hooks"
    private var pendingScrubText: String? = null

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        captureScrubExtra(intent)
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        captureScrubExtra(intent)

        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, channelName)
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "syncRuntimeState" -> {
                        val running = call.argument<Boolean>("running") ?: false
                        val port = call.argument<Int>("port") ?: 8080
                        val token = call.argument<String>("localToken") ?: ""
                        val liveGuard = call.argument<Boolean>("liveGuardEnabled") ?: true
                        getSharedPreferences(LoopbackScrubClient.PREFS_NAME, Context.MODE_PRIVATE)
                            .edit()
                            .putBoolean(LoopbackScrubClient.KEY_RUNNING, running)
                            .putInt(LoopbackScrubClient.KEY_PORT, port)
                            .putString(LoopbackScrubClient.KEY_TOKEN, token)
                            .putBoolean(LoopbackScrubClient.KEY_LIVE_GUARD, liveGuard)
                            .apply()
                        if (running) {
                            IronWardenKeepAliveService.start(this)
                        } else {
                            IronWardenKeepAliveService.stop(this)
                        }
                        result.success(null)
                    }
                    "hasLiveGuardService" -> {
                        result.success(true)
                    }
                    "isAccessibilityEnabled" -> {
                        result.success(isIronWardenAccessibilityEnabled())
                    }
                    "openAccessibilitySettings" -> {
                        startActivity(
                            Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS).apply {
                                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            },
                        )
                        result.success(null)
                    }
                    "isShieldKeyboardEnabled" -> {
                        val imm = getSystemService(Context.INPUT_METHOD_SERVICE) as InputMethodManager
                        val enabled = imm.enabledInputMethodList.any {
                            it.packageName == packageName
                        }
                        result.success(enabled)
                    }
                    "openInputMethodSettings" -> {
                        startActivity(
                            Intent(Settings.ACTION_INPUT_METHOD_SETTINGS).apply {
                                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            },
                        )
                        result.success(null)
                    }
                    "showInputMethodPicker" -> {
                        val imm = getSystemService(Context.INPUT_METHOD_SERVICE) as InputMethodManager
                        imm.showInputMethodPicker()
                        result.success(null)
                    }
                    "consumeInitialScrubText" -> {
                        val value = pendingScrubText
                        pendingScrubText = null
                        result.success(value)
                    }
                    else -> result.notImplemented()
                }
            }
    }

    private fun isIronWardenAccessibilityEnabled(): Boolean {
        val expected = ComponentName(this, IronWardenAccessibilityService::class.java)
            .flattenToString()
        val enabled = Settings.Secure.getString(
            contentResolver,
            Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
        ) ?: return false
        val splitter = TextUtils.SimpleStringSplitter(':')
        splitter.setString(enabled)
        while (splitter.hasNext()) {
            if (splitter.next().equals(expected, ignoreCase = true)) {
                return true
            }
        }
        return false
    }

    private fun captureScrubExtra(source: Intent?) {
        val extra = source?.getStringExtra(LoopbackScrubClient.EXTRA_INITIAL_SCRUB_TEXT)
        if (!extra.isNullOrEmpty()) {
            pendingScrubText = extra
        }
    }
}
