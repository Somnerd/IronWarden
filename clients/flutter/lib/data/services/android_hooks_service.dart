import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

class AndroidHooksService {
  AndroidHooksService({MethodChannel? channel})
      : _channel = channel ?? const MethodChannel('dev.ironwarden.app/hooks');

  final MethodChannel _channel;

  bool get isAndroidPlatform =>
      !kIsWeb && defaultTargetPlatform == TargetPlatform.android;

  Future<void> syncRuntimeState({
    required bool running,
    required int port,
    required String localToken,
    required bool liveGuardEnabled,
  }) async {
    if (!isAndroidPlatform) return;
    try {
      await _channel.invokeMethod<void>('syncRuntimeState', {
        'running': running,
        'port': port,
        'localToken': localToken,
        'liveGuardEnabled': liveGuardEnabled,
      });
    } on MissingPluginException {
      // Ignored in tests or non-Android hosts.
    }
  }

  Future<bool> hasLiveGuardService() async {
    if (!isAndroidPlatform) return false;
    try {
      final result = await _channel.invokeMethod<bool>('hasLiveGuardService');
      return result ?? false;
    } on MissingPluginException {
      return false;
    }
  }

  Future<bool> isAccessibilityEnabled() async {
    if (!isAndroidPlatform) return false;
    try {
      final result = await _channel.invokeMethod<bool>('isAccessibilityEnabled');
      return result ?? false;
    } on MissingPluginException {
      return false;
    }
  }

  Future<void> openAccessibilitySettings() async {
    if (!isAndroidPlatform) return;
    try {
      await _channel.invokeMethod<void>('openAccessibilitySettings');
    } on MissingPluginException {
      // Ignored in tests.
    }
  }

  Future<String?> consumeInitialScrubText() async {
    if (!isAndroidPlatform) return null;
    try {
      return await _channel.invokeMethod<String>('consumeInitialScrubText');
    } on MissingPluginException {
      return null;
    }
  }

  Future<bool> isShieldKeyboardEnabled() async {
    if (!isAndroidPlatform) return false;
    try {
      final result =
          await _channel.invokeMethod<bool>('isShieldKeyboardEnabled');
      return result ?? false;
    } on MissingPluginException {
      return false;
    }
  }

  Future<void> openInputMethodSettings() async {
    if (!isAndroidPlatform) return;
    try {
      await _channel.invokeMethod<void>('openInputMethodSettings');
    } on MissingPluginException {
      // Ignored in tests.
    }
  }

  Future<void> showInputMethodPicker() async {
    if (!isAndroidPlatform) return;
    try {
      await _channel.invokeMethod<void>('showInputMethodPicker');
    } on MissingPluginException {
      // Ignored in tests.
    }
  }
}
