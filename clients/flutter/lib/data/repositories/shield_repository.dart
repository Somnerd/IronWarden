import 'package:flutter/foundation.dart';
import 'package:path_provider/path_provider.dart';
import 'package:shared_preferences/shared_preferences.dart';

import '../../domain/models/shield_models.dart';
import '../services/android_hooks_service.dart';
import '../services/desktop_autowire_service.dart';
import '../services/keystore_secret_service.dart';
import '../services/shield_engine_service.dart';
import '../services/shielded_chat_service.dart';

typedef DataDirResolver = Future<String> Function();

class ShieldRepository {
  ShieldRepository({
    ShieldEngineService? engine,
    SecretVaultService? vault,
    DesktopAutoWireService? desktopAutoWire,
    AndroidHooksService? androidHooks,
    ShieldedChatService? chatService,
    DataDirResolver? dataDirResolver,
  })  : _engine = engine ?? createDefaultShieldEngineService(),
        _vault = vault ?? KeystoreSecretVaultService(),
        _desktopAutoWire = desktopAutoWire ?? createDesktopAutoWireService(),
        _androidHooks = androidHooks ?? AndroidHooksService(),
        _chatService = chatService ?? ShieldedChatService(),
        _dataDirResolver = dataDirResolver ?? _defaultDataDirResolver;

  static const _prefEnabled = 'iw_enabled';
  static const _prefPreset = 'iw_preset';
  static const _prefLiveGuard = 'iw_android_live_guard';
  static const _prefWindowsVpnProxy = 'iw_windows_vpn_proxy';
  static const _prefCustomAiHosts = 'iw_custom_ai_hosts';

  final ShieldEngineService _engine;
  final SecretVaultService _vault;
  final DesktopAutoWireService _desktopAutoWire;
  final AndroidHooksService _androidHooks;
  final ShieldedChatService _chatService;
  final DataDirResolver _dataDirResolver;

  String? _cachedLocalToken;
  int _cachedPort = 8080;

  bool get isAndroidPlatform => _androidHooks.isAndroidPlatform;
  bool get isDesktopAutoWireSupported => _desktopAutoWire.isSupported;
  bool get isWindowsSystemProxySupported =>
      _desktopAutoWire.isWindowsSystemProxySupported;
  String? get activeLocalToken => _cachedLocalToken;
  int get activePort => _cachedPort;

  static Future<String> _defaultDataDirResolver() async {
    if (kIsWeb) return 'web';
    final dir = await getApplicationSupportDirectory();
    return dir.path;
  }

  Future<
      ({
        bool enabled,
        String preset,
        bool liveGuard,
        bool windowsVpnProxy,
        List<String> customAiHosts,
      })> loadPrefs() async {
    final prefs = await SharedPreferences.getInstance();
    return (
      enabled: prefs.getBool(_prefEnabled) ?? false,
      preset: prefs.getString(_prefPreset) ?? 'full_sovereign',
      liveGuard: prefs.getBool(_prefLiveGuard) ?? false,
      windowsVpnProxy: prefs.getBool(_prefWindowsVpnProxy) ?? false,
      customAiHosts: prefs.getStringList(_prefCustomAiHosts) ?? const [],
    );
  }

  Future<void> saveCustomAiHosts(List<String> hosts) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setStringList(_prefCustomAiHosts, hosts);
  }

  Future<
      ({
        ShieldStatusSnapshot status,
        List<AutoWireStatus> autoWire,
        WindowsProxyState windowsProxy,
      })> enableShield({
    required String preset,
    required bool liveGuardEnabled,
    bool autoEnableWindowsProxy = false,
    List<String> customAiHosts = const [],
  }) async {
    final dataDir = await _dataDirResolver();
    final storedPepper = await _vault.readPepperHex();
    final storedToken = await _vault.readLocalToken();

    final snapshot = await _engine.startShield(
      dataDir: dataDir,
      pepperHex: storedPepper,
      localToken: storedToken,
      preset: preset,
      enableMitmProxy: _desktopAutoWire.isSupported,
      customAiHosts: customAiHosts,
    );

    if (snapshot.running) {
      if (storedPepper == null && snapshot.pepperHex != null) {
        await _vault.writePepperHex(snapshot.pepperHex!);
      }
      if (storedToken == null && snapshot.localToken != null) {
        await _vault.writeLocalToken(snapshot.localToken!);
      }
      _cachedLocalToken = snapshot.localToken ?? storedToken;
      _cachedPort = snapshot.port > 0 ? snapshot.port : 8080;

      final prefs = await SharedPreferences.getInstance();
      await prefs.setBool(_prefEnabled, true);
      await prefs.setString(_prefPreset, snapshot.activePreset);

      await _androidHooks.syncRuntimeState(
        running: true,
        port: _cachedPort,
        localToken: _cachedLocalToken ?? '',
        liveGuardEnabled: liveGuardEnabled,
      );

      final autoWire = await _desktopAutoWire.applyOnToggle(
        port: _cachedPort,
        localToken: _cachedLocalToken ?? '',
      );

      var winProxy = await _desktopAutoWire.inspectWindowsProxy(
        pacUrl: snapshot.pacUrl,
        caCertPath: snapshot.caCertPath,
      );
      if (autoEnableWindowsProxy &&
          winProxy.supported &&
          winProxy.caTrusted &&
          snapshot.pacUrl != null) {
        winProxy = await _desktopAutoWire.setWindowsSystemProxy(
          enable: true,
          pacUrl: snapshot.pacUrl!,
          caCertPath: snapshot.caCertPath,
        );
      }

      return (status: snapshot, autoWire: autoWire, windowsProxy: winProxy);
    }

    return (
      status: snapshot,
      autoWire: const <AutoWireStatus>[],
      windowsProxy: const WindowsProxyState(
        supported: false,
        caTrusted: false,
        systemProxyEnabled: false,
      ),
    );
  }

  Future<
      ({
        ShieldStatusSnapshot status,
        List<AutoWireStatus> autoWire,
        WindowsProxyState windowsProxy,
      })> disableShield({bool preserveAutoStartPref = false}) async {
    final snapshot = await _engine.stopShield();
    if (!preserveAutoStartPref) {
      final prefs = await SharedPreferences.getInstance();
      await prefs.setBool(_prefEnabled, false);
    }

    await _androidHooks.syncRuntimeState(
      running: false,
      port: _cachedPort,
      localToken: '',
      liveGuardEnabled: false,
    );
    final autoWire = await _desktopAutoWire.restoreOnToggleOff();
    final winProxy = await _desktopAutoWire.inspectWindowsProxy();
    return (status: snapshot, autoWire: autoWire, windowsProxy: winProxy);
  }

  Future<ShieldStatusSnapshot> refreshStatus() async {
    final snapshot = await _engine.getStatus();
    if (snapshot.running) {
      if (snapshot.port > 0) _cachedPort = snapshot.port;
      if (snapshot.localToken != null && snapshot.localToken!.isNotEmpty) {
        _cachedLocalToken = snapshot.localToken;
      }
    }
    return snapshot;
  }

  Future<String> selectPreset(String presetId) async {
    final active = await _engine.setPreset(presetId);
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString(_prefPreset, active);
    return active;
  }

  Future<ScrubOutcome> scrubText(String text) => _engine.scrubText(text);

  Future<String> restoreText(String text) => _engine.restoreText(text);

  Future<AuditVerificationStatus> verifyAudit() => _engine.verifyAudit();

  Future<void> setLiveGuardEnabled({
    required bool enabled,
    required bool shieldRunning,
  }) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setBool(_prefLiveGuard, enabled);
    await _androidHooks.syncRuntimeState(
      running: shieldRunning,
      port: _cachedPort,
      localToken: _cachedLocalToken ?? '',
      liveGuardEnabled: enabled,
    );
  }

  Future<bool> hasLiveGuardService() => _androidHooks.hasLiveGuardService();

  Future<bool> isAccessibilityEnabled() =>
      _androidHooks.isAccessibilityEnabled();

  Future<void> openAccessibilitySettings() =>
      _androidHooks.openAccessibilitySettings();

  Future<String?> consumeInitialScrubText() =>
      _androidHooks.consumeInitialScrubText();

  Future<bool> isShieldKeyboardEnabled() =>
      _androidHooks.isShieldKeyboardEnabled();

  Future<void> openInputMethodSettings() =>
      _androidHooks.openInputMethodSettings();

  Future<void> showInputMethodPicker() =>
      _androidHooks.showInputMethodPicker();

  Future<WindowsProxyState> inspectWindowsProxy({
    String? pacUrl,
    String? caCertPath,
  }) =>
      _desktopAutoWire.inspectWindowsProxy(
        pacUrl: pacUrl,
        caCertPath: caCertPath,
      );

  Future<WindowsProxyState> installLocalCaCert(
    String caCertPath, {
    String? pacUrl,
  }) =>
      _desktopAutoWire.installLocalCaCert(caCertPath, pacUrl: pacUrl);

  Future<WindowsProxyState> setWindowsSystemProxy({
    required bool enable,
    required String pacUrl,
    String? caCertPath,
  }) async {
    final state = await _desktopAutoWire.setWindowsSystemProxy(
      enable: enable,
      pacUrl: pacUrl,
      caCertPath: caCertPath,
    );
    final prefs = await SharedPreferences.getInstance();
    await prefs.setBool(_prefWindowsVpnProxy, state.systemProxyEnabled);
    return state;
  }

  Future<String> sendShieldedChat({
    required String targetUrl,
    required String model,
    required String userMessage,
    String upstreamApiKey = '',
    List<Map<String, String>> history = const [],
  }) async {
    final token = _cachedLocalToken ?? await _vault.readLocalToken() ?? '';
    return _chatService.sendMessage(
      port: _cachedPort,
      localToken: token,
      targetUrl: targetUrl,
      model: model,
      userMessage: userMessage,
      upstreamApiKey: upstreamApiKey,
      history: history,
    );
  }
}
