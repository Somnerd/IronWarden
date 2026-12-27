import 'dart:async';
import 'package:flutter/foundation.dart';

import '../../../../data/repositories/shield_repository.dart';
import '../../../../domain/models/shield_models.dart';

class ShieldViewModel extends ChangeNotifier {
  ShieldViewModel({required ShieldRepository repository})
      : _repo = repository;

  final ShieldRepository _repo;

  ShieldStatusSnapshot _status = const ShieldStatusSnapshot(
    running: false,
    version: '1.4.0',
  );
  ShieldStatusSnapshot get status => _status;

  bool _isBusy = false;
  bool get isBusy => _isBusy;

  bool _isScrubbing = false;
  bool get isScrubbing => _isScrubbing;

  bool _isVerifyingAudit = false;
  bool get isVerifyingAudit => _isVerifyingAudit;

  bool _isSendingChat = false;
  bool get isSendingChat => _isSendingChat;

  String _selectedPreset = 'full_sovereign';
  String get selectedPreset => _selectedPreset;

  bool _liveGuardEnabled = false;
  bool get liveGuardEnabled => _liveGuardEnabled;

  bool _hasLiveGuardService = false;
  bool get hasLiveGuardService => _hasLiveGuardService;

  bool _accessibilityServiceActive = false;
  bool get accessibilityServiceActive => _accessibilityServiceActive;

  bool _shieldKeyboardEnabled = false;
  bool get shieldKeyboardEnabled => _shieldKeyboardEnabled;

  bool _windowsVpnProxyPref = false;
  List<String> _customAiHosts = const [];
  List<String> get customAiHosts => List.unmodifiable(_customAiHosts);

  WindowsProxyState _windowsProxy = const WindowsProxyState(
    supported: false,
    caTrusted: false,
    systemProxyEnabled: false,
  );
  WindowsProxyState get windowsProxy => _windowsProxy;

  String? _errorBanner;
  String? get errorBanner => _errorBanner;

  String? _initialScrubInput;
  String? get initialScrubInput => _initialScrubInput;

  ScrubOutcome? _lastScrubOutcome;
  ScrubOutcome? get lastScrubOutcome => _lastScrubOutcome;

  String _lastRestoredText = '';
  String get lastRestoredText => _lastRestoredText;

  AuditVerificationStatus? _auditStatus;
  AuditVerificationStatus? get auditStatus => _auditStatus;

  List<AutoWireStatus> _autoWireStatuses = const [];
  List<AutoWireStatus> get autoWireStatuses => _autoWireStatuses;

  final List<ChatMessageItem> _chatMessages = [];
  List<ChatMessageItem> get chatMessages => List.unmodifiable(_chatMessages);

  Timer? _pollTimer;

  bool get isAndroidPlatform => _repo.isAndroidPlatform;
  bool get isDesktopAutoWireSupported => _repo.isDesktopAutoWireSupported;
  bool get isWindowsSystemProxySupported =>
      _repo.isWindowsSystemProxySupported;
  String? get activeLocalToken => _repo.activeLocalToken;
  int get activePort => _repo.activePort;

  Future<void> initialize() async {
    final prefs = await _repo.loadPrefs();
    _selectedPreset = prefs.preset;
    _liveGuardEnabled = prefs.liveGuard;
    _windowsVpnProxyPref = prefs.windowsVpnProxy;
    _customAiHosts = List<String>.from(prefs.customAiHosts);
    _hasLiveGuardService = await _repo.hasLiveGuardService();
    _accessibilityServiceActive = _hasLiveGuardService
        ? await _repo.isAccessibilityEnabled()
        : false;
    _shieldKeyboardEnabled = await _repo.isShieldKeyboardEnabled();
    _windowsProxy = await _repo.inspectWindowsProxy();
    _initialScrubInput = await _repo.consumeInitialScrubText();
    notifyListeners();

    if (prefs.enabled) {
      await toggleShield(true);
    }
  }

  Future<void> refreshPlatformHookState() async {
    _hasLiveGuardService = await _repo.hasLiveGuardService();
    _accessibilityServiceActive = _hasLiveGuardService
        ? await _repo.isAccessibilityEnabled()
        : false;
    _shieldKeyboardEnabled = await _repo.isShieldKeyboardEnabled();
    if (_repo.isWindowsSystemProxySupported) {
      _windowsProxy = await _repo.inspectWindowsProxy(
        pacUrl: _status.pacUrl,
        caCertPath: _status.caCertPath,
      );
    }
    notifyListeners();
  }

  Future<void> toggleShield(bool enable) async {
    if (_isBusy) return;
    _isBusy = true;
    _errorBanner = null;
    notifyListeners();

    try {
      if (enable) {
        final result = await _repo.enableShield(
          preset: _selectedPreset,
          liveGuardEnabled: _liveGuardEnabled,
          autoEnableWindowsProxy: _windowsVpnProxyPref,
          customAiHosts: _customAiHosts,
        );
        _status = result.status;
        _autoWireStatuses = result.autoWire;
        _windowsProxy = result.windowsProxy;
        if (_status.running) {
          _selectedPreset = _status.activePreset;
          _startPolling();
        } else {
          _errorBanner = _status.errorMessage ?? 'Failed to start on-device shield.';
        }
      } else {
        _stopPolling();
        final result = await _repo.disableShield();
        _status = result.status;
        _autoWireStatuses = result.autoWire;
        _windowsProxy = result.windowsProxy;
      }
    } catch (e) {
      _errorBanner = e.toString();
    } finally {
      _isBusy = false;
      notifyListeners();
    }
  }

  Future<void> selectPreset(String presetId) async {
    _selectedPreset = presetId;
    _errorBanner = null;
    notifyListeners();

    if (!_status.running) return;
    try {
      final active = await _repo.selectPreset(presetId);
      _selectedPreset = active;
      await _refreshStatusQuietly();
    } catch (e) {
      _errorBanner = e.toString();
      notifyListeners();
    }
  }

  Future<void> scrubNow(String text) async {
    if (text.trim().isEmpty) return;
    _isScrubbing = true;
    _errorBanner = null;
    _lastRestoredText = '';
    notifyListeners();

    try {
      if (!_status.running) {
        await toggleShield(true);
        if (!_status.running) return;
      }
      _lastScrubOutcome = await _repo.scrubText(text);
      await _refreshStatusQuietly();
    } catch (e) {
      _errorBanner = e.toString();
    } finally {
      _isScrubbing = false;
      notifyListeners();
    }
  }

  Future<void> restoreNow(String sanitizedText) async {
    if (sanitizedText.trim().isEmpty || !_status.running) return;
    _isScrubbing = true;
    _errorBanner = null;
    notifyListeners();

    try {
      _lastRestoredText = await _repo.restoreText(sanitizedText);
    } catch (e) {
      _errorBanner = e.toString();
    } finally {
      _isScrubbing = false;
      notifyListeners();
    }
  }

  Future<void> runAuditVerify() async {
    if (!_status.running) {
      _errorBanner = 'Enable the shield first to verify the on-device audit chain.';
      notifyListeners();
      return;
    }
    _isVerifyingAudit = true;
    _errorBanner = null;
    notifyListeners();

    try {
      _auditStatus = await _repo.verifyAudit();
    } catch (e) {
      _errorBanner = e.toString();
    } finally {
      _isVerifyingAudit = false;
      notifyListeners();
    }
  }

  Future<void> toggleAndroidLiveGuard(bool enabled) async {
    _liveGuardEnabled = enabled;
    await _repo.setLiveGuardEnabled(
      enabled: enabled,
      shieldRunning: _status.running,
    );
    _accessibilityServiceActive = await _repo.isAccessibilityEnabled();
    notifyListeners();
  }

  Future<void> openAndroidAccessibility() async {
    await _repo.openAccessibilitySettings();
  }

  Future<void> openAndroidKeyboardSettings() async {
    await _repo.openInputMethodSettings();
  }

  Future<void> showAndroidKeyboardPicker() async {
    await _repo.showInputMethodPicker();
  }

  Future<void> installWindowsLocalCa() async {
    if (!_status.running) {
      await toggleShield(true);
      if (!_status.running) return;
    }
    final certPath = _status.caCertPath ?? _windowsProxy.caCertPath;
    if (certPath == null || certPath.isEmpty) {
      _errorBanner = 'Local CA certificate path unavailable. Restart Shield.';
      notifyListeners();
      return;
    }
    _errorBanner = null;
    notifyListeners();
    _windowsProxy = await _repo.installLocalCaCert(
      certPath,
      pacUrl: _status.pacUrl,
    );
    notifyListeners();
  }

  Future<void> toggleWindowsVpnProxy(bool enable) async {
    if (!_status.running && enable) {
      await toggleShield(true);
      if (!_status.running) return;
    }
    final pacUrl = _status.pacUrl ?? _windowsProxy.pacUrl;
    if (pacUrl == null || pacUrl.isEmpty) {
      _errorBanner = 'Local PAC proxy is not running. Turn Shield ON first.';
      notifyListeners();
      return;
    }
    _errorBanner = null;
    _windowsProxy = await _repo.setWindowsSystemProxy(
      enable: enable,
      pacUrl: pacUrl,
      caCertPath: _status.caCertPath,
    );
    _windowsVpnProxyPref = _windowsProxy.systemProxyEnabled;
    notifyListeners();
  }

  Future<ScrubOutcome> scrubForWebAi(String text) async {
    if (!_status.running) {
      await toggleShield(true);
      if (!_status.running) {
        return ScrubOutcome(
          ok: false,
          sanitizedText: text,
          isBlocked: false,
          redactionCount: 0,
          tokenMap: const {},
          errorMessage: 'Shield paused',
        );
      }
    }
    final outcome = await _repo.scrubText(text);
    await _refreshStatusQuietly();
    return outcome;
  }

  Future<void> sendChatMessage({
    required String prompt,
    required String targetUrl,
    required String model,
    String upstreamApiKey = '',
  }) async {
    final trimmed = prompt.trim();
    if (trimmed.isEmpty || _isSendingChat) return;

    if (!_status.running) {
      await toggleShield(true);
      if (!_status.running) return;
    }

    final history = _chatMessages
        .where((m) => !m.isError)
        .map((m) => {'role': m.role, 'content': m.text})
        .toList(growable: false);

    _chatMessages.add(
      ChatMessageItem(role: 'user', text: trimmed, timestamp: DateTime.now()),
    );
    _isSendingChat = true;
    _errorBanner = null;
    notifyListeners();

    try {
      final reply = await _repo.sendShieldedChat(
        targetUrl: targetUrl,
        model: model,
        userMessage: trimmed,
        upstreamApiKey: upstreamApiKey,
        history: history,
      );
      _chatMessages.add(
        ChatMessageItem(
          role: 'assistant',
          text: reply,
          timestamp: DateTime.now(),
        ),
      );
      await _refreshStatusQuietly();
    } catch (e) {
      _chatMessages.add(
        ChatMessageItem(
          role: 'assistant',
          text: e.toString(),
          timestamp: DateTime.now(),
          isError: true,
        ),
      );
    } finally {
      _isSendingChat = false;
      notifyListeners();
    }
  }

  void clearInitialScrubInput() {
    _initialScrubInput = null;
  }

  void _startPolling() {
    _pollTimer?.cancel();
    _pollTimer = Timer.periodic(const Duration(seconds: 3), (_) {
      unawaited(_refreshStatusQuietly());
    });
  }

  void _stopPolling() {
    _pollTimer?.cancel();
    _pollTimer = null;
  }

  Future<void> _refreshStatusQuietly() async {
    if (!_status.running) return;
    try {
      final snap = await _repo.refreshStatus();
      _status = snap;
      notifyListeners();
    } catch (_) {
      // Non-fatal background refresh error.
    }
  }

  static String? normalizeCustomAiHost(String raw) {
    var s = raw.trim().toLowerCase();
    if (s.startsWith('https://')) s = s.substring(8);
    if (s.startsWith('http://')) s = s.substring(7);
    final slashIdx = s.indexOf('/');
    if (slashIdx != -1) s = s.substring(0, slashIdx);
    final portIdx = s.indexOf(':');
    if (portIdx != -1) s = s.substring(0, portIdx);
    s = s.replaceAll(RegExp(r'\.+$'), '').trim();
    if (s.isEmpty || s.length > 253) return null;
    final wildcard = s.startsWith('*.');
    final domain = wildcard ? s.substring(2) : s;
    if (!domain.contains('.') ||
        !RegExp(r'^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$')
            .hasMatch(domain)) {
      return null;
    }
    return wildcard ? '*.$domain' : domain;
  }

  Future<bool> addCustomAiHost(String raw) async {
    final normalized = normalizeCustomAiHost(raw);
    if (normalized == null) {
      _errorBanner = 'Enter a valid domain such as ai.company.com or *.llm.internal';
      notifyListeners();
      return false;
    }
    if (_customAiHosts.contains(normalized)) return true;
    _errorBanner = null;
    _customAiHosts = [..._customAiHosts, normalized];
    await _repo.saveCustomAiHosts(_customAiHosts);
    notifyListeners();
    await _reloadMitmIfRunning();
    return true;
  }

  Future<void> removeCustomAiHost(String host) async {
    if (!_customAiHosts.contains(host)) return;
    _customAiHosts = _customAiHosts.where((h) => h != host).toList();
    await _repo.saveCustomAiHosts(_customAiHosts);
    notifyListeners();
    await _reloadMitmIfRunning();
  }

  Future<void> _reloadMitmIfRunning() async {
    if (!_status.running || _isBusy) return;
    final keepProxy = _windowsProxy.systemProxyEnabled || _windowsVpnProxyPref;
    await toggleShield(false);
    _windowsVpnProxyPref = keepProxy;
    await toggleShield(true);
  }

  Future<void> shutdownForQuit() async {
    _stopPolling();
    if (_status.running || _windowsProxy.systemProxyEnabled) {
      try {
        final result = await _repo.disableShield(preserveAutoStartPref: true);
        _status = result.status;
        _autoWireStatuses = result.autoWire;
        _windowsProxy = result.windowsProxy;
      } catch (_) {
        // Best-effort clean shutdown so OS proxy settings are always restored.
      }
    }
  }

  @override
  void dispose() {
    _stopPolling();
    super.dispose();
  }
}
