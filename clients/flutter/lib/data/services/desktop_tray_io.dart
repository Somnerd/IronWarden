import 'dart:async';
import 'dart:io';

import 'package:tray_manager/tray_manager.dart';
import 'package:window_manager/window_manager.dart';

import 'desktop_tray_service.dart';

class IoDesktopTrayService
    with TrayListener, WindowListener
    implements DesktopTrayService {
  static const _activeIco = 'assets/tray/shield_active.ico';
  static const _pausedIco = 'assets/tray/shield_paused.ico';
  static const _activePng = 'assets/tray/shield_active.png';
  static const _pausedPng = 'assets/tray/shield_paused.png';

  static const _keyShow = 'show_window';
  static const _keyToggleShield = 'toggle_shield';
  static const _keyToggleProxy = 'toggle_proxy';
  static const _keySetupProxy = 'setup_proxy';
  static const _keyQuit = 'quit';

  DesktopTrayActions? _actions;
  TrayStateSnapshot? _lastState;
  bool _initialized = false;
  bool _iconInitialized = false;
  bool _isQuitting = false;

  @override
  bool get isSupported =>
      Platform.isWindows || Platform.isMacOS || Platform.isLinux;

  @override
  Future<void> initialize(DesktopTrayActions actions) async {
    _actions = actions;
    if (!isSupported || _initialized) return;
    _initialized = true;

    try {
      await windowManager.ensureInitialized();
      await windowManager.setPreventClose(true);
      windowManager.addListener(this);
      trayManager.addListener(this);

      await syncState(
        const TrayStateSnapshot(
          shieldRunning: false,
          proxySupported: false,
          caTrusted: false,
          systemProxyEnabled: false,
          piiRedacted: 0,
          promptsScanned: 0,
        ),
      );
    } catch (_) {
      // Non-fatal if headless or desktop shell lacks tray support.
    }
  }

  String _iconAssetFor(bool running) {
    if (Platform.isWindows) {
      return running ? _activeIco : _pausedIco;
    }
    return running ? _activePng : _pausedPng;
  }

  String _tooltipFor(TrayStateSnapshot state) {
    if (!state.shieldRunning) {
      return 'IronWarden: Shield Paused';
    }
    if (state.systemProxyEnabled) {
      return 'IronWarden: Active • AI Proxy ON (${state.piiRedacted} redacted)';
    }
    return 'IronWarden: Shield Active (${state.piiRedacted} redacted)';
  }

  @override
  Future<void> syncState(TrayStateSnapshot state) async {
    if (!isSupported || !_initialized || _isQuitting) return;
    if (_lastState == state) return;

    final prevRunning = _lastState?.shieldRunning;
    _lastState = state;

    try {
      if (!_iconInitialized || prevRunning != state.shieldRunning) {
        await trayManager.setIcon(
          _iconAssetFor(state.shieldRunning),
          isTemplate: false,
          iconSize: 18,
        );
        _iconInitialized = true;
      }

      if (!Platform.isLinux) {
        await trayManager.setToolTip(_tooltipFor(state));
      }

      final items = <MenuItem>[
        MenuItem(
          label: state.shieldRunning
              ? 'Shield Active • ${state.piiRedacted} PII Redacted'
              : 'Shield Paused',
          disabled: true,
        ),
        MenuItem.separator(),
        MenuItem(
          key: _keyShow,
          label: 'Open IronWarden',
        ),
        MenuItem.checkbox(
          key: _keyToggleShield,
          label: 'On-Device Shield',
          checked: state.shieldRunning,
        ),
      ];

      if (state.proxySupported) {
        if (state.caTrusted) {
          items.add(
            MenuItem.checkbox(
              key: _keyToggleProxy,
              label: 'System AI Proxy (VPN Mode)',
              checked: state.systemProxyEnabled,
            ),
          );
        } else {
          items.add(
            MenuItem(
              key: _keySetupProxy,
              label: 'Set Up AI Proxy (Install Local CA)...',
            ),
          );
        }
      }

      items.addAll([
        MenuItem.separator(),
        MenuItem(
          key: _keyQuit,
          label: 'Quit IronWarden',
        ),
      ]);

      await trayManager.setContextMenu(Menu(items: items));
    } catch (_) {
      // Non-fatal tray refresh error.
    }
  }

  @override
  Future<void> showWindow() async {
    if (!isSupported) return;
    try {
      final minimized = await windowManager.isMinimized();
      if (minimized) {
        await windowManager.restore();
      }
      await windowManager.show();
      await windowManager.focus();
    } catch (_) {}
  }

  @override
  Future<void> hideToTray() async {
    if (!isSupported) return;
    try {
      await windowManager.hide();
    } catch (_) {}
  }

  @override
  void onWindowClose() {
    if (_isQuitting) return;
    unawaited(hideToTray());
  }

  @override
  void onTrayIconMouseDown() {
    if (Platform.isMacOS) {
      unawaited(trayManager.popUpContextMenu());
      return;
    }
    unawaited(_toggleWindowVisibility());
  }

  @override
  void onTrayIconRightMouseDown() {
    unawaited(trayManager.popUpContextMenu());
  }

  @override
  void onTrayMenuItemClick(MenuItem menuItem) {
    final actions = _actions;
    final state = _lastState;
    switch (menuItem.key) {
      case _keyShow:
      case _keySetupProxy:
        unawaited(showWindow());
        break;
      case _keyToggleShield:
        if (actions != null) {
          unawaited(actions.onToggleShield(!(state?.shieldRunning ?? false)));
        }
        break;
      case _keyToggleProxy:
        if (actions != null) {
          unawaited(
            actions.onToggleSystemProxy(!(state?.systemProxyEnabled ?? false)),
          );
        }
        break;
      case _keyQuit:
        unawaited(_handleQuit());
        break;
    }
  }

  Future<void> _toggleWindowVisibility() async {
    try {
      final visible = await windowManager.isVisible();
      final minimized = await windowManager.isMinimized();
      if (!visible || minimized) {
        await showWindow();
      } else {
        await hideToTray();
      }
    } catch (_) {
      await showWindow();
    }
  }

  Future<void> _handleQuit() async {
    if (_isQuitting) return;
    _isQuitting = true;
    try {
      await _actions?.onQuitRequested();
    } catch (_) {}
    try {
      trayManager.removeListener(this);
      windowManager.removeListener(this);
      await trayManager.destroy();
    } catch (_) {}
    try {
      await windowManager.setPreventClose(false);
      if (Platform.isWindows) {
        // On Windows, windowManager.destroy() calls PostQuitMessage(0) while the
        // Flutter HWND is still alive, causing 0xC0000005/0xC000041D inside
        // flutter_windows.dll. Posting SC_CLOSE via close() tears down the
        // window and FlutterViewController cleanly before posting WM_QUIT.
        await windowManager.close();
      } else {
        // On macOS, destroy() calls NSApp.terminate(nil), which is required
        // because applicationShouldTerminateAfterLastWindowClosed returns false.
        await windowManager.destroy();
      }
    } catch (_) {
      exit(0);
    }
  }

  @override
  Future<void> dispose() async {
    if (!isSupported || !_initialized) return;
    trayManager.removeListener(this);
    windowManager.removeListener(this);
    _initialized = false;
  }
}

DesktopTrayService createPlatformDesktopTrayService() => IoDesktopTrayService();
