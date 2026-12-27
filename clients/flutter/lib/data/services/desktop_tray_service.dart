import 'desktop_tray_stub.dart'
    if (dart.library.io) 'desktop_tray_io.dart';

class TrayStateSnapshot {
  const TrayStateSnapshot({
    required this.shieldRunning,
    required this.proxySupported,
    required this.caTrusted,
    required this.systemProxyEnabled,
    required this.piiRedacted,
    required this.promptsScanned,
  });

  final bool shieldRunning;
  final bool proxySupported;
  final bool caTrusted;
  final bool systemProxyEnabled;
  final int piiRedacted;
  final int promptsScanned;

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is TrayStateSnapshot &&
          shieldRunning == other.shieldRunning &&
          proxySupported == other.proxySupported &&
          caTrusted == other.caTrusted &&
          systemProxyEnabled == other.systemProxyEnabled &&
          piiRedacted == other.piiRedacted &&
          promptsScanned == other.promptsScanned;

  @override
  int get hashCode => Object.hash(
        shieldRunning,
        proxySupported,
        caTrusted,
        systemProxyEnabled,
        piiRedacted,
        promptsScanned,
      );
}

class DesktopTrayActions {
  const DesktopTrayActions({
    required this.onToggleShield,
    required this.onToggleSystemProxy,
    required this.onQuitRequested,
  });

  final Future<void> Function(bool enable) onToggleShield;
  final Future<void> Function(bool enable) onToggleSystemProxy;
  final Future<void> Function() onQuitRequested;
}

/// Manages the desktop system tray / macOS menu bar icon, quick controls,
/// and close-to-tray window lifecycle. Safely no-ops on mobile & web.
abstract class DesktopTrayService {
  bool get isSupported;

  Future<void> initialize(DesktopTrayActions actions);

  Future<void> syncState(TrayStateSnapshot state);

  Future<void> showWindow();

  Future<void> hideToTray();

  Future<void> dispose();
}

class NoOpDesktopTrayService implements DesktopTrayService {
  const NoOpDesktopTrayService();

  @override
  bool get isSupported => false;

  @override
  Future<void> initialize(DesktopTrayActions actions) async {}

  @override
  Future<void> syncState(TrayStateSnapshot state) async {}

  @override
  Future<void> showWindow() async {}

  @override
  Future<void> hideToTray() async {}

  @override
  Future<void> dispose() async {}
}

DesktopTrayService createDesktopTrayService() =>
    createPlatformDesktopTrayService();
