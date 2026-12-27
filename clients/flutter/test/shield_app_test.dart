import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:ironwarden_app/data/repositories/shield_repository.dart';
import 'package:ironwarden_app/data/services/desktop_autowire_service.dart';
import 'package:ironwarden_app/data/services/desktop_tray_service.dart';
import 'package:ironwarden_app/data/services/keystore_secret_service.dart';
import 'package:ironwarden_app/data/services/shield_engine_service.dart';
import 'package:ironwarden_app/domain/models/shield_models.dart';
import 'package:ironwarden_app/main.dart';
import 'package:shared_preferences/shared_preferences.dart';

class _InMemoryVault implements SecretVaultService {
  String? pepper;
  String? token;

  @override
  Future<String?> readLocalToken() async => token;

  @override
  Future<String?> readPepperHex() async => pepper;

  @override
  Future<void> writeLocalToken(String value) async => token = value;

  @override
  Future<void> writePepperHex(String value) async => pepper = value;
}

class _NoOpAutoWire implements DesktopAutoWireService {
  @override
  bool get isSupported => false;

  @override
  bool get isWindowsSystemProxySupported => false;

  @override
  Future<List<AutoWireStatus>> applyOnToggle({
    required int port,
    required String localToken,
  }) async =>
      const [];

  @override
  Future<List<AutoWireStatus>> restoreOnToggleOff() async => const [];

  @override
  Future<WindowsProxyState> inspectWindowsProxy({
    String? pacUrl,
    String? caCertPath,
  }) async =>
      const WindowsProxyState(
        supported: false,
        caTrusted: false,
        systemProxyEnabled: false,
      );

  @override
  Future<WindowsProxyState> installLocalCaCert(
    String caCertPath, {
    String? pacUrl,
  }) async =>
      const WindowsProxyState(
        supported: false,
        caTrusted: false,
        systemProxyEnabled: false,
      );

  @override
  Future<WindowsProxyState> setWindowsSystemProxy({
    required bool enable,
    required String pacUrl,
    String? caCertPath,
  }) async =>
      const WindowsProxyState(
        supported: false,
        caTrusted: false,
        systemProxyEnabled: false,
      );
}

class _FakeEngine implements ShieldEngineService {
  bool running = false;
  String activePreset = 'full_sovereign';
  int scanned = 0;
  int redacted = 0;
  final Map<String, String> tokens = {};
  final List<RedactionSummaryEvent> events = [];

  @override
  Future<ShieldStatusSnapshot> startShield({
    required String dataDir,
    String? pepperHex,
    String? localToken,
    required String preset,
    int bindPort = 8080,
    bool fallbackEphemeralPort = true,
    bool enableMitmProxy = false,
    int mitmPort = 8081,
    List<String> customAiHosts = const [],
  }) async {
    running = true;
    activePreset = preset;
    return ShieldStatusSnapshot(
      running: true,
      version: '1.4.0',
      listenAddr: 'http://127.0.0.1:8080',
      port: 8080,
      activePreset: activePreset,
      promptsScanned: scanned,
      piiRedacted: redacted,
      pepperHex: pepperHex ?? 'aa' * 32,
      localToken: localToken ?? 'iw_local_${'bb' * 32}',
      recentEvents: List.unmodifiable(events),
    );
  }

  @override
  Future<ShieldStatusSnapshot> stopShield() async {
    running = false;
    return ShieldStatusSnapshot(
      running: false,
      version: '1.4.0',
      activePreset: activePreset,
    );
  }

  @override
  Future<ShieldStatusSnapshot> getStatus() async => ShieldStatusSnapshot(
        running: running,
        version: '1.4.0',
        listenAddr: running ? 'http://127.0.0.1:8080' : '',
        port: running ? 8080 : 0,
        activePreset: activePreset,
        promptsScanned: scanned,
        piiRedacted: redacted,
        recentEvents: List.unmodifiable(events),
      );

  @override
  Future<ScrubOutcome> scrubText(
    String text, {
    String sessionId = 'local_device',
  }) async {
    var out = text;
    var count = 0;
    if (out.contains('123-45-6789')) {
      out = out.replaceAll('123-45-6789', '[SSN_1]');
      tokens['[SSN_1]'] = '123-45-6789';
      count++;
    }
    if (out.contains('alice@example.com')) {
      out = out.replaceAll('alice@example.com', '[EMAIL_1]');
      tokens['[EMAIL_1]'] = 'alice@example.com';
      count++;
    }
    scanned++;
    redacted += count;
    events.insert(
      0,
      RedactionSummaryEvent(
        id: scanned,
        timestamp: '2026-12-23T00:00:00Z',
        source: 'on_device_ffi',
        isBlocked: false,
        redactionCount: count,
        categories: const ['IdentificationNumber', 'ContactInfo'],
        ruleIds: const ['ssn', 'email'],
      ),
    );
    return ScrubOutcome(
      ok: true,
      sanitizedText: out,
      isBlocked: false,
      redactionCount: count,
      tokenMap: Map.of(tokens),
    );
  }

  @override
  Future<String> restoreText(
    String text, {
    String sessionId = 'local_device',
  }) async {
    var out = text;
    tokens.forEach((k, v) => out = out.replaceAll(k, v));
    return out;
  }

  @override
  Future<String> setPreset(String presetId) async {
    activePreset = presetId;
    return activePreset;
  }

  @override
  Future<AuditVerificationStatus> verifyAudit() async =>
      AuditVerificationStatus(
        configured: true,
        chainIntact: true,
        verifiedCount: scanned,
        archivedCount: 0,
        gdprRedactedCount: 0,
        failures: const [],
      );
}

class _FakeTrayService implements DesktopTrayService {
  DesktopTrayActions? actions;
  TrayStateSnapshot? lastState;
  int hideCount = 0;

  @override
  bool get isSupported => true;

  @override
  Future<void> initialize(DesktopTrayActions actions) async {
    this.actions = actions;
  }

  @override
  Future<void> syncState(TrayStateSnapshot state) async {
    lastState = state;
  }

  @override
  Future<void> showWindow() async {}

  @override
  Future<void> hideToTray() async {
    hideCount++;
  }

  @override
  Future<void> dispose() async {}
}

void main() {
  testWidgets(
    '1-Toggle lifecycle, Quick Scrub/Restore, Preset switch, Audit Verify, and System Tray',
    (WidgetTester tester) async {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
        const MethodChannel('dev.ironwarden.app/hooks'),
        (call) async {
          if (call.method == 'isAccessibilityEnabled' ||
              call.method == 'hasLiveGuardService' ||
              call.method == 'isShieldKeyboardEnabled') {
            return false;
          }
          return null;
        },
      );
      SharedPreferences.setMockInitialValues({});
      final vault = _InMemoryVault();
      final engine = _FakeEngine();
      final tray = _FakeTrayService();
      final repo = ShieldRepository(
        engine: engine,
        vault: vault,
        desktopAutoWire: _NoOpAutoWire(),
        dataDirResolver: () async => 'test_dir',
      );

      await tester.pumpWidget(
        IronWardenApp(repository: repo, trayService: tray),
      );
      await tester.pumpAndSettle();

      // Initially paused and tray initialized.
      expect(find.text('SHIELD PAUSED'), findsOneWidget);
      expect(tray.actions, isNotNull);
      expect(tray.lastState?.shieldRunning, isFalse);

      // Hide-to-tray button in desktop AppBar works.
      await tester.tap(find.byKey(const Key('hide_to_tray_btn')));
      await tester.pump();
      expect(tray.hideCount, 1);

      // Tap giant 1-Toggle power button ON.
      await tester.tap(find.byKey(const Key('shield_power_toggle')));
      for (var i = 0; i < 10; i++) {
        await tester.pump(const Duration(milliseconds: 50));
      }
      final allTexts = find
          .byType(Text)
          .evaluate()
          .map((e) => (e.widget as Text).data ?? '')
          .where((s) => s.isNotEmpty)
          .toList();
      expect(
        engine.running,
        isTrue,
        reason: 'vaultPepper=${vault.pepper != null} token=${vault.token}',
      );
      expect(
        find.text('PROTECTION ACTIVE'),
        findsOneWidget,
        reason: 'Visible texts: $allTexts',
      );
      expect(tray.lastState?.shieldRunning, isTrue);
      expect(vault.pepper, isNotNull);
      expect(vault.token, startsWith('iw_local_'));

      // Switch preset to HIPAA / Medical.
      final hipaaChip = find.byKey(const Key('preset_hipaa'));
      await tester.ensureVisible(hipaaChip);
      await tester.pump();
      await tester.tap(hipaaChip);
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 200));
      expect(engine.activePreset, 'hipaa');

      // Navigate to Quick Scrub tab.
      await tester.tap(find.text('Scrub'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 200));
      await tester.enterText(
        find.byKey(const Key('quick_scrub_input')),
        'SSN 123-45-6789 email alice@example.com',
      );
      await tester.tap(find.byKey(const Key('quick_scrub_btn')));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 200));
      expect(find.textContaining('[SSN_1]'), findsOneWidget);
      expect(find.textContaining('[EMAIL_1]'), findsOneWidget);
      expect(tray.lastState?.piiRedacted, 2);

      // Restore tokens.
      await tester.tap(find.byKey(const Key('quick_restore_btn')));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 200));
      expect(
        find.text('SSN 123-45-6789 email alice@example.com'),
        findsWidgets,
      );

      // Verify Audit Vault chain integrity.
      await tester.tap(find.text('Audit'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 200));
      await tester.tap(find.byKey(const Key('verify_audit_btn')));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 200));
      expect(find.text('CHAIN INTACT'), findsOneWidget);

      // Tray Quit action cleanly stops shield while preserving auto-start pref.
      await tray.actions!.onQuitRequested();
      await tester.pumpAndSettle();
      expect(engine.running, isFalse);
      final prefsAfterQuit = await repo.loadPrefs();
      expect(prefsAfterQuit.enabled, isTrue);

      // Re-enable from tray menu toggle, then disable via UI toggle.
      await tray.actions!.onToggleShield(true);
      await tester.pumpAndSettle();
      expect(engine.running, isTrue);

      // Return to Shield tab and toggle OFF.
      await tester.tap(find.text('Shield'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 200));
      final toggleBtn = find.byKey(const Key('shield_power_toggle'));
      await tester.ensureVisible(toggleBtn);
      await tester.pump();
      await tester.tap(toggleBtn);
      await tester.pumpAndSettle();
      expect(find.text('SHIELD PAUSED'), findsOneWidget);
      expect(tray.lastState?.shieldRunning, isFalse);
    },
  );
}
