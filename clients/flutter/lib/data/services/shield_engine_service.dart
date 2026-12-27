import '../../domain/models/shield_models.dart';
import 'shield_engine_web.dart'
    if (dart.library.io) 'shield_engine_ffi.dart' as impl;

abstract class ShieldEngineService {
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
  });

  Future<ShieldStatusSnapshot> stopShield();

  Future<ShieldStatusSnapshot> getStatus();

  Future<ScrubOutcome> scrubText(
    String text, {
    String sessionId = 'local_device',
  });

  Future<String> restoreText(
    String text, {
    String sessionId = 'local_device',
  });

  Future<String> setPreset(String presetId);

  Future<AuditVerificationStatus> verifyAudit();
}

ShieldEngineService createDefaultShieldEngineService() =>
    impl.createPlatformShieldEngineService();
