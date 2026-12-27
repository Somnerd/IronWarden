import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:io';
import 'dart:isolate';

import 'package:ffi/ffi.dart';

import '../../domain/models/shield_models.dart';
import '../../src/third_party/ironwarden.g.dart';
import 'shield_engine_service.dart';

ffi.DynamicLibrary _openIronWardenLibrary() {
  if (Platform.isAndroid || Platform.isLinux) {
    if (Platform.isLinux) {
      final exeDir = File(Platform.resolvedExecutable).parent.path;
      final sibling = File('$exeDir/libironwarden_ffi.so');
      if (sibling.existsSync()) {
        return ffi.DynamicLibrary.open(sibling.path);
      }
      final siblingLib = File('$exeDir/lib/libironwarden_ffi.so');
      if (siblingLib.existsSync()) {
        return ffi.DynamicLibrary.open(siblingLib.path);
      }
    }
    return ffi.DynamicLibrary.open('libironwarden_ffi.so');
  }
  if (Platform.isWindows) {
    final exeDir = File(Platform.resolvedExecutable).parent.path;
    final sibling = File('$exeDir\\ironwarden_ffi.dll');
    if (sibling.existsSync()) {
      return ffi.DynamicLibrary.open(sibling.path);
    }
    return ffi.DynamicLibrary.open('ironwarden_ffi.dll');
  }
  if (Platform.isMacOS) {
    final exeDir = File(Platform.resolvedExecutable).parent.path;
    final sibling = File('$exeDir/../Frameworks/libironwarden_ffi.dylib');
    if (sibling.existsSync()) {
      return ffi.DynamicLibrary.open(sibling.path);
    }
    return ffi.DynamicLibrary.open('libironwarden_ffi.dylib');
  }
  return ffi.DynamicLibrary.process();
}

IronWardenBindings? _cachedBindings;

IronWardenBindings _bindings() =>
    _cachedBindings ??= IronWardenBindings(_openIronWardenLibrary());

Map<String, dynamic> _decodeResponse(
  IronWardenBindings bindings,
  ffi.Pointer<ffi.Char> ptr,
) {
  if (ptr == ffi.nullptr) {
    return {'ok': false, 'error': 'FFI returned null pointer'};
  }
  try {
    final raw = ptr.cast<Utf8>().toDartString();
    return jsonDecode(raw) as Map<String, dynamic>;
  } finally {
    bindings.iw_free_string(ptr);
  }
}

class FfiShieldEngineService implements ShieldEngineService {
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
    final payload = jsonEncode({
      'data_dir': dataDir,
      'bind_port': bindPort,
      'fallback_ephemeral_port': fallbackEphemeralPort,
      if (pepperHex != null && pepperHex.isNotEmpty) 'pepper_hex': pepperHex,
      if (localToken != null && localToken.isNotEmpty)
        'local_token': localToken,
      'preset': preset,
      'ai_enabled': false,
      'enable_mitm_proxy': enableMitmProxy,
      'mitm_port': mitmPort,
      if (customAiHosts.isNotEmpty) 'custom_ai_hosts': customAiHosts,
    });

    final json = await Isolate.run(() {
      final b = _bindings();
      return using((arena) {
        final cfgPtr = payload.toNativeUtf8(allocator: arena).cast<ffi.Char>();
        return _decodeResponse(b, b.iw_start_shield(cfgPtr));
      });
    });
    return ShieldStatusSnapshot.fromJson(json);
  }

  @override
  Future<ShieldStatusSnapshot> stopShield() async {
    final json = await Isolate.run(() {
      final b = _bindings();
      return _decodeResponse(b, b.iw_stop_shield());
    });
    return ShieldStatusSnapshot.fromJson(json);
  }

  @override
  Future<ShieldStatusSnapshot> getStatus() async {
    final json = await Isolate.run(() {
      final b = _bindings();
      return _decodeResponse(b, b.iw_shield_status());
    });
    return ShieldStatusSnapshot.fromJson(json);
  }

  @override
  Future<ScrubOutcome> scrubText(
    String text, {
    String sessionId = 'local_device',
  }) async {
    final json = await Isolate.run(() {
      final b = _bindings();
      return using((arena) {
        final textPtr = text.toNativeUtf8(allocator: arena).cast<ffi.Char>();
        final sessionPtr =
            sessionId.toNativeUtf8(allocator: arena).cast<ffi.Char>();
        return _decodeResponse(b, b.iw_scrub_text(textPtr, sessionPtr));
      });
    });
    return ScrubOutcome.fromJson(json);
  }

  @override
  Future<String> restoreText(
    String text, {
    String sessionId = 'local_device',
  }) async {
    final json = await Isolate.run(() {
      final b = _bindings();
      return using((arena) {
        final textPtr = text.toNativeUtf8(allocator: arena).cast<ffi.Char>();
        final sessionPtr =
            sessionId.toNativeUtf8(allocator: arena).cast<ffi.Char>();
        return _decodeResponse(b, b.iw_restore_text(textPtr, sessionPtr));
      });
    });
    if (json['ok'] == true) {
      return json['restored_text']?.toString() ?? text;
    }
    return text;
  }

  @override
  Future<String> setPreset(String presetId) async {
    final json = await Isolate.run(() {
      final b = _bindings();
      return using((arena) {
        final presetPtr =
            presetId.toNativeUtf8(allocator: arena).cast<ffi.Char>();
        return _decodeResponse(b, b.iw_set_preset(presetPtr));
      });
    });
    return json['preset']?.toString() ?? presetId;
  }

  @override
  Future<AuditVerificationStatus> verifyAudit() async {
    final json = await Isolate.run(() {
      final b = _bindings();
      return _decodeResponse(b, b.iw_verify_audit());
    });
    return AuditVerificationStatus.fromJson(json);
  }
}

ShieldEngineService createPlatformShieldEngineService() =>
    FfiShieldEngineService();
