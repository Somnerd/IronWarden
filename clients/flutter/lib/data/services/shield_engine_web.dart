import 'dart:convert';
import 'package:http/http.dart' as http;
import '../../domain/models/shield_models.dart';
import 'shield_engine_service.dart';

/// Web fallback speaking to a locally running IronWarden loopback gateway.
class WebShieldEngineService implements ShieldEngineService {
  WebShieldEngineService({this.baseUrl = 'http://127.0.0.1:8080'});

  final String baseUrl;
  String? _token;
  bool _running = false;
  String _preset = 'full_sovereign';

  Map<String, String> get _headers => {
        'Content-Type': 'application/json',
        if (_token != null && _token!.isNotEmpty)
          'Authorization': 'Bearer $_token',
      };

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
    _token = localToken;
    _preset = preset;
    _running = true;
    return getStatus();
  }

  @override
  Future<ShieldStatusSnapshot> stopShield() async {
    _running = false;
    return const ShieldStatusSnapshot(running: false, version: '1.4.0');
  }

  @override
  Future<ShieldStatusSnapshot> getStatus() async {
    if (!_running) {
      return const ShieldStatusSnapshot(running: false, version: '1.4.0');
    }
    try {
      final resp = await http
          .get(Uri.parse('$baseUrl/api/v1/status'), headers: _headers)
          .timeout(const Duration(seconds: 2));
      if (resp.statusCode == 200) {
        final json = jsonDecode(resp.body) as Map<String, dynamic>;
        return ShieldStatusSnapshot.fromJson({
          ...json,
          'running': true,
          'listen_addr': baseUrl,
        });
      }
      return ShieldStatusSnapshot(
        running: false,
        version: '1.4.0',
        activePreset: _preset,
        errorMessage: 'Loopback gateway returned HTTP ${resp.statusCode}',
      );
    } catch (e) {
      return ShieldStatusSnapshot(
        running: false,
        version: '1.4.0',
        activePreset: _preset,
        errorMessage: 'Web preview requires an active local IronWarden daemon ($e)',
      );
    }
  }

  @override
  Future<ScrubOutcome> scrubText(
    String text, {
    String sessionId = 'local_device',
  }) async {
    final resp = await http.post(
      Uri.parse('$baseUrl/api/v1/scrub'),
      headers: _headers,
      body: jsonEncode({'text': text, 'session_id': sessionId}),
    );
    if (resp.statusCode != 200) {
      return ScrubOutcome(
        ok: false,
        sanitizedText: text,
        isBlocked: false,
        redactionCount: 0,
        tokenMap: const {},
        errorMessage: 'HTTP ${resp.statusCode}: ${resp.body}',
      );
    }
    return ScrubOutcome.fromJson(jsonDecode(resp.body) as Map<String, dynamic>);
  }

  @override
  Future<String> restoreText(
    String text, {
    String sessionId = 'local_device',
  }) async {
    final resp = await http.post(
      Uri.parse('$baseUrl/api/v1/restore'),
      headers: _headers,
      body: jsonEncode({'text': text, 'session_id': sessionId}),
    );
    if (resp.statusCode != 200) return text;
    final json = jsonDecode(resp.body) as Map<String, dynamic>;
    return json['restored_text']?.toString() ?? text;
  }

  @override
  Future<String> setPreset(String presetId) async {
    final resp = await http.post(
      Uri.parse('$baseUrl/api/v1/presets/select'),
      headers: _headers,
      body: jsonEncode({'preset': presetId}),
    );
    if (resp.statusCode == 200) {
      _preset = presetId;
    }
    return _preset;
  }

  @override
  Future<AuditVerificationStatus> verifyAudit() async {
    final resp = await http.get(
      Uri.parse('$baseUrl/api/v1/audit/verify'),
      headers: _headers,
    );
    if (resp.statusCode != 200) {
      return AuditVerificationStatus(
        configured: false,
        chainIntact: false,
        verifiedCount: 0,
        archivedCount: 0,
        gdprRedactedCount: 0,
        failures: ['HTTP ${resp.statusCode}'],
      );
    }
    return AuditVerificationStatus.fromJson(
      jsonDecode(resp.body) as Map<String, dynamic>,
    );
  }
}

ShieldEngineService createPlatformShieldEngineService() =>
    WebShieldEngineService();
