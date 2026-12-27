import 'package:flutter/foundation.dart';

@immutable
class RedactionSummaryEvent {
  const RedactionSummaryEvent({
    required this.id,
    required this.timestamp,
    required this.source,
    required this.isBlocked,
    required this.redactionCount,
    required this.categories,
    required this.ruleIds,
  });

  factory RedactionSummaryEvent.fromJson(Map<String, dynamic> json) {
    return RedactionSummaryEvent(
      id: (json['id'] as num?)?.toInt() ?? 0,
      timestamp: json['timestamp']?.toString() ?? '',
      source: json['source']?.toString() ?? 'unknown',
      isBlocked: json['is_blocked'] == true,
      redactionCount: (json['redaction_count'] as num?)?.toInt() ?? 0,
      categories: (json['categories'] as List<dynamic>? ?? const [])
          .map((e) => e.toString())
          .toList(growable: false),
      ruleIds: (json['rule_ids'] as List<dynamic>? ?? const [])
          .map((e) => e.toString())
          .toList(growable: false),
    );
  }

  final int id;
  final String timestamp;
  final String source;
  final bool isBlocked;
  final int redactionCount;
  final List<String> categories;
  final List<String> ruleIds;
}

@immutable
class PresetInfo {
  const PresetInfo({
    required this.id,
    required this.name,
    required this.description,
  });

  final String id;
  final String name;
  final String description;

  static const List<PresetInfo> builtIn = [
    PresetInfo(
      id: 'full_sovereign',
      name: 'Full Sovereign',
      description: 'Global PII, financial, legal, medical, GR/EU, IN, GCC & Asia.',
    ),
    PresetInfo(
      id: 'greek_eu',
      name: 'Greek & EU',
      description: 'Greek AFM/AMKA/names, EU IDs, IBANs, and core secrets.',
    ),
    PresetInfo(
      id: 'gdpr',
      name: 'GDPR',
      description: 'EU GDPR identifiers plus Greek AFM/AMKA.',
    ),
    PresetInfo(
      id: 'hipaa',
      name: 'HIPAA / Medical',
      description: 'Safe Harbor PHI: MRN, NPI, MBI, SSN, DEA, Rx, ICD, meds.',
    ),
    PresetInfo(
      id: 'pci_dss',
      name: 'PCI-DSS / Payment',
      description: 'Card PANs, CVV, expiry dates, and ABA routing numbers.',
    ),
  ];
}

@immutable
class ShieldStatusSnapshot {
  const ShieldStatusSnapshot({
    required this.running,
    required this.version,
    this.listenAddr = '',
    this.port = 0,
    this.mitmRunning = false,
    this.mitmPort,
    this.pacUrl,
    this.caCertPath,
    this.activePreset = 'full_sovereign',
    this.promptsScanned = 0,
    this.piiRedacted = 0,
    this.injectionsBlocked = 0,
    this.localToken,
    this.pepperHex,
    this.recentEvents = const [],
    this.errorMessage,
  });

  factory ShieldStatusSnapshot.fromJson(Map<String, dynamic> json) {
    final eventsRaw = json['recent_events'] as List<dynamic>? ?? const [];
    return ShieldStatusSnapshot(
      running: json['running'] == true,
      version: json['version']?.toString() ?? '1.4.0',
      listenAddr: json['listen_addr']?.toString() ?? '',
      port: (json['port'] as num?)?.toInt() ?? 0,
      mitmRunning: json['mitm_running'] == true,
      mitmPort: (json['mitm_port'] as num?)?.toInt(),
      pacUrl: json['pac_url']?.toString(),
      caCertPath: json['ca_cert_path']?.toString(),
      activePreset:
          json['preset']?.toString() ?? json['active_preset']?.toString() ?? 'full_sovereign',
      promptsScanned: (json['prompts_scanned'] as num?)?.toInt() ?? 0,
      piiRedacted: (json['pii_entities_redacted'] as num?)?.toInt() ?? 0,
      injectionsBlocked: (json['injections_blocked'] as num?)?.toInt() ?? 0,
      localToken: json['local_token']?.toString(),
      pepperHex: json['pepper_hex']?.toString(),
      recentEvents: eventsRaw
          .whereType<Map<String, dynamic>>()
          .map(RedactionSummaryEvent.fromJson)
          .toList(growable: false),
      errorMessage: json['error']?.toString(),
    );
  }

  final bool running;
  final String version;
  final String listenAddr;
  final int port;
  final bool mitmRunning;
  final int? mitmPort;
  final String? pacUrl;
  final String? caCertPath;
  final String activePreset;
  final int promptsScanned;
  final int piiRedacted;
  final int injectionsBlocked;
  final String? localToken;
  final String? pepperHex;
  final List<RedactionSummaryEvent> recentEvents;
  final String? errorMessage;
}

@immutable
class WindowsProxyState {
  const WindowsProxyState({
    required this.supported,
    required this.caTrusted,
    required this.systemProxyEnabled,
    this.pacUrl,
    this.caCertPath,
    this.detail = '',
  });

  final bool supported;
  final bool caTrusted;
  final bool systemProxyEnabled;
  final String? pacUrl;
  final String? caCertPath;
  final String detail;
}

@immutable
class ScrubOutcome {
  const ScrubOutcome({
    required this.ok,
    required this.sanitizedText,
    required this.isBlocked,
    required this.redactionCount,
    required this.tokenMap,
    this.errorMessage,
  });

  factory ScrubOutcome.fromJson(Map<String, dynamic> json) {
    final tokenMapRaw = json['token_map'] as Map<String, dynamic>? ?? const {};
    final redactionsRaw = json['redactions'] as List<dynamic>? ?? const [];
    return ScrubOutcome(
      ok: json['ok'] != false,
      sanitizedText: json['sanitized_text']?.toString() ?? '',
      isBlocked: json['is_blocked'] == true,
      redactionCount: (json['redaction_count'] as num?)?.toInt() ?? redactionsRaw.length,
      tokenMap: tokenMapRaw.map((k, v) => MapEntry(k, v.toString())),
      errorMessage: json['error']?.toString(),
    );
  }

  final bool ok;
  final String sanitizedText;
  final bool isBlocked;
  final int redactionCount;
  final Map<String, String> tokenMap;
  final String? errorMessage;
}

@immutable
class AuditVerificationStatus {
  const AuditVerificationStatus({
    required this.configured,
    required this.chainIntact,
    required this.verifiedCount,
    required this.archivedCount,
    required this.gdprRedactedCount,
    required this.failures,
  });

  factory AuditVerificationStatus.fromJson(Map<String, dynamic> json) {
    return AuditVerificationStatus(
      configured: json['configured'] == true,
      chainIntact: json['chain_intact'] == true,
      verifiedCount: (json['verified_count'] as num?)?.toInt() ?? 0,
      archivedCount: (json['archived_count'] as num?)?.toInt() ?? 0,
      gdprRedactedCount: (json['gdpr_redacted_count'] as num?)?.toInt() ?? 0,
      failures: (json['failures'] as List<dynamic>? ?? const [])
          .map((e) => e.toString())
          .toList(growable: false),
    );
  }

  final bool configured;
  final bool chainIntact;
  final int verifiedCount;
  final int archivedCount;
  final int gdprRedactedCount;
  final List<String> failures;
}

@immutable
class AutoWireStatus {
  const AutoWireStatus({
    required this.targetName,
    required this.detected,
    required this.wired,
    required this.detail,
  });

  final String targetName;
  final bool detected;
  final bool wired;
  final String detail;
}

@immutable
class ChatMessageItem {
  const ChatMessageItem({
    required this.role,
    required this.text,
    required this.timestamp,
    this.isError = false,
  });

  final String role; // 'user' | 'assistant'
  final String text;
  final DateTime timestamp;
  final bool isError;
}
