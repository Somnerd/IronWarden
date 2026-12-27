import 'dart:convert';
import 'package:http/http.dart' as http;

class ShieldedChatService {
  Future<String> sendMessage({
    required int port,
    required String localToken,
    required String targetUrl,
    required String model,
    required String userMessage,
    String upstreamApiKey = '',
    List<Map<String, String>> history = const [],
  }) async {
    final uri = Uri.parse('http://127.0.0.1:$port/v1/chat/completions');
    final headers = <String, String>{
      'Content-Type': 'application/json',
      'Authorization': 'Bearer $localToken',
      'X-IronWarden-Target-URL': targetUrl,
      if (upstreamApiKey.trim().isNotEmpty)
        'X-IronWarden-Upstream-Key': upstreamApiKey.trim(),
    };

    final messages = <Map<String, String>>[
      ...history,
      {'role': 'user', 'content': userMessage},
    ];

    final resp = await http
        .post(
          uri,
          headers: headers,
          body: jsonEncode({
            'model': model,
            'messages': messages,
            'stream': false,
          }),
        )
        .timeout(const Duration(seconds: 60));

    if (resp.statusCode != 200) {
      throw Exception('Gateway HTTP ${resp.statusCode}: ${resp.body}');
    }

    final decoded = jsonDecode(resp.body) as Map<String, dynamic>;
    final choices = decoded['choices'] as List<dynamic>? ?? const [];
    if (choices.isEmpty) {
      throw Exception('Empty choices returned from upstream.');
    }
    final first = choices.first as Map<String, dynamic>;
    final msg = first['message'] as Map<String, dynamic>? ?? const {};
    return msg['content']?.toString() ?? '';
  }
}
