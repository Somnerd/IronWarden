import 'dart:convert';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:webview_flutter/webview_flutter.dart';

import '../../../core/ironwarden_theme.dart';
import '../view_models/shield_view_model.dart';

class _AiProvider {
  const _AiProvider(this.id, this.label, this.url);
  final String id;
  final String label;
  final String url;
}

const _kAiProviders = [
  _AiProvider('chatgpt', 'ChatGPT', 'https://chatgpt.com'),
  _AiProvider('claude', 'Claude', 'https://claude.ai'),
  _AiProvider('gemini', 'Gemini', 'https://gemini.google.com'),
];

class WebAiTab extends StatefulWidget {
  const WebAiTab({super.key, required this.viewModel});

  final ShieldViewModel viewModel;

  @override
  State<WebAiTab> createState() => _WebAiTabState();
}

class _WebAiTabState extends State<WebAiTab> {
  String _selectedId = _kAiProviders.first.id;
  WebViewController? _controller;
  int _lastRedactionCount = 0;
  bool _loading = false;

  bool get _supportsEmbeddedWebView =>
      !kIsWeb &&
      (defaultTargetPlatform == TargetPlatform.android ||
          defaultTargetPlatform == TargetPlatform.iOS);

  @override
  void initState() {
    super.initState();
    if (_supportsEmbeddedWebView) {
      _initWebView();
    }
  }

  void _initWebView() {
    final controller = WebViewController()
      ..setJavaScriptMode(JavaScriptMode.unrestricted)
      ..setBackgroundColor(IronWardenTheme.obsidianBg)
      ..addJavaScriptChannel(
        'IronWardenNative',
        onMessageReceived: _handleJsMessage,
      )
      ..setNavigationDelegate(
        NavigationDelegate(
          onPageStarted: (_) {
            if (mounted) setState(() => _loading = true);
          },
          onPageFinished: (_) async {
            if (mounted) setState(() => _loading = false);
            await _injectPreTlsHook();
          },
        ),
      )
      ..loadRequest(Uri.parse(_kAiProviders.first.url));
    _controller = controller;
  }

  Future<void> _handleJsMessage(JavaScriptMessage msg) async {
    try {
      final data = jsonDecode(msg.message) as Map<String, dynamic>;
      final id = data['id']?.toString() ?? '';
      final text = data['text']?.toString() ?? '';
      if (id.isEmpty) return;

      final outcome = await widget.viewModel.scrubForWebAi(text);
      if (outcome.redactionCount > 0 && mounted) {
        setState(() => _lastRedactionCount += outcome.redactionCount);
      }
      final replyPayload = jsonEncode({
        'id': id,
        'ok': outcome.ok,
        'sanitized_text': outcome.sanitizedText,
        'redaction_count': outcome.redactionCount,
        'token_map': outcome.tokenMap,
      });
      await _controller?.runJavaScript(
        'window.__iwNativeReply && window.__iwNativeReply(${jsonEncode(replyPayload)});',
      );
    } catch (_) {
      // Ignore malformed bridge frames.
    }
  }

  Future<void> _injectPreTlsHook() async {
    await _controller?.runJavaScript(_kPreTlsWebHookJs);
  }

  void _switchProvider(_AiProvider provider) {
    setState(() => _selectedId = provider.id);
    _controller?.loadRequest(Uri.parse(provider.url));
  }

  @override
  Widget build(BuildContext context) {
    if (!_supportsEmbeddedWebView) {
      return ListView(
        padding: const EdgeInsets.all(20),
        children: [
          Card(
            child: Padding(
              padding: const EdgeInsets.all(18),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Row(
                    children: [
                      Icon(Icons.public_rounded, color: IronWardenTheme.emerald),
                      SizedBox(width: 10),
                      Text(
                        'Protected Web AI (ChatGPT, Claude & Gemini)',
                        style: TextStyle(fontSize: 16, fontWeight: FontWeight.w700),
                      ),
                    ],
                  ),
                  const SizedBox(height: 10),
                  const Text(
                    'On Windows Desktop, open ChatGPT, Claude, or Gemini directly in Chrome or Edge — IronWarden protects them transparently via either:',
                    style: TextStyle(color: Colors.white70),
                  ),
                  const SizedBox(height: 12),
                  const ListTile(
                    dense: true,
                    contentPadding: EdgeInsets.zero,
                    leading: Icon(Icons.vpn_lock_rounded, color: IronWardenTheme.emerald),
                    title: Text('1. Windows Selective AI Proxy (VPN Mode)'),
                    subtitle: Text(
                      'Enable on the Shield tab: installs a per-device Local Root CA and routes only ChatGPT, Claude & Gemini through 127.0.0.1.',
                      style: TextStyle(color: Colors.white60),
                    ),
                  ),
                  const ListTile(
                    dense: true,
                    contentPadding: EdgeInsets.zero,
                    leading: Icon(Icons.extension_rounded, color: Colors.lightBlueAccent),
                    title: Text('2. IronWarden Chrome / Edge Extension'),
                    subtitle: Text(
                      'Zero Root CA needed: load clients/browser-extension in chrome://extensions and paste your Extension Token from the Shield tab.',
                      style: TextStyle(color: Colors.white60),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ],
      );
    }

    return Column(
      children: [
        Container(
          color: IronWardenTheme.surfaceCard,
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
          child: Row(
            children: [
              Expanded(
                child: Wrap(
                  spacing: 6,
                  children: _kAiProviders.map((p) {
                    final selected = _selectedId == p.id;
                    return ChoiceChip(
                      label: Text(p.label),
                      selected: selected,
                      onSelected: (_) => _switchProvider(p),
                      selectedColor:
                          IronWardenTheme.emerald.withValues(alpha: 0.25),
                      visualDensity: VisualDensity.compact,
                    );
                  }).toList(),
                ),
              ),
              if (_lastRedactionCount > 0)
                Chip(
                  visualDensity: VisualDensity.compact,
                  backgroundColor:
                      IronWardenTheme.emerald.withValues(alpha: 0.2),
                  label: Text(
                    '$_lastRedactionCount scrubbed',
                    style: const TextStyle(
                      fontSize: 11,
                      fontWeight: FontWeight.w700,
                      color: IronWardenTheme.emerald,
                    ),
                  ),
                ),
              IconButton(
                tooltip: 'Reload',
                icon: const Icon(Icons.refresh, size: 20),
                onPressed: () => _controller?.reload(),
              ),
            ],
          ),
        ),
        if (_loading)
          const LinearProgressIndicator(
            minHeight: 2,
            color: IronWardenTheme.emerald,
          ),
        Expanded(
          child: _controller != null
              ? WebViewWidget(controller: _controller!)
              : const SizedBox.shrink(),
        ),
      ],
    );
  }
}

const String _kPreTlsWebHookJs = r'''
(() => {
  if (window.__IW_WEBVIEW_HOOKED__) return;
  window.__IW_WEBVIEW_HOOKED__ = true;
  const HOST = (location.hostname || '').toLowerCase();
  const pending = new Map();
  const tokenMap = Object.create(null);
  let seq = 1;

  window.__iwNativeReply = function(rawJson) {
    try {
      const resp = JSON.parse(rawJson);
      const resolver = pending.get(resp.id);
      if (resolver) {
        pending.delete(resp.id);
        resolver(resp);
      }
    } catch (_) {}
  };

  function scrubNative(text) {
    return new Promise((resolve) => {
      if (!text || !text.trim() || !window.IronWardenNative) {
        resolve({ ok: false, sanitized_text: text, redaction_count: 0, token_map: {} });
        return;
      }
      const id = 'wv_' + (seq++) + '_' + Date.now();
      const t = setTimeout(() => {
        if (pending.has(id)) {
          pending.delete(id);
          resolve({ ok: false, sanitized_text: text, redaction_count: 0, token_map: {} });
        }
      }, 4000);
      pending.set(id, (resp) => { clearTimeout(t); resolve(resp); });
      window.IronWardenNative.postMessage(JSON.stringify({ id, text }));
    });
  }

  function mergeTokens(map) {
    if (!map) return;
    for (const [k, v] of Object.entries(map)) {
      if (k && typeof v === 'string') tokenMap[k] = v;
    }
  }
  function hasTokens() { return Object.keys(tokenMap).length > 0; }
  function restoreStr(s) {
    if (!s || !hasTokens()) return s;
    let out = s;
    for (const [k, v] of Object.entries(tokenMap)) {
      if (out.includes(k)) out = out.split(k).join(v);
    }
    return out;
  }

  function isTarget(url, method) {
    if (!method || method.toUpperCase() !== 'POST') return false;
    const u = String(url || '').toLowerCase();
    if (HOST.includes('chatgpt.com') || HOST.includes('chat.openai.com')) {
      if (u.includes('/sentinel/') || u.includes('/lat/') || u.includes('/ces/')) return false;
      return u.includes('/backend-api/conversation') || u.includes('/backend-api/f/conversation') || u.includes('/conversation');
    }
    if (HOST.includes('claude.ai')) {
      return u.includes('/completion') || u.includes('/chat_conversations/') || u.includes('/append_message');
    }
    if (HOST.includes('gemini.google.com')) {
      if (u.includes('cspreport') || u.includes('/log')) return false;
      return u.includes('streamgenerate') || u.includes('bardfrontendservice') || u.includes('batchexecute') || u.includes('/_/bardchatui/data/') || u.includes('generatecontent');
    }
    return false;
  }

  function looksLikeGeminiUserText(s) {
    if (typeof s !== 'string') return false;
    const t = s.trim();
    if (t.length < 4) return false;
    if (t.startsWith('http://') || t.startsWith('https://') || t.startsWith('c_') || t.startsWith('r_') || t.startsWith('rc_') || t.startsWith('boq_') || t.startsWith('/')) return false;
    return t.includes(' ') || t.includes('@') || /[^\x00-\x7F]/.test(t) || (t.match(/\d/g) || []).length >= 6;
  }

  async function scrubNestedGemini(val, depth) {
    if (depth > 6) return { val, count: 0 };
    if (Array.isArray(val)) {
      let count = 0;
      for (let i = 0; i < val.length; i++) {
        const res = await scrubNestedGemini(val[i], depth + 1);
        val[i] = res.val;
        count += res.count;
      }
      return { val, count };
    }
    if (typeof val === 'string') {
      const t = val.trim();
      if ((t.startsWith('[') && t.endsWith(']')) || (t.startsWith('{') && t.endsWith('}'))) {
        try {
          const parsed = JSON.parse(t);
          const res = await scrubNestedGemini(parsed, depth + 1);
          if (res.count > 0) return { val: JSON.stringify(res.val), count: res.count };
          return { val, count: 0 };
        } catch (_) {}
      }
      if (looksLikeGeminiUserText(val)) {
        const r = await scrubNative(val);
        if (r.ok && r.sanitized_text !== val) {
          mergeTokens(r.token_map);
          return { val: r.sanitized_text, count: r.redaction_count || 1 };
        }
      }
    }
    return { val, count: 0 };
  }

  async function scrubBody(raw) {
    if (typeof raw !== 'string' || !raw.trim()) return { body: raw, count: 0 };
    if (HOST.includes('gemini.google.com') && raw.includes('f.req=')) {
      try {
        const params = new URLSearchParams(raw);
        const freq = params.get('f.req');
        if (freq) {
          const outer = JSON.parse(freq);
          const res = await scrubNestedGemini(outer, 0);
          if (res.count > 0) {
            params.set('f.req', JSON.stringify(res.val));
            return { body: params.toString(), count: res.count };
          }
        }
      } catch (_) {}
      return { body: raw, count: 0 };
    }
    try {
      const json = JSON.parse(raw);
      let count = 0;
      if (typeof json.prompt === 'string' && json.prompt.trim()) {
        const r = await scrubNative(json.prompt);
        if (r.ok && r.sanitized_text !== json.prompt) {
          json.prompt = r.sanitized_text;
          mergeTokens(r.token_map);
          count += r.redaction_count || 1;
        }
      }
      if (Array.isArray(json.messages)) {
        for (const m of json.messages) {
          const c = m?.content;
          if (typeof c === 'string' && c.trim()) {
            const r = await scrubNative(c);
            if (r.ok && r.sanitized_text !== c) {
              m.content = r.sanitized_text;
              mergeTokens(r.token_map);
              count += r.redaction_count || 1;
            }
          } else if (c && Array.isArray(c.parts)) {
            for (let i = 0; i < c.parts.length; i++) {
              if (typeof c.parts[i] === 'string' && c.parts[i].trim()) {
                const r = await scrubNative(c.parts[i]);
                if (r.ok && r.sanitized_text !== c.parts[i]) {
                  c.parts[i] = r.sanitized_text;
                  mergeTokens(r.token_map);
                  count += r.redaction_count || 1;
                }
              }
            }
          }
        }
      }
      if (count > 0) return { body: JSON.stringify(json), count };
    } catch (_) {}
    return { body: raw, count: 0 };
  }

  const origFetch = window.fetch.bind(window);
  window.fetch = async function(input, init) {
    const url = typeof input === 'string' ? input : input?.url || '';
    const method = (init?.method || (input instanceof Request ? input.method : 'GET')).toUpperCase();
    if (!isTarget(url, method)) return origFetch(input, init);

    let nextInput = input;
    let nextInit = init ? { ...init } : undefined;
    try {
      let bodyText = typeof nextInit?.body === 'string'
        ? nextInit.body
        : (input instanceof Request && !nextInit?.body ? await input.clone().text() : null);
      if (typeof bodyText === 'string' && bodyText.length > 0) {
        const res = await scrubBody(bodyText);
        if (res.count > 0) {
          if (input instanceof Request && !init) {
            nextInput = new Request(input, { body: res.body });
          } else {
            nextInit = { ...(nextInit || {}), body: res.body };
          }
        }
      }
    } catch (_) {}

    const resp = await origFetch(nextInput, nextInit);
    if (hasTokens() && resp.body && typeof TransformStream !== 'undefined') {
      try {
        const dec = new TextDecoder();
        const enc = new TextEncoder();
        let carry = '';
        const ts = new TransformStream({
          transform(chunk, ctrl) {
            carry += dec.decode(chunk, { stream: true });
            carry = restoreStr(carry);
            const idx = carry.lastIndexOf('[');
            if (idx !== -1 && !carry.slice(idx).includes(']') && carry.length - idx < 32) {
              const out = carry.slice(0, idx);
              carry = carry.slice(idx);
              if (out) ctrl.enqueue(enc.encode(out));
              return;
            }
            if (carry) { ctrl.enqueue(enc.encode(carry)); carry = ''; }
          },
          flush(ctrl) {
            carry += dec.decode();
            carry = restoreStr(carry);
            if (carry) ctrl.enqueue(enc.encode(carry));
          }
        });
        return new Response(resp.body.pipeThrough(ts), {
          status: resp.status, statusText: resp.statusText, headers: resp.headers
        });
      } catch (_) {}
    }
    return resp;
  };

  const origOpen = XMLHttpRequest.prototype.open;
  const origSend = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.open = function(m, u, ...rest) {
    this.__iwM = String(m || 'GET').toUpperCase();
    this.__iwU = String(u || '');
    return origOpen.call(this, m, u, ...rest);
  };
  XMLHttpRequest.prototype.send = function(body) {
    const xhr = this;
    if (!isTarget(xhr.__iwU, xhr.__iwM) || typeof body !== 'string') {
      return origSend.call(xhr, body);
    }
    const d = Object.getOwnPropertyDescriptor(XMLHttpRequest.prototype, 'responseText');
    if (d && d.get && !xhr.__iwP) {
      xhr.__iwP = true;
      Object.defineProperty(xhr, 'responseText', {
        configurable: true,
        get() { const r = d.get.call(this); return typeof r === 'string' ? restoreStr(r) : r; }
      });
    }
    scrubBody(body).then((res) => origSend.call(xhr, res.body)).catch(() => origSend.call(xhr, body));
  };
})();
''';
