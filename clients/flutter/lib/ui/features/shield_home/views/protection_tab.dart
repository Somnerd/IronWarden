import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import '../../../../domain/models/shield_models.dart';
import '../../../core/ironwarden_theme.dart';
import '../view_models/shield_view_model.dart';

class ProtectionTab extends StatelessWidget {
  const ProtectionTab({super.key, required this.viewModel});

  final ShieldViewModel viewModel;

  @override
  Widget build(BuildContext context) {
    final running = viewModel.status.running;
    final accent = running ? IronWardenTheme.emerald : IronWardenTheme.amber;

    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        if (viewModel.errorBanner != null) ...[
          Container(
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: IronWardenTheme.crimson.withValues(alpha: 0.14),
              borderRadius: BorderRadius.circular(12),
              border: Border.all(
                color: IronWardenTheme.crimson.withValues(alpha: 0.5),
              ),
            ),
            child: Text(
              viewModel.errorBanner!,
              style: const TextStyle(color: Color(0xFFFCA5A5)),
            ),
          ),
          const SizedBox(height: 16),
        ],
        // Hero 1-Toggle Power Card
        Card(
          child: Padding(
            padding: const EdgeInsets.symmetric(vertical: 28, horizontal: 20),
            child: Column(
              children: [
                GestureDetector(
                  key: const Key('shield_power_toggle'),
                  onTap: viewModel.isBusy
                      ? null
                      : () => viewModel.toggleShield(!running),
                  child: AnimatedContainer(
                    duration: const Duration(milliseconds: 220),
                    width: 148,
                    height: 148,
                    decoration: BoxDecoration(
                      shape: BoxShape.circle,
                      color: accent.withValues(alpha: running ? 0.18 : 0.10),
                      border: Border.all(color: accent, width: 3.5),
                      boxShadow: running
                          ? [
                              BoxShadow(
                                color: accent.withValues(alpha: 0.35),
                                blurRadius: 32,
                                spreadRadius: 4,
                              ),
                            ]
                          : const [],
                    ),
                    child: Center(
                      child: viewModel.isBusy
                          ? CircularProgressIndicator(color: accent)
                          : Icon(
                              running
                                  ? Icons.verified_user_rounded
                                  : Icons.shield_outlined,
                              size: 64,
                              color: accent,
                            ),
                    ),
                  ),
                ),
                const SizedBox(height: 18),
                Text(
                  running ? 'PROTECTION ACTIVE' : 'SHIELD PAUSED',
                  style: Theme.of(context).textTheme.titleLarge?.copyWith(
                        fontWeight: FontWeight.w800,
                        letterSpacing: 1.1,
                        color: accent,
                      ),
                ),
                const SizedBox(height: 6),
                Text(
                  running
                      ? '100% on-device • Loopback ${viewModel.status.listenAddr}'
                      : 'Tap once to start on-device PII firewall — zero setup, no server.',
                  textAlign: TextAlign.center,
                  style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                        color: Colors.white70,
                      ),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 16),
        // Live Metrics Row
        Row(
          children: [
            Expanded(
              child: _MetricTile(
                label: 'Scanned',
                value: '${viewModel.status.promptsScanned}',
                color: Colors.lightBlueAccent,
              ),
            ),
            const SizedBox(width: 10),
            Expanded(
              child: _MetricTile(
                label: 'PII Redacted',
                value: '${viewModel.status.piiRedacted}',
                color: IronWardenTheme.emerald,
              ),
            ),
            const SizedBox(width: 10),
            Expanded(
              child: _MetricTile(
                label: 'Blocked',
                value: '${viewModel.status.injectionsBlocked}',
                color: IronWardenTheme.amber,
              ),
            ),
          ],
        ),
        const SizedBox(height: 16),
        // Compliance Preset Switcher
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  'Active Privacy Preset',
                  style: Theme.of(context).textTheme.titleMedium?.copyWith(
                        fontWeight: FontWeight.w700,
                      ),
                ),
                const SizedBox(height: 10),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: PresetInfo.builtIn.map((preset) {
                    final selected = viewModel.selectedPreset == preset.id;
                    return ChoiceChip(
                      key: Key('preset_${preset.id}'),
                      label: Text(preset.name),
                      selected: selected,
                      onSelected: (_) => viewModel.selectPreset(preset.id),
                      selectedColor:
                          IronWardenTheme.emerald.withValues(alpha: 0.25),
                    );
                  }).toList(),
                ),
                const SizedBox(height: 8),
                Text(
                  PresetInfo.builtIn
                      .firstWhere(
                        (p) => p.id == viewModel.selectedPreset,
                        orElse: () => PresetInfo.builtIn.first,
                      )
                      .description,
                  style: Theme.of(context).textTheme.bodySmall?.copyWith(
                        color: Colors.white60,
                      ),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 16),
        // Platform Hooks Card (Android OR Desktop)
        if (viewModel.isAndroidPlatform) _AndroidHooksCard(viewModel: viewModel),
        if (!viewModel.isAndroidPlatform && viewModel.isDesktopAutoWireSupported) ...[
          _WindowsVpnProxyAndExtensionCard(viewModel: viewModel),
          const SizedBox(height: 16),
          _DesktopAutoWireCard(statuses: viewModel.autoWireStatuses),
        ],
        const SizedBox(height: 16),
        // Live Redaction Feed
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  'Live Redaction Feed',
                  style: Theme.of(context).textTheme.titleMedium?.copyWith(
                        fontWeight: FontWeight.w700,
                      ),
                ),
                const SizedBox(height: 10),
                if (viewModel.status.recentEvents.isEmpty)
                  const Text(
                    'No scan events yet. Raw PII is never stored in this feed.',
                    style: TextStyle(color: Colors.white54),
                  )
                else
                  ...viewModel.status.recentEvents.take(8).map(
                        (ev) => ListTile(
                          dense: true,
                          contentPadding: EdgeInsets.zero,
                          leading: Icon(
                            ev.isBlocked
                                ? Icons.block_rounded
                                : Icons.cleaning_services_rounded,
                            color: ev.isBlocked
                                ? IronWardenTheme.crimson
                                : IronWardenTheme.emerald,
                          ),
                          title: Text(
                            ev.isBlocked
                                ? 'Blocked prompt (${ev.source})'
                                : 'Redacted ${ev.redactionCount} item(s) (${ev.source})',
                          ),
                          subtitle: Text(
                            ev.categories.isEmpty
                                ? ev.timestamp
                                : ev.categories.join(', '),
                            style: const TextStyle(color: Colors.white54),
                          ),
                        ),
                      ),
              ],
            ),
          ),
        ),
      ],
    );
  }
}

class _MetricTile extends StatelessWidget {
  const _MetricTile({
    required this.label,
    required this.value,
    required this.color,
  });

  final String label;
  final String value;
  final Color color;

  @override
  Widget build(BuildContext context) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.symmetric(vertical: 14, horizontal: 12),
        child: Column(
          children: [
            Text(
              value,
              style: Theme.of(context).textTheme.headlineSmall?.copyWith(
                    fontWeight: FontWeight.w800,
                    color: color,
                  ),
            ),
            const SizedBox(height: 2),
            Text(
              label,
              style: const TextStyle(fontSize: 12, color: Colors.white60),
            ),
          ],
        ),
      ),
    );
  }
}

class _AndroidHooksCard extends StatelessWidget {
  const _AndroidHooksCard({required this.viewModel});

  final ShieldViewModel viewModel;

  @override
  Widget build(BuildContext context) {
    final activeLive =
        viewModel.accessibilityServiceActive && viewModel.liveGuardEnabled;
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              '1-Tap Native AI Protection (Android)',
              style: Theme.of(context).textTheme.titleMedium?.copyWith(
                    fontWeight: FontWeight.w700,
                  ),
            ),
            const SizedBox(height: 8),
            if (viewModel.hasLiveGuardService) ...[
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                value: viewModel.liveGuardEnabled,
                onChanged: (v) => viewModel.toggleAndroidLiveGuard(v),
                title: Row(
                  children: [
                    Icon(
                      activeLive
                          ? Icons.verified_user_rounded
                          : Icons.shield_outlined,
                      size: 20,
                      color: activeLive
                          ? IronWardenTheme.emerald
                          : IronWardenTheme.amber,
                    ),
                    const SizedBox(width: 8),
                    const Expanded(
                      child: Text('Auto-Scrub on Pause & Send'),
                    ),
                  ],
                ),
                subtitle: Text(
                  activeLive
                      ? 'ACTIVE — Automatically scrubs PII on pause & intercepts Send in native ChatGPT, Claude, Gemini, Grok, Perplexity, DeepSeek, Mistral, Copilot & AI browser tabs.'
                      : 'Protects native AI apps with zero keyboard switching. Tap below once to enable IronWarden Live AI Shield in Android Accessibility.',
                  style: const TextStyle(color: Colors.white70),
                ),
              ),
              if (!viewModel.accessibilityServiceActive) ...[
                const SizedBox(height: 4),
                FilledButton.icon(
                  onPressed: viewModel.openAndroidAccessibility,
                  icon: const Icon(Icons.settings_accessibility, size: 18),
                  label: const Text('Enable 1-Tap Native AI Protection (1-Time)'),
                ),
                const SizedBox(height: 6),
                const Text(
                  'Tip for sideloaded Android 13+ installs: if the toggle is grayed out, open App Info → ⋮ (top-right) → Allow restricted settings once.',
                  style: TextStyle(fontSize: 11, color: Colors.white54),
                ),
              ] else
                Padding(
                  padding: const EdgeInsets.only(top: 4),
                  child: Chip(
                    visualDensity: VisualDensity.compact,
                    backgroundColor:
                        IronWardenTheme.emerald.withValues(alpha: 0.2),
                    label: const Text(
                      'LIVE AUTO-SCRUB ACTIVE (PAUSE + SEND GUARD)',
                      style: TextStyle(
                        fontSize: 11,
                        fontWeight: FontWeight.w700,
                        color: IronWardenTheme.emerald,
                      ),
                    ),
                  ),
                ),
              const Divider(height: 24),
            ],
            const ListTile(
              contentPadding: EdgeInsets.zero,
              leading: Icon(Icons.text_fields, color: IronWardenTheme.emerald),
              title: Text('In-Place "Scrub PII" Text Menu'),
              subtitle: Text(
                'Also active — highlight text in any app and tap "Scrub PII", or share text to IronWarden.',
              ),
            ),
            const Divider(height: 20),
            ListTile(
              contentPadding: EdgeInsets.zero,
              leading: Icon(
                Icons.keyboard_alt_outlined,
                color: viewModel.shieldKeyboardEnabled
                    ? IronWardenTheme.emerald
                    : Colors.white54,
              ),
              title: const Text('Optional: IronWarden Shield Keyboard'),
              subtitle: Text(
                viewModel.shieldKeyboardEnabled
                    ? 'Enabled — extra fallback keyboard with 1-tap Scrub & Restore.'
                    : 'Optional fallback keyboard if you prefer manual scrubbing.',
              ),
            ),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                OutlinedButton.icon(
                  onPressed: viewModel.openAndroidKeyboardSettings,
                  icon: const Icon(Icons.settings_outlined, size: 18),
                  label: Text(
                    viewModel.shieldKeyboardEnabled
                        ? 'Keyboard Settings'
                        : 'Enable Shield Keyboard',
                  ),
                ),
                if (viewModel.shieldKeyboardEnabled)
                  OutlinedButton.icon(
                    onPressed: viewModel.showAndroidKeyboardPicker,
                    icon: const Icon(Icons.keyboard_rounded, size: 18),
                    label: const Text('Switch Keyboard'),
                  ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

class _WindowsVpnProxyAndExtensionCard extends StatelessWidget {
  const _WindowsVpnProxyAndExtensionCard({required this.viewModel});

  final ShieldViewModel viewModel;

  @override
  Widget build(BuildContext context) {
    final running = viewModel.status.running;
    final winProxy = viewModel.windowsProxy;
    final token = viewModel.activeLocalToken ?? viewModel.status.localToken ?? '';
    final port = viewModel.status.port > 0 ? viewModel.status.port : 8080;

    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'Transparent Browser & AI App Protection',
              style: Theme.of(context).textTheme.titleMedium?.copyWith(
                    fontWeight: FontWeight.w700,
                  ),
            ),
            const SizedBox(height: 8),
            if (viewModel.isWindowsSystemProxySupported) ...[
              ListTile(
                contentPadding: EdgeInsets.zero,
                leading: Icon(
                  winProxy.systemProxyEnabled
                      ? Icons.vpn_lock_rounded
                      : Icons.shield_outlined,
                  color: winProxy.systemProxyEnabled
                      ? IronWardenTheme.emerald
                      : IronWardenTheme.amber,
                ),
                title: const Text('System Selective AI Proxy (VPN Mode)'),
                subtitle: Text(
                  winProxy.detail.isNotEmpty
                      ? winProxy.detail
                      : 'Routes only ChatGPT, Claude & Gemini through 127.0.0.1; banking & normal sites stay DIRECT.',
                  style: const TextStyle(color: Colors.white60),
                ),
              ),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  if (!winProxy.caTrusted)
                    FilledButton.icon(
                      onPressed: viewModel.installWindowsLocalCa,
                      icon: const Icon(Icons.verified_user_outlined, size: 18),
                      label: const Text('Install Local Root CA (1-Time)'),
                    )
                  else
                    Chip(
                      visualDensity: VisualDensity.compact,
                      backgroundColor:
                          IronWardenTheme.emerald.withValues(alpha: 0.2),
                      label: const Text(
                        'LOCAL CA TRUSTED',
                        style: TextStyle(
                          fontSize: 11,
                          fontWeight: FontWeight.w700,
                          color: IronWardenTheme.emerald,
                        ),
                      ),
                    ),
                  Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Switch(
                        value: winProxy.systemProxyEnabled,
                        onChanged: winProxy.caTrusted
                            ? (v) => viewModel.toggleWindowsVpnProxy(v)
                            : null,
                      ),
                      Text(
                        winProxy.systemProxyEnabled
                            ? 'AI Proxy ON'
                            : 'AI Proxy OFF',
                        style: const TextStyle(fontWeight: FontWeight.w600),
                      ),
                    ],
                  ),
                ],
              ),
              const Divider(height: 22),
            ],
            ListTile(
              contentPadding: EdgeInsets.zero,
              leading:
                  const Icon(Icons.extension_rounded, color: Colors.lightBlueAccent),
              title: const Text('Chrome / Edge Browser Extension'),
              subtitle: Text(
                running
                    ? 'Ready on 127.0.0.1:$port — paste your local token into the IronWarden extension popup.'
                    : 'Turn the Shield ON first, then copy your local pairing token for the Chrome/Edge extension.',
                style: const TextStyle(color: Colors.white60),
              ),
            ),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                OutlinedButton.icon(
                  onPressed: running && token.isNotEmpty
                      ? () async {
                          await Clipboard.setData(ClipboardData(text: token));
                          if (context.mounted) {
                            ScaffoldMessenger.of(context).showSnackBar(
                              SnackBar(
                                content: Text(
                                  'Copied extension token for 127.0.0.1:$port',
                                ),
                              ),
                            );
                          }
                        }
                      : null,
                  icon: const Icon(Icons.copy_rounded, size: 18),
                  label: const Text('Copy Extension Token'),
                ),
                if (running && viewModel.status.pacUrl != null)
                  OutlinedButton.icon(
                    onPressed: () async {
                      await Clipboard.setData(
                        ClipboardData(text: viewModel.status.pacUrl!),
                      );
                      if (context.mounted) {
                        ScaffoldMessenger.of(context).showSnackBar(
                          SnackBar(
                            content: Text(
                              'Copied PAC URL: ${viewModel.status.pacUrl}',
                            ),
                          ),
                        );
                      }
                    },
                    icon: const Icon(Icons.link_rounded, size: 18),
                    label: const Text('Copy PAC URL'),
                  ),
              ],
            ),
            const Divider(height: 22),
            _ProtectedAiDomainsSection(viewModel: viewModel),
          ],
        ),
      ),
    );
  }
}

class _ProtectedAiDomainsSection extends StatefulWidget {
  const _ProtectedAiDomainsSection({required this.viewModel});

  final ShieldViewModel viewModel;

  @override
  State<_ProtectedAiDomainsSection> createState() =>
      _ProtectedAiDomainsSectionState();
}

class _ProtectedAiDomainsSectionState
    extends State<_ProtectedAiDomainsSection> {
  final _controller = TextEditingController();

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    final text = _controller.text;
    if (text.trim().isEmpty) return;
    final ok = await widget.viewModel.addCustomAiHost(text);
    if (ok && mounted) {
      _controller.clear();
    }
  }

  @override
  Widget build(BuildContext context) {
    final custom = widget.viewModel.customAiHosts;
    return ExpansionTile(
      tilePadding: EdgeInsets.zero,
      childrenPadding: const EdgeInsets.only(bottom: 4),
      title: Text(
        'Protected AI Providers (40+ built-in + ${custom.length} custom)',
        style: Theme.of(context).textTheme.bodyMedium?.copyWith(
              fontWeight: FontWeight.w600,
            ),
      ),
      subtitle: const Text(
        'ChatGPT, Claude, Gemini, Grok, Perplexity, DeepSeek, Mistral, Copilot, Poe, Azure OpenAI, Vertex AI, Bedrock & more. Non-AI sites stay DIRECT.',
        style: TextStyle(fontSize: 12, color: Colors.white54),
      ),
      children: [
        const SizedBox(height: 8),
        Row(
          children: [
            Expanded(
              child: TextField(
                key: const Key('custom_ai_host_input'),
                controller: _controller,
                onSubmitted: (_) => _submit(),
                decoration: const InputDecoration(
                  isDense: true,
                  hintText: 'Add custom AI domain (e.g. ai.company.com or *.llm.internal)',
                  border: OutlineInputBorder(),
                ),
              ),
            ),
            const SizedBox(width: 8),
            FilledButton.icon(
              key: const Key('add_custom_ai_host_btn'),
              onPressed: _submit,
              icon: const Icon(Icons.add, size: 18),
              label: const Text('Add'),
            ),
          ],
        ),
        if (custom.isNotEmpty) ...[
          const SizedBox(height: 10),
          Align(
            alignment: Alignment.centerLeft,
            child: Wrap(
              spacing: 8,
              runSpacing: 6,
              children: custom
                  .map(
                    (host) => InputChip(
                      label: Text(host),
                      onDeleted: () =>
                          widget.viewModel.removeCustomAiHost(host),
                    ),
                  )
                  .toList(),
            ),
          ),
        ],
      ],
    );
  }
}

class _DesktopAutoWireCard extends StatelessWidget {
  const _DesktopAutoWireCard({required this.statuses});

  final List<AutoWireStatus> statuses;

  @override
  Widget build(BuildContext context) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'Desktop Local AI Auto-Wire',
              style: Theme.of(context).textTheme.titleMedium?.copyWith(
                    fontWeight: FontWeight.w700,
                  ),
            ),
            const SizedBox(height: 8),
            if (statuses.isEmpty)
              const Text(
                'Turn the shield ON to write ~/.ironwarden/active_env.json and auto-wire supported local AI configs (with automatic backup & restore).',
                style: TextStyle(color: Colors.white60),
              )
            else
              ...statuses.map(
                (s) => ListTile(
                  dense: true,
                  contentPadding: EdgeInsets.zero,
                  leading: Icon(
                    s.wired
                        ? Icons.link_rounded
                        : (s.detected ? Icons.info_outline : Icons.remove_circle_outline),
                    color: s.wired
                        ? IronWardenTheme.emerald
                        : (s.detected ? IronWardenTheme.amber : Colors.white38),
                  ),
                  title: Text(s.targetName),
                  subtitle: Text(
                    s.detail,
                    style: const TextStyle(color: Colors.white60),
                  ),
                ),
              ),
          ],
        ),
      ),
    );
  }
}
