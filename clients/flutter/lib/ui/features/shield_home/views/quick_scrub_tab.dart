import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import '../../../core/ironwarden_theme.dart';
import '../view_models/shield_view_model.dart';

class QuickScrubTab extends StatefulWidget {
  const QuickScrubTab({super.key, required this.viewModel});

  final ShieldViewModel viewModel;

  @override
  State<QuickScrubTab> createState() => _QuickScrubTabState();
}

class _QuickScrubTabState extends State<QuickScrubTab> {
  static const _samplePrompt =
      'Please review invoice for John Doe, AFM 123456789, '
      'IBAN GR1201101250000000012345678, SSN 123-45-6789, email john@example.com.';

  late final TextEditingController _inputController;

  @override
  void initState() {
    super.initState();
    _inputController = TextEditingController(
      text: widget.viewModel.initialScrubInput ?? '',
    );
    if (widget.viewModel.initialScrubInput != null) {
      widget.viewModel.clearInitialScrubInput();
    }
  }

  @override
  void dispose() {
    _inputController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final outcome = widget.viewModel.lastScrubOutcome;
    final restored = widget.viewModel.lastRestoredText;

    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  'On-Device Quick Scrub',
                  style: Theme.of(context).textTheme.titleMedium?.copyWith(
                        fontWeight: FontWeight.w700,
                      ),
                ),
                const SizedBox(height: 6),
                const Text(
                  'Scrubs sensitive PII locally in microseconds using the embedded Rust engine.',
                  style: TextStyle(color: Colors.white60),
                ),
                const SizedBox(height: 12),
                TextField(
                  key: const Key('quick_scrub_input'),
                  controller: _inputController,
                  minLines: 4,
                  maxLines: 8,
                  decoration: const InputDecoration(
                    hintText: 'Paste text containing names, SSN, AFM, IBAN, emails…',
                  ),
                ),
                const SizedBox(height: 12),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    FilledButton.icon(
                      key: const Key('quick_scrub_btn'),
                      onPressed: widget.viewModel.isScrubbing
                          ? null
                          : () => widget.viewModel.scrubNow(_inputController.text),
                      icon: const Icon(Icons.cleaning_services_rounded),
                      label: const Text('Scrub PII'),
                    ),
                    OutlinedButton.icon(
                      onPressed: () {
                        _inputController.text = _samplePrompt;
                      },
                      icon: const Icon(Icons.auto_fix_high),
                      label: const Text('Load Sample'),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
        if (outcome != null) ...[
          const SizedBox(height: 16),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      Icon(
                        outcome.isBlocked
                            ? Icons.block_rounded
                            : Icons.verified_user_rounded,
                        color: outcome.isBlocked
                            ? IronWardenTheme.crimson
                            : IronWardenTheme.emerald,
                      ),
                      const SizedBox(width: 8),
                      Text(
                        outcome.isBlocked
                            ? 'Blocked by Policy'
                            : 'Scrubbed (${outcome.redactionCount} item(s))',
                        style: const TextStyle(fontWeight: FontWeight.w700),
                      ),
                    ],
                  ),
                  const SizedBox(height: 10),
                  SelectableText(
                    outcome.sanitizedText,
                    key: const Key('quick_scrub_output'),
                    style: const TextStyle(fontFamily: 'monospace'),
                  ),
                  const SizedBox(height: 12),
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: [
                      OutlinedButton.icon(
                        onPressed: () async {
                          await Clipboard.setData(
                            ClipboardData(text: outcome.sanitizedText),
                          );
                          if (!context.mounted) return;
                          ScaffoldMessenger.of(context).showSnackBar(
                            const SnackBar(
                              content: Text('Scrubbed text copied to clipboard.'),
                            ),
                          );
                        },
                        icon: const Icon(Icons.copy_rounded),
                        label: const Text('Copy Scrubbed'),
                      ),
                      OutlinedButton.icon(
                        key: const Key('quick_restore_btn'),
                        onPressed: () =>
                            widget.viewModel.restoreNow(outcome.sanitizedText),
                        icon: const Icon(Icons.restore_rounded),
                        label: const Text('Restore Tokens'),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ),
        ],
        if (restored.isNotEmpty) ...[
          const SizedBox(height: 16),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text(
                    'Restored Output',
                    style: TextStyle(
                      fontWeight: FontWeight.w700,
                      color: IronWardenTheme.amber,
                    ),
                  ),
                  const SizedBox(height: 8),
                  SelectableText(
                    restored,
                    key: const Key('quick_restore_output'),
                  ),
                ],
              ),
            ),
          ),
        ],
      ],
    );
  }
}
