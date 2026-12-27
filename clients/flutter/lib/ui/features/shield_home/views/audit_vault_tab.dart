import 'package:flutter/material.dart';
import '../../../core/ironwarden_theme.dart';
import '../view_models/shield_view_model.dart';

class AuditVaultTab extends StatelessWidget {
  const AuditVaultTab({super.key, required this.viewModel});

  final ShieldViewModel viewModel;

  @override
  Widget build(BuildContext context) {
    final audit = viewModel.auditStatus;

    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(20),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  'Cryptographic Audit Vault',
                  style: Theme.of(context).textTheme.titleMedium?.copyWith(
                        fontWeight: FontWeight.w700,
                      ),
                ),
                const SizedBox(height: 6),
                const Text(
                  'Every scrubbed prompt is sealed in an on-device AES-256-GCM + HMAC-SHA256 hash chain using your hardware keystore pepper.',
                  style: TextStyle(color: Colors.white60),
                ),
                const SizedBox(height: 16),
                FilledButton.icon(
                  key: const Key('verify_audit_btn'),
                  onPressed: viewModel.isVerifyingAudit
                      ? null
                      : viewModel.runAuditVerify,
                  icon: viewModel.isVerifyingAudit
                      ? const SizedBox(
                          width: 16,
                          height: 16,
                          child: CircularProgressIndicator(strokeWidth: 2),
                        )
                      : const Icon(Icons.verified_rounded),
                  label: const Text('Verify Chain Now'),
                ),
                if (audit != null) ...[
                  const SizedBox(height: 20),
                  Container(
                    padding: const EdgeInsets.all(14),
                    decoration: BoxDecoration(
                      color: (audit.chainIntact
                              ? IronWardenTheme.emerald
                              : IronWardenTheme.crimson)
                          .withValues(alpha: 0.14),
                      borderRadius: BorderRadius.circular(12),
                      border: Border.all(
                        color: audit.chainIntact
                            ? IronWardenTheme.emerald
                            : IronWardenTheme.crimson,
                      ),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          audit.chainIntact
                              ? 'CHAIN INTACT'
                              : 'VERIFICATION FAILED',
                          key: const Key('audit_status_badge'),
                          style: TextStyle(
                            fontWeight: FontWeight.w800,
                            letterSpacing: 0.8,
                            color: audit.chainIntact
                                ? IronWardenTheme.emerald
                                : IronWardenTheme.crimson,
                          ),
                        ),
                        const SizedBox(height: 6),
                        Text('Verified logs: ${audit.verifiedCount}'),
                        Text('Archived logs: ${audit.archivedCount}'),
                        Text(
                          'GDPR shredded tags: ${audit.gdprRedactedCount}',
                        ),
                        if (audit.failures.isNotEmpty) ...[
                          const SizedBox(height: 6),
                          ...audit.failures.map(
                            (f) => Text(
                              '• $f',
                              style: const TextStyle(color: Color(0xFFFCA5A5)),
                            ),
                          ),
                        ],
                      ],
                    ),
                  ),
                ],
              ],
            ),
          ),
        ),
      ],
    );
  }
}
