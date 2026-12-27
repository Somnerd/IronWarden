import 'dart:async';
import 'dart:ui' show AppExitResponse;

import 'package:flutter/material.dart';
import '../../../../data/services/desktop_tray_service.dart';
import '../view_models/shield_view_model.dart';
import 'audit_vault_tab.dart';
import 'protection_tab.dart';
import 'quick_scrub_tab.dart';
import 'shielded_chat_tab.dart';
import 'web_ai_tab.dart';

class ShieldShellScreen extends StatefulWidget {
  const ShieldShellScreen({
    super.key,
    required this.viewModel,
    this.trayService = const NoOpDesktopTrayService(),
  });

  final ShieldViewModel viewModel;
  final DesktopTrayService trayService;

  @override
  State<ShieldShellScreen> createState() => _ShieldShellScreenState();
}

class _ShieldShellScreenState extends State<ShieldShellScreen>
    with WidgetsBindingObserver {
  int _selectedIndex = 0;
  AppLifecycleListener? _lifecycleListener;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    if (widget.viewModel.initialScrubInput != null &&
        widget.viewModel.initialScrubInput!.isNotEmpty) {
      _selectedIndex = 2;
    }
    widget.viewModel.addListener(_syncTrayFromViewModel);
    if (widget.trayService.isSupported) {
      _lifecycleListener = AppLifecycleListener(
        onExitRequested: () async {
          await widget.viewModel.shutdownForQuit();
          return AppExitResponse.exit;
        },
      );
      unawaited(_initTray());
    }
  }

  Future<void> _initTray() async {
    await widget.trayService.initialize(
      DesktopTrayActions(
        onToggleShield: (enable) => widget.viewModel.toggleShield(enable),
        onToggleSystemProxy: (enable) =>
            widget.viewModel.toggleWindowsVpnProxy(enable),
        onQuitRequested: () => widget.viewModel.shutdownForQuit(),
      ),
    );
    _syncTrayFromViewModel();
  }

  void _syncTrayFromViewModel() {
    if (!widget.trayService.isSupported) return;
    final vm = widget.viewModel;
    unawaited(
      widget.trayService.syncState(
        TrayStateSnapshot(
          shieldRunning: vm.status.running,
          proxySupported: vm.isWindowsSystemProxySupported,
          caTrusted: vm.windowsProxy.caTrusted,
          systemProxyEnabled: vm.windowsProxy.systemProxyEnabled,
          piiRedacted: vm.status.piiRedacted,
          promptsScanned: vm.status.promptsScanned,
        ),
      ),
    );
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) {
      widget.viewModel.refreshPlatformHookState();
    }
  }

  @override
  void dispose() {
    widget.viewModel.removeListener(_syncTrayFromViewModel);
    _lifecycleListener?.dispose();
    unawaited(widget.trayService.dispose());
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  static const _destinations = [
    NavigationDestination(
      icon: Icon(Icons.shield_outlined),
      selectedIcon: Icon(Icons.shield_rounded),
      label: 'Shield',
    ),
    NavigationDestination(
      icon: Icon(Icons.public_outlined),
      selectedIcon: Icon(Icons.public_rounded),
      label: 'Web AI',
    ),
    NavigationDestination(
      icon: Icon(Icons.cleaning_services_outlined),
      selectedIcon: Icon(Icons.cleaning_services_rounded),
      label: 'Scrub',
    ),
    NavigationDestination(
      icon: Icon(Icons.chat_bubble_outline),
      selectedIcon: Icon(Icons.chat_bubble_rounded),
      label: 'Chat',
    ),
    NavigationDestination(
      icon: Icon(Icons.verified_outlined),
      selectedIcon: Icon(Icons.verified_rounded),
      label: 'Audit',
    ),
  ];

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: widget.viewModel,
      builder: (context, _) {
        final pages = [
          ProtectionTab(viewModel: widget.viewModel),
          WebAiTab(viewModel: widget.viewModel),
          QuickScrubTab(viewModel: widget.viewModel),
          ShieldedChatTab(viewModel: widget.viewModel),
          AuditVaultTab(viewModel: widget.viewModel),
        ];

        final wide = MediaQuery.sizeOf(context).width >= 720;

        return Scaffold(
          appBar: AppBar(
            title: const Text(
              'IronWarden',
              style: TextStyle(fontWeight: FontWeight.w800),
            ),
            actions: [
              if (widget.trayService.isSupported)
                IconButton(
                  key: const Key('hide_to_tray_btn'),
                  tooltip: 'Minimize to System Tray',
                  icon: const Icon(Icons.minimize_rounded),
                  onPressed: () => widget.trayService.hideToTray(),
                ),
              Padding(
                padding: const EdgeInsets.only(right: 16),
                child: Chip(
                  visualDensity: VisualDensity.compact,
                  label: Text(
                    widget.viewModel.status.running ? 'ON-DEVICE ON' : 'PAUSED',
                    style: const TextStyle(
                      fontSize: 11,
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                ),
              ),
            ],
          ),
          body: wide
              ? Row(
                  children: [
                    NavigationRail(
                      selectedIndex: _selectedIndex,
                      onDestinationSelected: (i) =>
                          setState(() => _selectedIndex = i),
                      labelType: NavigationRailLabelType.all,
                      destinations: const [
                        NavigationRailDestination(
                          icon: Icon(Icons.shield_outlined),
                          selectedIcon: Icon(Icons.shield_rounded),
                          label: Text('Shield'),
                        ),
                        NavigationRailDestination(
                          icon: Icon(Icons.public_outlined),
                          selectedIcon: Icon(Icons.public_rounded),
                          label: Text('Web AI'),
                        ),
                        NavigationRailDestination(
                          icon: Icon(Icons.cleaning_services_outlined),
                          selectedIcon: Icon(Icons.cleaning_services_rounded),
                          label: Text('Scrub'),
                        ),
                        NavigationRailDestination(
                          icon: Icon(Icons.chat_bubble_outline),
                          selectedIcon: Icon(Icons.chat_bubble_rounded),
                          label: Text('Chat'),
                        ),
                        NavigationRailDestination(
                          icon: Icon(Icons.verified_outlined),
                          selectedIcon: Icon(Icons.verified_rounded),
                          label: Text('Audit'),
                        ),
                      ],
                    ),
                    const VerticalDivider(width: 1),
                    Expanded(child: pages[_selectedIndex]),
                  ],
                )
              : pages[_selectedIndex],
          bottomNavigationBar: wide
              ? null
              : NavigationBar(
                  selectedIndex: _selectedIndex,
                  onDestinationSelected: (i) =>
                      setState(() => _selectedIndex = i),
                  destinations: _destinations,
                ),
        );
      },
    );
  }
}
