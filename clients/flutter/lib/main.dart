import 'package:flutter/material.dart';
import 'package:provider/provider.dart';

import 'data/repositories/shield_repository.dart';
import 'data/services/desktop_tray_service.dart';
import 'ui/core/ironwarden_theme.dart';
import 'ui/features/shield_home/view_models/shield_view_model.dart';
import 'ui/features/shield_home/views/shield_shell_screen.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const IronWardenApp());
}

class IronWardenApp extends StatelessWidget {
  const IronWardenApp({
    super.key,
    this.repository,
    this.trayService,
  });

  final ShieldRepository? repository;
  final DesktopTrayService? trayService;

  @override
  Widget build(BuildContext context) {
    final resolvedTray = trayService ?? createDesktopTrayService();
    return ChangeNotifierProvider<ShieldViewModel>(
      create: (_) {
        final vm = ShieldViewModel(
          repository: repository ?? ShieldRepository(),
        );
        vm.initialize();
        return vm;
      },
      child: MaterialApp(
        title: 'IronWarden',
        debugShowCheckedModeBanner: false,
        theme: IronWardenTheme.darkTheme(),
        home: Builder(
          builder: (context) => ShieldShellScreen(
            viewModel: context.read<ShieldViewModel>(),
            trayService: resolvedTray,
          ),
        ),
      ),
    );
  }
}
