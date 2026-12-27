import '../../domain/models/shield_models.dart';
import 'desktop_autowire_service.dart';

class StubDesktopAutoWireService implements DesktopAutoWireService {
  @override
  bool get isSupported => false;

  @override
  bool get isWindowsSystemProxySupported => false;

  @override
  Future<List<AutoWireStatus>> applyOnToggle({
    required int port,
    required String localToken,
  }) async =>
      const [];

  @override
  Future<List<AutoWireStatus>> restoreOnToggleOff() async => const [];

  @override
  Future<WindowsProxyState> inspectWindowsProxy({
    String? pacUrl,
    String? caCertPath,
  }) async =>
      const WindowsProxyState(
        supported: false,
        caTrusted: false,
        systemProxyEnabled: false,
      );

  @override
  Future<WindowsProxyState> installLocalCaCert(
    String caCertPath, {
    String? pacUrl,
  }) async =>
      const WindowsProxyState(
        supported: false,
        caTrusted: false,
        systemProxyEnabled: false,
      );

  @override
  Future<WindowsProxyState> setWindowsSystemProxy({
    required bool enable,
    required String pacUrl,
    String? caCertPath,
  }) async =>
      const WindowsProxyState(
        supported: false,
        caTrusted: false,
        systemProxyEnabled: false,
      );
}

DesktopAutoWireService createPlatformDesktopAutoWireService() =>
    StubDesktopAutoWireService();
