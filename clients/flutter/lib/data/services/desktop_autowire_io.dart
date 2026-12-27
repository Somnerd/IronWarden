import 'dart:convert';
import 'dart:io';
import '../../domain/models/shield_models.dart';
import 'desktop_autowire_service.dart';

class IoDesktopAutoWireService implements DesktopAutoWireService {
  static const _localCaCn = 'IronWarden Local Privacy Shield CA';
  static const _inetSettingsKey =
      r'HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings';
  static const _ffMarkerStart = '// IRONWARDEN_MANAGED_START';
  static const _ffMarkerEnd = '// IRONWARDEN_MANAGED_END';

  @override
  bool get isSupported =>
      Platform.isWindows || Platform.isMacOS || Platform.isLinux;

  @override
  bool get isWindowsSystemProxySupported =>
      Platform.isWindows || Platform.isMacOS || Platform.isLinux;

  String _homeDir() {
    if (Platform.isWindows) {
      return Platform.environment['USERPROFILE'] ?? '';
    }
    return Platform.environment['HOME'] ?? '';
  }

  File _activeEnvFile(String home) =>
      File('$home${Platform.pathSeparator}.ironwarden${Platform.pathSeparator}active_env.json');

  File _winProxyBackupFile(String home) => File(
      '$home${Platform.pathSeparator}.ironwarden${Platform.pathSeparator}win_proxy_backup.json');

  File _macProxyBackupFile(String home) => File(
      '$home${Platform.pathSeparator}.ironwarden${Platform.pathSeparator}macos_proxy_backup.json');

  File _linuxProxyBackupFile(String home) => File(
      '$home${Platform.pathSeparator}.ironwarden${Platform.pathSeparator}linux_proxy_backup.json');

  File _continueConfigFile(String home) =>
      File('$home${Platform.pathSeparator}.continue${Platform.pathSeparator}config.json');

  Directory _claudeDesktopDir(String home) {
    final sep = Platform.pathSeparator;
    if (Platform.isWindows) {
      final appData = Platform.environment['APPDATA'] ?? '';
      return Directory('$appData${sep}Claude');
    }
    if (Platform.isMacOS) {
      return Directory('$home${sep}Library${sep}Application Support${sep}Claude');
    }
    return Directory('$home$sep.config${sep}Claude');
  }

  @override
  Future<List<AutoWireStatus>> applyOnToggle({
    required int port,
    required String localToken,
  }) async {
    if (!isSupported) return const [];
    final home = _homeDir();
    if (home.isEmpty) return const [];

    final statuses = <AutoWireStatus>[];
    final envFile = _activeEnvFile(home);
    await envFile.parent.create(recursive: true);
    await envFile.writeAsString(
      const JsonEncoder.withIndent('  ').convert({
        'openai_base_url': 'http://127.0.0.1:$port/v1',
        'anthropic_base_url': 'http://127.0.0.1:$port',
        'bearer_token': localToken,
        'port': port,
      }),
    );
    statuses.add(
      AutoWireStatus(
        targetName: 'IronWarden Local Endpoint',
        detected: true,
        wired: true,
        detail: 'http://127.0.0.1:$port/v1 saved to ~/.ironwarden/active_env.json',
      ),
    );

    final continueFile = _continueConfigFile(home);
    if (continueFile.existsSync()) {
      final backupFile = File('${continueFile.path}.ironwarden.bak');
      try {
        final raw = await continueFile.readAsString();
        final decoded = jsonDecode(raw) as Map<String, dynamic>;
        if (!backupFile.existsSync()) {
          await backupFile.writeAsString(raw);
        }
        final models = decoded['models'];
        var updated = false;
        if (models is List) {
          for (final entry in models) {
            if (entry is Map<String, dynamic>) {
              entry['apiBase'] = 'http://127.0.0.1:$port/v1';
              updated = true;
            }
          }
        }
        if (updated) {
          await continueFile.writeAsString(
            const JsonEncoder.withIndent('  ').convert(decoded),
          );
        }
        statuses.add(
          AutoWireStatus(
            targetName: 'Continue.dev',
            detected: true,
            wired: updated,
            detail: updated
                ? 'Wired to 127.0.0.1:$port (backup saved)'
                : 'Detected config.json (no model entries updated)',
          ),
        );
      } catch (e) {
        statuses.add(
          AutoWireStatus(
            targetName: 'Continue.dev',
            detected: true,
            wired: false,
            detail: 'Skipped auto-wire: $e',
          ),
        );
      }
    } else {
      statuses.add(
        const AutoWireStatus(
          targetName: 'Continue.dev',
          detected: false,
          wired: false,
          detail: 'Not detected on this device',
        ),
      );
    }

    final claudeDir = _claudeDesktopDir(home);
    final claudeDetected = claudeDir.existsSync();
    statuses.add(
      AutoWireStatus(
        targetName: 'Claude Desktop',
        detected: claudeDetected,
        wired: false,
        detail: claudeDetected
            ? 'Detected — point MCP/base URL to 127.0.0.1:$port'
            : 'Not detected on this device',
      ),
    );

    return statuses;
  }

  @override
  Future<List<AutoWireStatus>> restoreOnToggleOff() async {
    if (!isSupported) return const [];
    final home = _homeDir();
    if (home.isEmpty) return const [];

    final statuses = <AutoWireStatus>[];
    final envFile = _activeEnvFile(home);
    if (envFile.existsSync()) {
      await envFile.delete();
    }

    final continueFile = _continueConfigFile(home);
    final backupFile = File('${continueFile.path}.ironwarden.bak');
    if (backupFile.existsSync()) {
      await backupFile.copy(continueFile.path);
      await backupFile.delete();
      statuses.add(
        const AutoWireStatus(
          targetName: 'Continue.dev',
          detected: true,
          wired: false,
          detail: 'Restored original config from backup',
        ),
      );
    }

    if (Platform.isWindows) {
      await _restoreWindowsPacProxy(home);
      await _syncFirefoxEnterpriseRoots(enable: false);
    } else if (Platform.isMacOS) {
      await _restoreMacOsPacProxy(home);
      await _syncFirefoxEnterpriseRoots(enable: false);
    } else if (Platform.isLinux) {
      await _restoreLinuxPacProxy(home);
      await _syncFirefoxEnterpriseRoots(enable: false);
    }

    return statuses;
  }

  Directory? _firefoxProfilesRoot() {
    if (Platform.isWindows) {
      final appData = Platform.environment['APPDATA'] ?? '';
      if (appData.isEmpty) return null;
      return Directory(
        '$appData${Platform.pathSeparator}Mozilla${Platform.pathSeparator}Firefox${Platform.pathSeparator}Profiles',
      );
    }
    if (Platform.isMacOS) {
      final home = _homeDir();
      if (home.isEmpty) return null;
      return Directory('$home/Library/Application Support/Firefox/Profiles');
    }
    if (Platform.isLinux) {
      final home = _homeDir();
      if (home.isEmpty) return null;
      return Directory('$home/.mozilla/firefox');
    }
    return null;
  }

  List<Directory> _listFirefoxProfileDirs() {
    final profilesRoot = _firefoxProfilesRoot();
    if (profilesRoot == null || !profilesRoot.existsSync()) return const [];
    final dirs = <Directory>[];
    for (final entity in profilesRoot.listSync()) {
      if (entity is! Directory) continue;
      if (Platform.isLinux) {
        final prefs = File('${entity.path}/prefs.js');
        final certDb = File('${entity.path}/cert9.db');
        if (!prefs.existsSync() && !certDb.existsSync()) continue;
      }
      dirs.add(entity);
    }
    return dirs;
  }

  /// Configures Mozilla Firefox profiles (`user.js`) to trust the OS Root CA store
  /// (`security.enterprise_roots.enabled = true`) and respect the OS PAC proxy
  /// (`network.proxy.type = 5`). Cleanly removes the managed block on disable.
  Future<int> _syncFirefoxEnterpriseRoots({required bool enable}) async {
    final profileDirs = _listFirefoxProfileDirs();
    if (profileDirs.isEmpty) return 0;

    var touched = 0;
    final block = [
      _ffMarkerStart,
      'user_pref("security.enterprise_roots.enabled", true);',
      'user_pref("network.proxy.type", 5);',
      _ffMarkerEnd,
    ].join('\n');

    final markerRegex = RegExp(
      '$_ffMarkerStart[\\s\\S]*?$_ffMarkerEnd\\r?\\n?',
      multiLine: true,
    );

    for (final entity in profileDirs) {
      final userJs = File('${entity.path}${Platform.pathSeparator}user.js');
      try {
        var existing = userJs.existsSync() ? await userJs.readAsString() : '';
        existing = existing.replaceAll(markerRegex, '').trimRight();
        if (enable) {
          final updated = existing.isEmpty ? '$block\n' : '$existing\n\n$block\n';
          await userJs.writeAsString(updated);
          touched++;
        } else if (userJs.existsSync()) {
          if (existing.isEmpty) {
            await userJs.delete();
          } else {
            await userJs.writeAsString('$existing\n');
          }
          touched++;
        }
      } catch (_) {}
    }
    return touched;
  }

  Future<bool> _hasFirefoxProfiles() async =>
      _listFirefoxProfileDirs().isNotEmpty;

  String _linuxNssDbDir() => '${_homeDir()}/.pki/nssdb';

  Future<({String mode, String url})> _readLinuxGsettingsProxy() async {
    try {
      final modeRes = await Process.run(
        'gsettings',
        ['get', 'org.gnome.system.proxy', 'mode'],
        runInShell: false,
      );
      final urlRes = await Process.run(
        'gsettings',
        ['get', 'org.gnome.system.proxy', 'autoconfig-url'],
        runInShell: false,
      );
      if (modeRes.exitCode != 0) return (mode: 'none', url: '');
      final mode = modeRes.stdout.toString().trim().replaceAll("'", '');
      final url = urlRes.stdout.toString().trim().replaceAll("'", '');
      return (mode: mode, url: url);
    } catch (_) {
      return (mode: 'none', url: '');
    }
  }

  Future<void> _restoreLinuxPacProxy(String home) async {
    final backupFile = _linuxProxyBackupFile(home);
    if (backupFile.existsSync()) {
      try {
        final decoded =
            jsonDecode(await backupFile.readAsString()) as Map<String, dynamic>;
        final prevMode = decoded['mode']?.toString() ?? 'none';
        final prevUrl = decoded['url']?.toString() ?? '';
        await Process.run(
          'gsettings',
          ['set', 'org.gnome.system.proxy', 'autoconfig-url', prevUrl],
          runInShell: false,
        );
        await Process.run(
          'gsettings',
          ['set', 'org.gnome.system.proxy', 'mode', prevMode],
          runInShell: false,
        );
        await backupFile.delete();
        return;
      } catch (_) {}
    }
    final cur = await _readLinuxGsettingsProxy();
    if (cur.mode == 'auto' &&
        cur.url.startsWith('http://127.0.0.1:') &&
        cur.url.endsWith('/proxy.pac')) {
      try {
        await Process.run(
          'gsettings',
          ['set', 'org.gnome.system.proxy', 'mode', 'none'],
          runInShell: false,
        );
      } catch (_) {}
    }
  }

  String _macLoginKeychainPath() =>
      '${_homeDir()}/Library/Keychains/login.keychain-db';

  Future<List<String>> _listMacNetworkServices() async {
    if (!Platform.isMacOS) return const [];
    try {
      final res = await Process.run(
        'networksetup',
        ['-listallnetworkservices'],
        runInShell: false,
      );
      if (res.exitCode != 0) return const [];
      return res.stdout
          .toString()
          .split('\n')
          .map((l) => l.trim())
          .where((l) =>
              l.isNotEmpty &&
              !l.startsWith('An asterisk') &&
              !l.startsWith('*'))
          .toList(growable: false);
    } catch (_) {
      return const [];
    }
  }

  Future<({String url, bool enabled})> _readMacServiceAutoProxy(
    String service,
  ) async {
    try {
      final res = await Process.run(
        'networksetup',
        ['-getautoproxyurl', service],
        runInShell: false,
      );
      if (res.exitCode != 0) return (url: '', enabled: false);
      final out = res.stdout.toString();
      final urlMatch = RegExp(r'^URL:\s*(.*)$', multiLine: true).firstMatch(out);
      final enMatch =
          RegExp(r'^Enabled:\s*(Yes|No)$', multiLine: true).firstMatch(out);
      final rawUrl = (urlMatch?.group(1) ?? '').trim();
      return (
        url: rawUrl == '(null)' ? '' : rawUrl,
        enabled: enMatch?.group(1)?.toLowerCase() == 'yes',
      );
    } catch (_) {
      return (url: '', enabled: false);
    }
  }

  Future<void> _restoreMacOsPacProxy(String home) async {
    final backupFile = _macProxyBackupFile(home);
    if (backupFile.existsSync()) {
      try {
        final decoded =
            jsonDecode(await backupFile.readAsString()) as Map<String, dynamic>;
        for (final entry in decoded.entries) {
          final service = entry.key;
          final state = entry.value as Map<String, dynamic>;
          final prevUrl = state['url']?.toString() ?? '';
          final prevEnabled = state['enabled'] == true;
          if (prevEnabled && prevUrl.isNotEmpty) {
            await Process.run(
              'networksetup',
              ['-setautoproxyurl', service, prevUrl],
              runInShell: false,
            );
            await Process.run(
              'networksetup',
              ['-setautoproxystate', service, 'on'],
              runInShell: false,
            );
          } else {
            await Process.run(
              'networksetup',
              ['-setautoproxystate', service, 'off'],
              runInShell: false,
            );
          }
        }
        await backupFile.delete();
        return;
      } catch (_) {}
    }

    // Fallback: disable any active IronWarden loopback PAC on macOS services.
    final services = await _listMacNetworkServices();
    for (final svc in services) {
      final cur = await _readMacServiceAutoProxy(svc);
      if (cur.enabled &&
          cur.url.startsWith('http://127.0.0.1:') &&
          cur.url.endsWith('/proxy.pac')) {
        await Process.run(
          'networksetup',
          ['-setautoproxystate', svc, 'off'],
          runInShell: false,
        );
      }
    }
  }

  Future<bool> _checkCaTrusted() async {
    if (Platform.isWindows) {
      try {
        final res = await Process.run(
          'certutil',
          ['-user', '-verifystore', 'Root', _localCaCn],
          runInShell: false,
        );
        return res.exitCode == 0;
      } catch (_) {
        return false;
      }
    }
    if (Platform.isMacOS) {
      try {
        final userRes = await Process.run(
          'security',
          ['find-certificate', '-c', _localCaCn, _macLoginKeychainPath()],
          runInShell: false,
        );
        if (userRes.exitCode == 0) return true;
        final sysRes = await Process.run(
          'security',
          ['find-certificate', '-c', _localCaCn, '/Library/Keychains/System.keychain'],
          runInShell: false,
        );
        return sysRes.exitCode == 0;
      } catch (_) {
        return false;
      }
    }
    if (Platform.isLinux) {
      try {
        final nssDir = _linuxNssDbDir();
        if (Directory(nssDir).existsSync()) {
          final res = await Process.run(
            'certutil',
            ['-d', 'sql:$nssDir', '-L', '-n', _localCaCn],
            runInShell: false,
          );
          if (res.exitCode == 0) return true;
        }
        for (final prof in _listFirefoxProfileDirs()) {
          if (File('${prof.path}/cert9.db').existsSync()) {
            final res = await Process.run(
              'certutil',
              ['-d', 'sql:${prof.path}', '-L', '-n', _localCaCn],
              runInShell: false,
            );
            if (res.exitCode == 0) return true;
          }
        }
        return false;
      } catch (_) {
        return false;
      }
    }
    return false;
  }

  Future<String?> _readCurrentAutoConfigUrl() async {
    if (!Platform.isWindows) return null;
    try {
      final res = await Process.run(
        'reg',
        ['query', _inetSettingsKey, '/v', 'AutoConfigURL'],
        runInShell: false,
      );
      if (res.exitCode != 0) return null;
      final out = res.stdout.toString();
      final match =
          RegExp(r'AutoConfigURL\s+REG_SZ\s+(.+)').firstMatch(out);
      return match?.group(1)?.trim();
    } catch (_) {
      return null;
    }
  }

  Future<void> _notifyWinInetProxyChange() async {
    if (!Platform.isWindows) return;
    try {
      await Process.run(
        'powershell',
        [
          '-NoProfile',
          '-NonInteractive',
          '-Command',
          r'Add-Type -TypeDefinition "using System; using System.Runtime.InteropServices; public class WinInet { [DllImport(\"wininet.dll\", SetLastError=true)] public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength); }"; [WinInet]::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0) | Out-Null; [WinInet]::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0) | Out-Null',
        ],
        runInShell: false,
      );
    } catch (_) {
      // Best-effort instant refresh for Chrome/Edge.
    }
  }

  Future<void> _restoreWindowsPacProxy(String home) async {
    final backupFile = _winProxyBackupFile(home);
    final current = await _readCurrentAutoConfigUrl();
    final isOurs = current != null &&
        current.startsWith('http://127.0.0.1:') &&
        current.endsWith('/proxy.pac');

    if (backupFile.existsSync()) {
      try {
        final decoded =
            jsonDecode(await backupFile.readAsString()) as Map<String, dynamic>;
        final prior = decoded['previous_auto_config_url']?.toString();
        if (prior != null && prior.isNotEmpty) {
          await Process.run(
            'reg',
            [
              'add',
              _inetSettingsKey,
              '/v',
              'AutoConfigURL',
              '/t',
              'REG_SZ',
              '/d',
              prior,
              '/f',
            ],
            runInShell: false,
          );
        } else {
          await Process.run(
            'reg',
            ['delete', _inetSettingsKey, '/v', 'AutoConfigURL', '/f'],
            runInShell: false,
          );
        }
        await backupFile.delete();
        await _notifyWinInetProxyChange();
      } catch (_) {}
    } else if (isOurs) {
      await Process.run(
        'reg',
        ['delete', _inetSettingsKey, '/v', 'AutoConfigURL', '/f'],
        runInShell: false,
      );
      await _notifyWinInetProxyChange();
    }
  }

  @override
  Future<WindowsProxyState> inspectWindowsProxy({
    String? pacUrl,
    String? caCertPath,
  }) async {
    if (!Platform.isWindows && !Platform.isMacOS && !Platform.isLinux) {
      return const WindowsProxyState(
        supported: false,
        caTrusted: false,
        systemProxyEnabled: false,
      );
    }
    final caTrusted = await _checkCaTrusted();
    String? currentPac;
    var enabled = false;

    if (Platform.isWindows) {
      currentPac = await _readCurrentAutoConfigUrl();
      enabled = currentPac != null &&
          currentPac.startsWith('http://127.0.0.1:') &&
          currentPac.endsWith('/proxy.pac');
    } else if (Platform.isMacOS) {
      final services = await _listMacNetworkServices();
      for (final svc in services) {
        final cur = await _readMacServiceAutoProxy(svc);
        if (cur.enabled &&
            cur.url.startsWith('http://127.0.0.1:') &&
            cur.url.endsWith('/proxy.pac')) {
          enabled = true;
          currentPac = cur.url;
          break;
        }
      }
    } else if (Platform.isLinux) {
      final cur = await _readLinuxGsettingsProxy();
      if (cur.mode == 'auto' &&
          cur.url.startsWith('http://127.0.0.1:') &&
          cur.url.endsWith('/proxy.pac')) {
        enabled = true;
        currentPac = cur.url;
      }
    }

    final osLabel = Platform.isMacOS
        ? 'macOS'
        : (Platform.isLinux ? 'Linux' : 'Windows');
    final hasFirefox = await _hasFirefoxProfiles();
    final ffHint = hasFirefox
        ? ' Firefox configured — restart Firefox once to apply Root CA & PAC.'
        : '';
    return WindowsProxyState(
      supported: true,
      caTrusted: caTrusted,
      systemProxyEnabled: enabled,
      pacUrl: pacUrl ?? currentPac,
      caCertPath: caCertPath,
      detail: enabled
          ? 'Selective AI proxy active ($currentPac) — non-AI sites bypass directly.$ffHint'
          : (caTrusted
              ? 'Local Root CA trusted. Flip $osLabel AI Proxy ON to route browser AI sites.'
              : 'Install the per-device Local Root CA once to enable transparent $osLabel AI proxy.'),
    );
  }

  @override
  Future<WindowsProxyState> installLocalCaCert(
    String caCertPath, {
    String? pacUrl,
  }) async {
    if (!Platform.isWindows && !Platform.isMacOS && !Platform.isLinux) {
      return const WindowsProxyState(
        supported: false,
        caTrusted: false,
        systemProxyEnabled: false,
      );
    }
    try {
      if (Platform.isLinux) {
        final nssDir = Directory(_linuxNssDbDir());
        if (!nssDir.existsSync()) {
          await nssDir.create(recursive: true);
        }
        var installedAny = false;
        String lastErr = '';
        final chromeRes = await Process.run(
          'certutil',
          [
            '-d',
            'sql:${nssDir.path}',
            '-A',
            '-t',
            'C,,',
            '-n',
            _localCaCn,
            '-i',
            caCertPath,
          ],
          runInShell: false,
        );
        if (chromeRes.exitCode == 0) {
          installedAny = true;
        } else {
          lastErr = chromeRes.stderr.toString().trim();
        }
        for (final prof in _listFirefoxProfileDirs()) {
          if (!File('${prof.path}/cert9.db').existsSync()) continue;
          final ffRes = await Process.run(
            'certutil',
            [
              '-d',
              'sql:${prof.path}',
              '-A',
              '-t',
              'C,,',
              '-n',
              _localCaCn,
              '-i',
              caCertPath,
            ],
            runInShell: false,
          );
          if (ffRes.exitCode == 0) installedAny = true;
        }
        final state = await inspectWindowsProxy(
          pacUrl: pacUrl,
          caCertPath: caCertPath,
        );
        if (!installedAny && !state.caTrusted) {
          return WindowsProxyState(
            supported: true,
            caTrusted: false,
            systemProxyEnabled: state.systemProxyEnabled,
            pacUrl: state.pacUrl,
            caCertPath: caCertPath,
            detail:
                'Install libnss3-tools (certutil) or import $caCertPath in browser Certificates ($lastErr).',
          );
        }
        return state;
      }

      final res = Platform.isMacOS
          ? await Process.run(
              'security',
              [
                'add-trusted-cert',
                '-r',
                'trustRoot',
                '-k',
                _macLoginKeychainPath(),
                caCertPath,
              ],
              runInShell: false,
            )
          : await Process.run(
              'certutil',
              ['-user', '-addstore', 'Root', caCertPath],
              runInShell: false,
            );
      final state = await inspectWindowsProxy(
        pacUrl: pacUrl,
        caCertPath: caCertPath,
      );
      if (res.exitCode != 0 && !state.caTrusted) {
        return WindowsProxyState(
          supported: true,
          caTrusted: false,
          systemProxyEnabled: state.systemProxyEnabled,
          pacUrl: state.pacUrl,
          caCertPath: caCertPath,
          detail: 'Certificate install cancelled or failed (${res.stderr}).',
        );
      }
      return state;
    } catch (e) {
      return WindowsProxyState(
        supported: true,
        caTrusted: false,
        systemProxyEnabled: false,
        pacUrl: pacUrl,
        caCertPath: caCertPath,
        detail: 'Failed to install Local Root CA: $e',
      );
    }
  }

  @override
  Future<WindowsProxyState> setWindowsSystemProxy({
    required bool enable,
    required String pacUrl,
    String? caCertPath,
  }) async {
    if (!Platform.isWindows && !Platform.isMacOS && !Platform.isLinux) {
      return const WindowsProxyState(
        supported: false,
        caTrusted: false,
        systemProxyEnabled: false,
      );
    }
    final home = _homeDir();
    if (!enable) {
      if (Platform.isWindows) {
        await _restoreWindowsPacProxy(home);
      } else if (Platform.isMacOS) {
        await _restoreMacOsPacProxy(home);
      } else if (Platform.isLinux) {
        await _restoreLinuxPacProxy(home);
      }
      await _syncFirefoxEnterpriseRoots(enable: false);
      return inspectWindowsProxy(pacUrl: pacUrl, caCertPath: caCertPath);
    }

    final caTrusted = await _checkCaTrusted();
    if (!caTrusted) {
      return WindowsProxyState(
        supported: true,
        caTrusted: false,
        systemProxyEnabled: false,
        pacUrl: pacUrl,
        caCertPath: caCertPath,
        detail:
            'Install the per-device Local Root CA first so browsers trust the local proxy.',
      );
    }

    if (Platform.isLinux) {
      final cur = await _readLinuxGsettingsProxy();
      final backupFile = _linuxProxyBackupFile(home);
      if (!backupFile.existsSync()) {
        await backupFile.parent.create(recursive: true);
        final isOurs = cur.url.startsWith('http://127.0.0.1:') &&
            cur.url.endsWith('/proxy.pac');
        await backupFile.writeAsString(
          jsonEncode({
            'mode': isOurs ? 'none' : cur.mode,
            'url': isOurs ? '' : cur.url,
          }),
        );
      }
      await Process.run(
        'gsettings',
        ['set', 'org.gnome.system.proxy', 'autoconfig-url', pacUrl],
        runInShell: false,
      );
      await Process.run(
        'gsettings',
        ['set', 'org.gnome.system.proxy', 'mode', 'auto'],
        runInShell: false,
      );
      await _syncFirefoxEnterpriseRoots(enable: true);
      return inspectWindowsProxy(pacUrl: pacUrl, caCertPath: caCertPath);
    }

    if (Platform.isMacOS) {
      final services = await _listMacNetworkServices();
      final backupFile = _macProxyBackupFile(home);
      if (!backupFile.existsSync()) {
        await backupFile.parent.create(recursive: true);
        final backupMap = <String, dynamic>{};
        for (final svc in services) {
          final cur = await _readMacServiceAutoProxy(svc);
          final isOurs = cur.url.startsWith('http://127.0.0.1:') &&
              cur.url.endsWith('/proxy.pac');
          backupMap[svc] = {
            'url': isOurs ? '' : cur.url,
            'enabled': isOurs ? false : cur.enabled,
          };
        }
        await backupFile.writeAsString(jsonEncode(backupMap));
      }
      for (final svc in services) {
        await Process.run(
          'networksetup',
          ['-setautoproxyurl', svc, pacUrl],
          runInShell: false,
        );
        await Process.run(
          'networksetup',
          ['-setautoproxystate', svc, 'on'],
          runInShell: false,
        );
      }
      await _syncFirefoxEnterpriseRoots(enable: true);
      return inspectWindowsProxy(pacUrl: pacUrl, caCertPath: caCertPath);
    }

    final current = await _readCurrentAutoConfigUrl();
    final backupFile = _winProxyBackupFile(home);
    if (!backupFile.existsSync()) {
      await backupFile.parent.create(recursive: true);
      final isOurs = current != null &&
          current.startsWith('http://127.0.0.1:') &&
          current.endsWith('/proxy.pac');
      await backupFile.writeAsString(
        jsonEncode({'previous_auto_config_url': isOurs ? '' : (current ?? '')}),
      );
    }

    await Process.run(
      'reg',
      [
        'add',
        _inetSettingsKey,
        '/v',
        'AutoConfigURL',
        '/t',
        'REG_SZ',
        '/d',
        pacUrl,
        '/f',
      ],
      runInShell: false,
    );
    await _notifyWinInetProxyChange();
    await _syncFirefoxEnterpriseRoots(enable: true);
    return inspectWindowsProxy(pacUrl: pacUrl, caCertPath: caCertPath);
  }
}

DesktopAutoWireService createPlatformDesktopAutoWireService() =>
    IoDesktopAutoWireService();
