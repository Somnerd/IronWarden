import 'package:flutter_secure_storage/flutter_secure_storage.dart';

abstract class SecretVaultService {
  Future<String?> readPepperHex();
  Future<void> writePepperHex(String value);
  Future<String?> readLocalToken();
  Future<void> writeLocalToken(String value);
}

/// Persists device secrets in Android Keystore, Windows Credential Manager/DPAPI,
/// macOS Keychain, or Linux Secret Service.
class KeystoreSecretVaultService implements SecretVaultService {
  KeystoreSecretVaultService({FlutterSecureStorage? storage})
      : _storage = storage ??
            const FlutterSecureStorage(
              aOptions: AndroidOptions(encryptedSharedPreferences: true),
              mOptions: MacOsOptions(useDataProtectionKeyChain: false),
            );

  static const _pepperKey = 'iw_pepper_hex';
  static const _tokenKey = 'iw_local_token';

  final FlutterSecureStorage _storage;

  @override
  Future<String?> readPepperHex() => _storage.read(key: _pepperKey);

  @override
  Future<void> writePepperHex(String value) =>
      _storage.write(key: _pepperKey, value: value);

  @override
  Future<String?> readLocalToken() => _storage.read(key: _tokenKey);

  @override
  Future<void> writeLocalToken(String value) =>
      _storage.write(key: _tokenKey, value: value);
}
