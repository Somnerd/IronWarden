//! Unit tests extracted from `iw_core`.

mod crypto_tests {
    use iw_core::crypto::*;
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    use serde::{Deserialize, Serialize};

    const PEPPER: &[u8; 32] = b"01234567890123456789012345678901";
    const INFO: &[u8] = b"test_info";

    #[test]
    fn test_aad_cipher_roundtrip() {
        let payload = b"super secret message";
        let aad = "tenant_id_123";

        let encrypted = AadCipher::encrypt(payload, aad, PEPPER, INFO).unwrap();
        let decrypted = AadCipher::decrypt(&encrypted, aad, PEPPER, INFO).unwrap();

        assert_eq!(payload.as_slice(), decrypted.as_slice());
    }

    #[test]
    fn test_aad_cipher_wrong_key() {
        let payload = b"super secret message";
        let aad = "tenant_id_123";
        let wrong_pepper = b"11234567890123456789012345678901";

        let encrypted = AadCipher::encrypt(payload, aad, PEPPER, INFO).unwrap();
        let decrypted = AadCipher::decrypt(&encrypted, aad, wrong_pepper, INFO);

        assert!(decrypted.is_err(), "Should fail decryption with wrong key");
    }

    #[test]
    fn test_aad_cipher_wrong_aad_rejection() {
        let payload = b"super secret message";

        let encrypted = AadCipher::encrypt(payload, "userA", PEPPER, INFO).unwrap();
        let decrypted = AadCipher::decrypt(&encrypted, "userB", PEPPER, INFO);

        assert!(
            decrypted.is_err(),
            "V-19 Isolation Violation: Decrypted with wrong AAD"
        );
    }

    #[test]
    fn test_aad_cipher_tampered_ciphertext() {
        let payload = b"super secret message";
        let aad = "tenant_id_123";

        let mut encrypted = AadCipher::encrypt(payload, aad, PEPPER, INFO).unwrap();

        // Tamper with the last byte
        if let Some(last) = encrypted.last_mut() {
            *last ^= 1;
        }

        let decrypted = AadCipher::decrypt(&encrypted, aad, PEPPER, INFO);
        assert!(decrypted.is_err(), "Should reject tampered ciphertext");
    }

    #[test]
    fn test_aad_cipher_empty_payload() {
        let payload = b"";
        let aad = "tenant_id_123";

        let encrypted = AadCipher::encrypt(payload, aad, PEPPER, INFO).unwrap();
        let decrypted = AadCipher::decrypt(&encrypted, aad, PEPPER, INFO).unwrap();

        assert_eq!(payload.as_slice(), decrypted.as_slice());
    }

    // JWT tests
    const PRIVATE_KEY_PEM: &[u8] = b"-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDWKHpjWw901PCx\nDi8HnsbyHY/+xBIpQQ7TpdJ5Kz2jjKoOUXGZbfmKneFXQH8BCCLTR9x7ufhwXI1B\nfn5Hi+7oD1xuAwz+u6gqeLyGbp8om5uoZhvzKnYeLNOC9qTXIzs24y8YWRDniluj\n/yKjyKttbfNzGg5UUlpSkoNmGIvQwzxN0wLLxCJRsJc5JV/AUGngK06p9T/hcu4V\naDW0bEene91pGixp90hDNVwKkDWz1PNU9KOwHuLIJxF+0EFSc3I+PNUqXG6P3In4\nC3JP5xd7ZrGDnNixfus1lXJxe8i/4+kO9Abuedb9BLHETAwHoN/yWy3TC1XLLLWV\n3CBqaumJAgMBAAECggEAFd4Aj+LtQ0TiUMnoeR2Neze+i3Pc1jPg6Nvj5QsfxPKT\ng1kYluM5BEjrs1DlcacG205ZT+mPhHWcLNBW4kUCaiqgtFEBGNpI07wL+qln/Kmq\n7WPZExgbrdLDmXnyyfmRzcsedMd/Z40On20T+JJVwsY5LLW/5HybjBaOw97aGUDu\nVXO8G2RLaDcrGIjydf8iXdKGldeVanFbAEbHuOcJceY3nW6EHawUctI7m22ZCtKu\nSgnA9SYiKamlNmEz223zeQh/K+8UNne3gERuxZ874c8t+Bi3cMInuPhpejl0bdCg\nYaJnL3OdMqnlWXm8mrHS05/XB2PyaFiw9ddtdcS5uwKBgQD04jwJSt3SwLzPRk+i\n5yZIVFoQ8T9O1+cQKQAXSwlN22//tpe44ba2C3FOkYrsU5bapT8VGnc8upQCDAk6\nyY6yeH5T5cFmylinNWFJAqHE2jV+wfbPgUmsRTYytIECq7OTixzLmLmY9vgaySBa\nARv6rGltDor38yxD7vo7sGz1gwKBgQDf4S9OXMB71Xv4xig5J9VjLN8A/u9kPjN/\npnibZF1/kQfpkekqbMveLZbbPKvGrCITiFlUTK9r9p2eBqUYtRyRV/BlKL71oVdB\nZiIivstEpucUhiKJiwrO8oJc/FpA+jRrfT5YBp07ki6jATLyuyVIBO3Rztm6AmXc\nS2EbdNaDAwKBgQCiVOZfcpWhg8qlzII2BuzFvcUGviWtaknt2IAK8N72EaUo6i2h\njV7FRsiRwMFK8A5sWmZ64tRwGW7L/JaRtdM2U9HKY9/U+AXUsfoPoAMEr3IO2R13\naMkhva+z5RwwXQnpoKox/Mfrsqu9dd5QS7P0dB5fAOj2fOi3D9ApiUZxaQKBgGY5\n56Tre0TQPVRh/xniE3C+m3FT9zGZqWA/PlEOKhdGvQstAf/KP+jKfljLQlBsZv7u\nQoPYpD0zFdODiz1V7Z58Phui2FdGfZYyMaIV5rEJWPipKvoNEDlgyJ/25qtG1ErE\nnIQLOR5raHor4Pyu8Z4KCiHERuzFjYdisAuedRjLAoGBAJTkcWpA/SKTkzjFNWfM\nYlzU1vsz9//0EHy//fDWeHqH6dWi1OOP/JnXtlDFHis6M/DvPeXAwjCFfXqnkbwZ\nPNa++c7N0aflBBOWUmo3+333Tqe/HXg/MKiAiIpRXJM2RAGUprL0P3XWXROMCwFQ\nOaWyPS+gFjrX3kXEYT60sBFa\n-----END PRIVATE KEY-----";

    const PUBLIC_KEY_PEM: &[u8] = b"-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA1ih6Y1sPdNTwsQ4vB57G\n8h2P/sQSKUEO06XSeSs9o4yqDlFxmW35ip3hV0B/AQgi00fce7n4cFyNQX5+R4vu\n6A9cbgMM/ruoKni8hm6fKJubqGYb8yp2HizTgvak1yM7NuMvGFkQ54pbo/8io8ir\nbW3zcxoOVFJaUpKDZhiL0MM8TdMCy8QiUbCXOSVfwFBp4CtOqfU/4XLuFWg1tGxH\np3vdaRosafdIQzVcCpA1s9TzVPSjsB7iyCcRftBBUnNyPjzVKlxuj9yJ+AtyT+cX\ne2axg5zYsX7rNZVycXvIv+PpDvQG7nnW/QSxxEwMB6Df8lst0wtVyyy1ldwgamrp\niQIDAQAB\n-----END PUBLIC KEY-----";

    #[derive(Debug, Serialize, Deserialize)]
    struct CustomClaims {
        sub: String,
        exp: usize,
        iss: String,
        aud: String,
        #[serde(default)]
        roles: Vec<String>,
    }

    fn generate_test_token(claims: &CustomClaims) -> String {
        let key = EncodingKey::from_rsa_pem(PRIVATE_KEY_PEM).unwrap();
        encode(&Header::new(Algorithm::RS256), claims, &key).unwrap()
    }

    #[test]
    fn test_jwt_valid_token() {
        let claims = CustomClaims {
            sub: "user_test".to_string(),
            exp: 9999999999, // far future
            iss: "test_issuer".to_string(),
            aud: "test_audience".to_string(),
            roles: vec![],
        };
        let token = generate_test_token(&claims);

        let verified = JwtVerifier::verify(&token, PUBLIC_KEY_PEM, "test_audience", "test_issuer");
        assert!(verified.is_ok());
        assert_eq!(verified.unwrap().sub, "user_test");
    }

    #[test]
    fn test_jwt_expired_token() {
        let claims = CustomClaims {
            sub: "user_test".to_string(),
            exp: 1000000000, // past
            iss: "test_issuer".to_string(),
            aud: "test_audience".to_string(),
            roles: vec![],
        };
        let token = generate_test_token(&claims);

        let verified = JwtVerifier::verify(&token, PUBLIC_KEY_PEM, "test_audience", "test_issuer");
        assert!(verified.is_err());
    }

    #[test]
    fn test_jwt_wrong_audience() {
        let claims = CustomClaims {
            sub: "user_test".to_string(),
            exp: 9999999999,
            iss: "test_issuer".to_string(),
            aud: "wrong_audience".to_string(),
            roles: vec![],
        };
        let token = generate_test_token(&claims);

        let verified = JwtVerifier::verify(&token, PUBLIC_KEY_PEM, "test_audience", "test_issuer");
        assert!(verified.is_err());
    }

    #[test]
    fn test_jwt_wrong_issuer() {
        let claims = CustomClaims {
            sub: "user_test".to_string(),
            exp: 9999999999,
            iss: "wrong_issuer".to_string(),
            aud: "test_audience".to_string(),
            roles: vec![],
        };
        let token = generate_test_token(&claims);

        let verified = JwtVerifier::verify(&token, PUBLIC_KEY_PEM, "test_audience", "test_issuer");
        assert!(verified.is_err());
    }

    #[test]
    fn test_jwt_invalid_pem() {
        let claims = CustomClaims {
            sub: "user_test".to_string(),
            exp: 9999999999,
            iss: "test_issuer".to_string(),
            aud: "test_audience".to_string(),
            roles: vec![],
        };
        let token = generate_test_token(&claims);

        let invalid_pem = b"-----BEGIN PUBLIC KEY-----\nabcd\n-----END PUBLIC KEY-----";
        let verified = JwtVerifier::verify(&token, invalid_pem, "test_audience", "test_issuer");
        assert!(verified.is_err());
    }

    #[test]
    fn test_jwt_tampered_signature() {
        let claims = CustomClaims {
            sub: "user_test".to_string(),
            exp: 9999999999,
            iss: "test_issuer".to_string(),
            aud: "test_audience".to_string(),
            roles: vec![],
        };
        let mut token = generate_test_token(&claims);

        // tamper signature
        token.pop();
        token.push('A');

        let verified = JwtVerifier::verify(&token, PUBLIC_KEY_PEM, "test_audience", "test_issuer");
        assert!(verified.is_err());
    }

    #[test]
    fn test_generate_ephemeral_demo_keypair_verifies_roundtrip() {
        let (pub_pem, demo_token) =
            JwtVerifier::generate_ephemeral_demo_keypair("demo-aud", "demo-iss")
                .expect("Ephemeral demo keypair generation must succeed");
        let pem_str = std::str::from_utf8(&pub_pem).expect("Public key must be valid UTF-8 PEM");
        assert!(
            pem_str.starts_with("-----BEGIN PUBLIC KEY-----"),
            "Unexpected PEM header: {}",
            pem_str
        );

        let verified = JwtVerifier::verify(&demo_token, &pub_pem, "demo-aud", "demo-iss")
            .expect("Ephemeral demo token must verify against its own public key");
        assert_eq!(verified.sub, "demo_admin");
        assert!(verified.roles.contains(&"admin".to_string()));
        assert!(verified.roles.contains(&"privileged_search".to_string()));

        assert!(
            JwtVerifier::verify(&demo_token, &pub_pem, "wrong-aud", "demo-iss").is_err(),
            "Token must be rejected for mismatched audience"
        );
        assert!(
            JwtVerifier::verify(&demo_token, &pub_pem, "demo-aud", "wrong-iss").is_err(),
            "Token must be rejected for mismatched issuer"
        );
    }
}

mod fips_tests {
    use iw_core::fips::FipsValidator;
    use std::sync::{Mutex, OnceLock};

    fn fips_env_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    struct EnvRestore(Vec<(&'static str, Option<String>)>);
    impl Drop for EnvRestore {
        fn drop(&mut self) {
            for (k, prev) in self.0.drain(..) {
                match prev {
                    Some(v) => std::env::set_var(k, v),
                    None => std::env::remove_var(k),
                }
            }
        }
    }

    #[test]
    fn test_fips_validator_env_toggle_and_readiness() {
        let _lock = fips_env_lock().lock().unwrap_or_else(|e| e.into_inner());
        let _restore = EnvRestore(vec![
            ("WARDEN_FIPS_MODE", std::env::var("WARDEN_FIPS_MODE").ok()),
            ("OPENSSL_FIPS", std::env::var("OPENSSL_FIPS").ok()),
        ]);

        std::env::remove_var("WARDEN_FIPS_MODE");
        std::env::remove_var("OPENSSL_FIPS");
        assert!(!FipsValidator::is_fips_enabled());
        assert!(FipsValidator::verify_readiness().is_ok());

        std::env::set_var("WARDEN_FIPS_MODE", "false");
        assert!(!FipsValidator::is_fips_enabled());

        std::env::set_var("WARDEN_FIPS_MODE", "0");
        assert!(!FipsValidator::is_fips_enabled());

        std::env::set_var("WARDEN_FIPS_MODE", "1");
        assert!(FipsValidator::is_fips_enabled());
        assert!(FipsValidator::verify_readiness().is_ok());

        std::env::set_var("WARDEN_FIPS_MODE", "true");
        std::env::set_var("OPENSSL_FIPS", "1");
        assert!(FipsValidator::is_fips_enabled());
        assert!(FipsValidator::verify_readiness().is_ok());
    }

    #[test]
    fn test_pure_rust_demo_keypair_and_fips_verify() {
        let _lock = fips_env_lock().lock().unwrap_or_else(|e| e.into_inner());
        let _restore = EnvRestore(vec![(
            "WARDEN_FIPS_MODE",
            std::env::var("WARDEN_FIPS_MODE").ok(),
        )]);

        let (pub_pem, token) = iw_core::crypto::JwtVerifier::generate_ephemeral_demo_keypair(
            "ironwarden",
            "ironwarden",
        )
        .expect("pure-Rust RSA demo keypair generation must succeed");

        std::env::remove_var("WARDEN_FIPS_MODE");
        let default_claims =
            iw_core::crypto::JwtVerifier::verify(&token, &pub_pem, "ironwarden", "ironwarden")
                .expect("default RS256 verification must succeed");
        assert_eq!(default_claims.sub, "demo_admin");

        std::env::set_var("WARDEN_FIPS_MODE", "true");
        let fips_claims =
            iw_core::crypto::JwtVerifier::verify(&token, &pub_pem, "ironwarden", "ironwarden")
                .expect("pure-Rust FIPS RS256 verification must succeed");
        assert_eq!(fips_claims.sub, "demo_admin");
        assert!(fips_claims.roles.contains(&"admin".to_string()));
    }
}

mod traits_tests {
    use iw_core::traits::*;
    use std::sync::atomic::Ordering;

    #[test]
    fn test_session_context_roundtrip() {
        let ctx = SessionContext::new();
        ctx.pii_to_token
            .insert("alice".to_string(), "[PERSON_1]".to_string());
        ctx.semantic_cache
            .insert("alice smith".to_string(), ("PERSON".to_string(), 0.99));
        ctx.next_id.store(5, Ordering::SeqCst);

        let state = SessionState::from(&ctx);
        assert_eq!(state.pii_to_token.get("alice").unwrap(), "[PERSON_1]");
        assert_eq!(state.semantic_cache.get("alice smith").unwrap().0, "PERSON");
        assert_eq!(state.next_id, 5);

        let ctx2 = SessionContext::from(state);
        assert_eq!(
            ctx2.pii_to_token.get("alice").unwrap().value(),
            "[PERSON_1]"
        );
        assert_eq!(ctx2.semantic_cache.get("alice smith").unwrap().0, "PERSON");
        assert_eq!(ctx2.next_id.load(Ordering::SeqCst), 5);
    }
}

mod platform_tests {
    use std::path::Path;

    #[test]
    fn test_disk_space_for_current_dir() {
        let space = iw_core::platform::disk_space_for_path(Path::new("."))
            .expect("disk_space_for_path should succeed on current directory");
        assert!(space.total_bytes > 0);
        assert!(space.available_bytes <= space.total_bytes);
    }
}
