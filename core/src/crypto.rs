use crate::error::SovereignError;
use aes_gcm::{aead::Aead, Aes256Gcm, Key, KeyInit, Nonce};
use hkdf::Hkdf;
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroize;

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String, // The username/tenant_id
    pub exp: usize,
    #[serde(default)]
    pub roles: Vec<String>,
}

pub struct JwtVerifier;

impl JwtVerifier {
    pub fn verify(
        token: &str,
        public_key_pem: &[u8],
        audience: &str,
        issuer: &str,
    ) -> Result<Claims, SovereignError> {
        if crate::fips::FipsValidator::is_fips_enabled() {
            return Self::verify_fips(token, public_key_pem, audience, issuer);
        }

        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_audience(&[audience]);
        validation.set_issuer(&[issuer]);

        let decoding_key = match DecodingKey::from_rsa_pem(public_key_pem) {
            Ok(k) => k,
            Err(_) => {
                return Err(SovereignError::InternalError(
                    "Invalid RSA Public Key Configuration".into(),
                ))
            }
        };

        match decode::<Claims>(token, &decoding_key, &validation) {
            Ok(token_data) => Ok(token_data.claims),
            Err(e) => {
                tracing::error!("JWT Validation Failure: {}", e);
                Err(SovereignError::UnauthorizedAccess(
                    "Invalid or Expired Token".into(),
                ))
            }
        }
    }

    fn verify_fips(
        token: &str,
        public_key_pem: &[u8],
        audience: &str,
        issuer: &str,
    ) -> Result<Claims, SovereignError> {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return Err(SovereignError::UnauthorizedAccess(
                "Invalid Token Format".into(),
            ));
        }

        let header_bytes = URL_SAFE_NO_PAD
            .decode(parts[0])
            .map_err(|_| SovereignError::UnauthorizedAccess("Invalid Header Format".into()))?;

        let header: serde_json::Value = serde_json::from_slice(&header_bytes)
            .map_err(|_| SovereignError::UnauthorizedAccess("Invalid Header JSON".into()))?;

        if header.get("alg").and_then(|v| v.as_str()) != Some("RS256") {
            tracing::error!("FIPS JWT Failure: Unsupported algorithm");
            return Err(SovereignError::UnauthorizedAccess(
                "Invalid or Expired Token".into(),
            ));
        }

        let msg = format!("{}.{}", parts[0], parts[1]);
        let sig = URL_SAFE_NO_PAD
            .decode(parts[2])
            .map_err(|_| SovereignError::UnauthorizedAccess("Invalid Signature Format".into()))?;

        #[cfg(feature = "fips-openssl")]
        let sig_valid = {
            use openssl::{hash::MessageDigest, pkey::PKey, sign::Verifier};

            let pkey = PKey::public_key_from_pem(public_key_pem).map_err(|e| {
                tracing::error!("FIPS JWT Failure: Invalid PEM - {}", e);
                SovereignError::InternalError("Invalid RSA Public Key Configuration".into())
            })?;

            let mut verifier = Verifier::new(MessageDigest::sha256(), &pkey).map_err(|e| {
                tracing::error!("FIPS JWT Failure: Verifier init failed - {}", e);
                SovereignError::InternalError("Failed to initialize verifier".into())
            })?;

            verifier.update(msg.as_bytes()).map_err(|e| {
                tracing::error!("FIPS JWT Failure: Verifier update failed - {}", e);
                SovereignError::InternalError("Failed to update verifier".into())
            })?;

            verifier.verify(&sig).unwrap_or(false)
        };

        #[cfg(not(feature = "fips-openssl"))]
        let sig_valid = {
            use rsa::pkcs1::DecodeRsaPublicKey;
            use rsa::pkcs1v15::{Signature, VerifyingKey};
            use rsa::pkcs8::DecodePublicKey;
            use rsa::signature::Verifier;

            let pem_str = std::str::from_utf8(public_key_pem).map_err(|e| {
                tracing::error!("FIPS JWT Failure: Non-UTF-8 PEM - {}", e);
                SovereignError::InternalError("Invalid RSA Public Key Configuration".into())
            })?;

            let pub_key = rsa::RsaPublicKey::from_public_key_pem(pem_str)
                .or_else(|_| rsa::RsaPublicKey::from_pkcs1_pem(pem_str))
                .map_err(|e| {
                    tracing::error!("FIPS JWT Failure: Invalid PEM - {}", e);
                    SovereignError::InternalError("Invalid RSA Public Key Configuration".into())
                })?;

            let verifying_key = VerifyingKey::<Sha256>::new(pub_key);
            match Signature::try_from(sig.as_slice()) {
                Ok(signature) => verifying_key.verify(msg.as_bytes(), &signature).is_ok(),
                Err(_) => false,
            }
        };

        if !sig_valid {
            tracing::error!("FIPS JWT Validation Failure: Signature mismatch");
            return Err(SovereignError::UnauthorizedAccess(
                "Invalid or Expired Token".into(),
            ));
        }

        let claims_bytes = URL_SAFE_NO_PAD
            .decode(parts[1])
            .map_err(|_| SovereignError::UnauthorizedAccess("Invalid Claims Format".into()))?;

        let claims_value: serde_json::Value = serde_json::from_slice(&claims_bytes)
            .map_err(|_| SovereignError::UnauthorizedAccess("Invalid Claims JSON".into()))?;

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as usize;

        // Provide leeway for token expiration (60 seconds) similar to jsonwebtoken default
        if let Some(exp) = claims_value.get("exp").and_then(|v| v.as_u64()) {
            if (exp as usize) + 60 < now {
                tracing::error!("FIPS JWT Validation Failure: Token expired");
                return Err(SovereignError::UnauthorizedAccess(
                    "Invalid or Expired Token".into(),
                ));
            }
        } else {
            tracing::error!("FIPS JWT Validation Failure: Missing exp claim");
            return Err(SovereignError::UnauthorizedAccess(
                "Invalid or Expired Token".into(),
            ));
        }

        let aud_valid = match claims_value.get("aud") {
            Some(serde_json::Value::String(s)) => s == audience,
            Some(serde_json::Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some(audience)),
            _ => false,
        };
        if !aud_valid {
            tracing::error!("FIPS JWT Validation Failure: Audience mismatch");
            return Err(SovereignError::UnauthorizedAccess(
                "Invalid or Expired Token".into(),
            ));
        }

        if claims_value.get("iss").and_then(|v| v.as_str()) != Some(issuer) {
            tracing::error!("FIPS JWT Validation Failure: Issuer mismatch");
            return Err(SovereignError::UnauthorizedAccess(
                "Invalid or Expired Token".into(),
            ));
        }

        let claims: Claims = serde_json::from_slice(&claims_bytes)
            .map_err(|_| SovereignError::UnauthorizedAccess("Invalid Claims Data".into()))?;

        Ok(claims)
    }

    /// Generates an ephemeral 2048-bit RSA keypair and a pre-signed demo JWT token
    /// for zero-config local testing and quickstart demos.
    pub fn generate_ephemeral_demo_keypair(
        audience: &str,
        issuer: &str,
    ) -> Result<(Vec<u8>, String), SovereignError> {
        use rsa::pkcs1::{EncodeRsaPrivateKey, LineEnding};
        use rsa::pkcs8::EncodePublicKey;

        let priv_key = rsa::RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).map_err(|e| {
            SovereignError::InternalError(format!(
                "Failed to generate ephemeral RSA keypair: {}",
                e
            ))
        })?;
        let priv_pem = priv_key.to_pkcs1_pem(LineEnding::LF).map_err(|e| {
            SovereignError::InternalError(format!("Failed to serialize RSA private key: {}", e))
        })?;
        let pub_pem = priv_key
            .to_public_key()
            .to_public_key_pem(LineEnding::LF)
            .map_err(|e| {
                SovereignError::InternalError(format!("Failed to serialize RSA public key: {}", e))
            })?
            .into_bytes();

        let encoding_key =
            jsonwebtoken::EncodingKey::from_rsa_pem(priv_pem.as_bytes()).map_err(|e| {
                SovereignError::InternalError(format!("Failed to load encoding key: {}", e))
            })?;
        drop(priv_pem);

        #[derive(Serialize)]
        struct DemoClaims<'a> {
            sub: &'a str,
            aud: &'a str,
            iss: &'a str,
            exp: usize,
            roles: Vec<&'a str>,
        }

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as usize;

        let claims = DemoClaims {
            sub: "demo_admin",
            aud: audience,
            iss: issuer,
            exp: now + 365 * 24 * 3600, // Valid for 1 year in demo mode
            roles: vec!["admin", "privileged_search"],
        };

        let mut header = jsonwebtoken::Header::new(Algorithm::RS256);
        header.kid = None;

        let token = jsonwebtoken::encode(&header, &claims, &encoding_key).map_err(|e| {
            SovereignError::InternalError(format!("Failed to generate demo JWT token: {}", e))
        })?;

        Ok((pub_pem, token))
    }
}

pub fn build_hkdf_info(info: &[u8], aad: &str) -> Vec<u8> {
    let aad_bytes = aad.as_bytes();

    // Pre-allocate the exact capacity to avoid reallocations
    // 4 bytes for info length + info payload + 4 bytes for aad length + aad payload
    let mut bound_context = Vec::with_capacity(8 + info.len() + aad_bytes.len());

    // 1. Push the length of `info` as a 32-bit Big-Endian integer
    bound_context.extend_from_slice(&(info.len() as u32).to_be_bytes());
    // 2. Push the `info` bytes
    bound_context.extend_from_slice(info);

    // 3. Push the length of `aad` as a 32-bit Big-Endian integer
    bound_context.extend_from_slice(&(aad_bytes.len() as u32).to_be_bytes());
    // 4. Push the `aad` bytes
    bound_context.extend_from_slice(aad_bytes);

    bound_context
}

/// Centralized utility for AAD-bound encryption using AES-256-GCM and HKDF.
/// This implementation ensures all sensitive data is bound to a specific user/tenant identity.
pub struct AadCipher;

impl AadCipher {
    /// Encrypts a payload with Associated Authenticated Data (AAD) and a secret pepper.
    pub fn encrypt(
        payload: &[u8],
        aad: &str,
        pepper: &[u8],
        info: &[u8],
    ) -> Result<Vec<u8>, SovereignError> {
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from(nonce_bytes);

        let bound_info = build_hkdf_info(info, aad);

        // Derive key using HKDF to ensure unique keys per context
        let hk = Hkdf::<Sha256>::new(None, pepper);
        let mut key_bytes = [0u8; 32];
        hk.expand(&bound_info, &mut key_bytes)
            .map_err(|_| SovereignError::InternalError("KDF expansion failed".into()))?;

        let key = Key::<Aes256Gcm>::from(key_bytes);
        let cipher = Aes256Gcm::new(&key);

        let aead_payload = aes_gcm::aead::Payload {
            msg: payload,
            aad: aad.as_bytes(),
        };

        let ciphertext = cipher
            .encrypt(&nonce, aead_payload)
            .map_err(|_| SovereignError::InternalError("Encryption failed".into()))?;

        // Securely erase key material from memory
        key_bytes.zeroize();

        let mut combined = nonce_bytes.to_vec();
        combined.extend(ciphertext);
        Ok(combined)
    }

    /// Decrypts a payload and verifies the Associated Authenticated Data (AAD).
    pub fn decrypt(
        combined: &[u8],
        aad: &str,
        pepper: &[u8],
        info: &[u8],
    ) -> Result<Vec<u8>, SovereignError> {
        if combined.len() < 12 {
            return Err(SovereignError::InternalError(
                "Corrupt ciphertext: too short".into(),
            ));
        }

        let (nonce_bytes, ciphertext) = combined.split_at(12);
        let nonce_arr: [u8; 12] = nonce_bytes.try_into().unwrap();
        let nonce = Nonce::from(nonce_arr);

        let bound_info = build_hkdf_info(info, aad);

        // Derive key using HKDF (must match encryption parameters)
        let hk = Hkdf::<Sha256>::new(None, pepper);
        let mut key_bytes = [0u8; 32];
        hk.expand(&bound_info, &mut key_bytes)
            .map_err(|_| SovereignError::InternalError("KDF expansion failed".into()))?;

        let key = Key::<Aes256Gcm>::from(key_bytes);
        let cipher = Aes256Gcm::new(&key);

        let aead_payload = aes_gcm::aead::Payload {
            msg: ciphertext,
            aad: aad.as_bytes(),
        };

        let decrypted = cipher.decrypt(&nonce, aead_payload).map_err(|_| {
            SovereignError::InternalError(
                "Decryption failed (Integrity Mismatch or Incorrect AAD)".into(),
            )
        })?;

        // Securely erase key material from memory
        key_bytes.zeroize();
        Ok(decrypted)
    }
}

/// Prefix marking a `jwt_public_key` buffer as an on-device loopback bearer verifier
/// rather than an RSA public key PEM.
pub const LOCAL_BEARER_VERIFIER_PREFIX: &[u8] = b"IW_LOCAL_TOKEN_V1:";

/// Generates a CSPRNG 32-byte encryption pepper and a CSPRNG `iw_local_<64-hex>` bearer token
/// for zero-config on-device execution.
pub fn generate_local_device_secrets() -> (Vec<u8>, String) {
    let mut pepper = vec![0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut pepper);

    let mut token_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut token_bytes);
    let token = format!("iw_local_{}", hex::encode(token_bytes));
    token_bytes.zeroize();

    (pepper, token)
}

/// Encodes a local device bearer token into a tagged verifier buffer stored in `BridgeState`.
pub fn encode_local_bearer_verifier(local_token: &str) -> Vec<u8> {
    let mut blob = Vec::with_capacity(LOCAL_BEARER_VERIFIER_PREFIX.len() + local_token.len());
    blob.extend_from_slice(LOCAL_BEARER_VERIFIER_PREFIX);
    blob.extend_from_slice(local_token.as_bytes());
    blob
}

/// Returns `true` when `blob` holds an encoded on-device loopback bearer verifier.
pub fn is_local_bearer_verifier(blob: &[u8]) -> bool {
    blob.starts_with(LOCAL_BEARER_VERIFIER_PREFIX)
}

/// Constant-time verification of a candidate bearer token against an encoded local verifier blob.
pub fn verify_local_bearer_token(
    candidate: &str,
    verifier_blob: &[u8],
) -> Result<Claims, SovereignError> {
    let expected = verifier_blob
        .strip_prefix(LOCAL_BEARER_VERIFIER_PREFIX)
        .ok_or_else(|| {
            SovereignError::UnauthorizedAccess("Invalid local bearer verifier format".into())
        })?;

    if expected.is_empty() || candidate.len() != expected.len() {
        return Err(SovereignError::UnauthorizedAccess(
            "Invalid Local Device Token".into(),
        ));
    }

    let diff = candidate
        .as_bytes()
        .iter()
        .zip(expected.iter())
        .fold(0u8, |acc, (&a, &b)| acc | (a ^ b));

    if diff == 0 {
        Ok(Claims {
            sub: "local_device".to_string(),
            exp: usize::MAX,
            roles: vec!["admin".to_string(), "privileged_search".to_string()],
        })
    } else {
        Err(SovereignError::UnauthorizedAccess(
            "Invalid Local Device Token".into(),
        ))
    }
}
