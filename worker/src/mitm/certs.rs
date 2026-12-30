use iw_core::SovereignError;
use moka::sync::Cache;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub const LOCAL_CA_COMMON_NAME: &str = "IronWarden Local Privacy Shield CA";
pub const CA_CERT_FILENAME: &str = "ironwarden-local-ca.crt";
const CA_KEY_FILENAME: &str = "ironwarden-local-ca.key";

pub struct LocalCaAuthority {
    ca_cert: Certificate,
    ca_key: KeyPair,
    ca_cert_pem: String,
    ca_cert_der: CertificateDer<'static>,
    ca_cert_path: PathBuf,
    leaf_cache: Cache<String, Arc<ServerConfig>>,
}

impl LocalCaAuthority {
    /// Loads an existing per-device Root CA from `certs_dir` or generates and persists a new one.
    /// Private key never leaves the local device.
    pub fn load_or_create(certs_dir: &Path) -> Result<Self, SovereignError> {
        std::fs::create_dir_all(certs_dir).map_err(|e| {
            SovereignError::InternalError(format!(
                "Failed to create certs dir '{}': {}",
                certs_dir.display(),
                e
            ))
        })?;

        let cert_path = certs_dir.join(CA_CERT_FILENAME);
        let key_path = certs_dir.join(CA_KEY_FILENAME);

        let (ca_cert, ca_key, ca_cert_pem) = if cert_path.exists() && key_path.exists() {
            let pem_cert = std::fs::read_to_string(&cert_path).map_err(|e| {
                SovereignError::InternalError(format!("Failed to read local CA cert: {}", e))
            })?;
            let pem_key = std::fs::read_to_string(&key_path).map_err(|e| {
                SovereignError::InternalError(format!("Failed to read local CA key: {}", e))
            })?;
            let key_pair = KeyPair::from_pem(&pem_key).map_err(|e| {
                SovereignError::InternalError(format!("Failed to parse local CA key: {}", e))
            })?;
            let params = build_ca_params();
            let cert = params.self_signed(&key_pair).map_err(|e| {
                SovereignError::InternalError(format!("Failed to reconstruct local CA cert: {}", e))
            })?;
            // Preserve the exact on-disk PEM so already-installed trust anchors match byte-for-byte.
            (cert, key_pair, pem_cert)
        } else {
            let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|e| {
                SovereignError::InternalError(format!("Failed to generate CA keypair: {}", e))
            })?;
            let params = build_ca_params();

            let cert = params.self_signed(&key_pair).map_err(|e| {
                SovereignError::InternalError(format!("Failed to self-sign local CA: {}", e))
            })?;
            let pem_cert = cert.pem();
            let pem_key = key_pair.serialize_pem();

            std::fs::write(&cert_path, &pem_cert).map_err(|e| {
                SovereignError::InternalError(format!("Failed to write local CA cert: {}", e))
            })?;
            write_private_key(&key_path, &pem_key)?;

            (cert, key_pair, pem_cert)
        };

        let ca_cert_der = parse_single_cert_pem(&ca_cert_pem)?;
        let leaf_cache = Cache::builder()
            .max_capacity(128)
            .time_to_live(Duration::from_secs(3600))
            .build();

        Ok(Self {
            ca_cert,
            ca_key,
            ca_cert_pem,
            ca_cert_der,
            ca_cert_path: cert_path,
            leaf_cache,
        })
    }

    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    pub fn ca_cert_path(&self) -> &Path {
        &self.ca_cert_path
    }

    /// Returns a cached TLS ServerConfig dynamically signed by this device's local Root CA for `host`.
    pub fn server_config_for_host(&self, host: &str) -> Result<Arc<ServerConfig>, SovereignError> {
        let normalized = host.trim().to_ascii_lowercase();
        if let Some(existing) = self.leaf_cache.get(&normalized) {
            return Ok(existing);
        }

        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|e| {
            SovereignError::InternalError(format!("Failed to generate leaf key: {}", e))
        })?;
        let mut params = CertificateParams::new(vec![normalized.clone()]).map_err(|e| {
            SovereignError::InternalError(format!(
                "Invalid host '{}' for leaf cert: {}",
                normalized, e
            ))
        })?;
        params
            .distinguished_name
            .push(DnType::CommonName, normalized.clone());
        params
            .distinguished_name
            .push(DnType::OrganizationName, "IronWarden Local Proxy");
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.not_before = rcgen::date_time_ymd(2025, 1, 1);
        params.not_after = rcgen::date_time_ymd(2030, 12, 31);

        let leaf_cert = params
            .signed_by(&leaf_key, &self.ca_cert, &self.ca_key)
            .map_err(|e| {
                SovereignError::InternalError(format!(
                    "Failed to sign leaf cert for '{}': {}",
                    normalized, e
                ))
            })?;

        let leaf_der = CertificateDer::from(leaf_cert.der().to_vec());
        let key_der = PrivateKeyDer::try_from(leaf_key.serialize_der()).map_err(|e| {
            SovereignError::InternalError(format!("Failed to convert leaf private key DER: {}", e))
        })?;

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut server_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| {
                SovereignError::InternalError(format!("Failed to build rustls ServerConfig: {}", e))
            })?
            .with_no_client_auth()
            .with_single_cert(vec![leaf_der, self.ca_cert_der.clone()], key_der)
            .map_err(|e| {
                SovereignError::InternalError(format!(
                    "Failed to attach leaf cert to TLS config: {}",
                    e
                ))
            })?;
        // Negotiate HTTP/1.1 inside the CONNECT tunnel so browsers stream cleanly without HTTP/2 muxing.
        server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

        let arc = Arc::new(server_cfg);
        self.leaf_cache.insert(normalized, Arc::clone(&arc));
        Ok(arc)
    }
}

fn build_ca_params() -> CertificateParams {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params
        .distinguished_name
        .push(DnType::CommonName, LOCAL_CA_COMMON_NAME);
    params
        .distinguished_name
        .push(DnType::OrganizationName, "IronWarden On-Device");
    params.not_before = rcgen::date_time_ymd(2025, 1, 1);
    params.not_after = rcgen::date_time_ymd(2036, 12, 31);
    params
}

fn parse_single_cert_pem(pem: &str) -> Result<CertificateDer<'static>, SovereignError> {
    let mut reader = std::io::Cursor::new(pem.as_bytes());
    let mut certs = Vec::new();
    for line in pem.lines() {
        let _ = line;
    }
    let _ = &mut reader;
    // Decode standard PEM base64 block directly without requiring rustls-pemfile.
    let mut b64 = String::new();
    let mut in_block = false;
    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN CERTIFICATE-----" {
            in_block = true;
            continue;
        }
        if trimmed == "-----END CERTIFICATE-----" {
            break;
        }
        if in_block {
            b64.push_str(trimmed);
        }
    }
    use base64::Engine;
    let der = base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .map_err(|e| {
            SovereignError::InternalError(format!("Failed to base64-decode CA cert PEM: {}", e))
        })?;
    certs.push(CertificateDer::from(der));
    certs
        .into_iter()
        .next()
        .ok_or_else(|| SovereignError::InternalError("Empty CA certificate PEM".into()))
}

fn write_private_key(path: &Path, pem_key: &str) -> Result<(), SovereignError> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|e| {
        SovereignError::InternalError(format!("Failed to open CA key '{}': {}", path.display(), e))
    })?;
    use std::io::Write;
    f.write_all(pem_key.as_bytes()).map_err(|e| {
        SovereignError::InternalError(format!(
            "Failed to write CA key '{}': {}",
            path.display(),
            e
        ))
    })
}
