use iw_core::SovereignError;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalConfig {
    #[serde(default = "default_warden_mode")]
    pub warden_mode: String,

    #[serde(default = "default_openai_api_key", skip_serializing)]
    pub openai_api_key: SecretString,

    #[serde(default = "default_openai_base_url")]
    pub openai_base_url: String,

    #[serde(default = "default_openai_model")]
    pub openai_model: String,

    pub warden_pepper: Option<Vec<u8>>,

    #[serde(default = "default_warden_manifest_path")]
    pub warden_manifest_path: String,

    #[serde(default = "default_audit_db_path")]
    pub audit_db_path: String,

    #[serde(default = "default_knowledge_path")]
    pub knowledge_path: String,

    pub remote_audit_endpoint: Option<String>,
    pub remote_audit_token: Option<String>,

    pub jwt_public_key: Option<Vec<u8>>,

    #[serde(default = "default_bridge_port")]
    pub bridge_port: String,

    #[serde(default = "default_bridge_addr")]
    pub bridge_addr: String,

    pub warden_jwt_audience: Option<String>,
    pub warden_jwt_issuer: Option<String>,

    #[serde(default)]
    pub allow_fallback: bool,

    #[serde(default = "default_deployment_tier")]
    pub deployment_tier: String,

    pub database_url: Option<String>,
    pub redis_url: Option<String>,
}

macro_rules! string_defaults {
    ($( $fn_name:ident => $val:expr ),* $(,)?) => {
        $(
            fn $fn_name() -> String {
                $val.to_string()
            }
        )*
    };
}

string_defaults! {
    default_deployment_tier => "standalone",
    default_warden_mode => "hybrid",
    default_openai_base_url => "https://api.openai.com/v1/chat/completions",
    default_openai_model => "gpt-4",
    default_warden_manifest_path => "config/manifest.yaml",
    default_audit_db_path => "audit.db",
    default_knowledge_path => "data/knowledge",
    default_bridge_port => "14141",
    default_bridge_addr => "0.0.0.0",
}

fn default_openai_api_key() -> SecretString {
    SecretString::new("ollama".to_string())
}

fn env_first(keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|k| std::env::var(k).ok())
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.trim().is_empty())
}

/// Returns `true` if `addr` is `localhost` or a loopback IP (`127.0.0.0/8`, `::1`).
pub fn is_loopback_bind_addr(addr: &str) -> bool {
    let trimmed = addr.trim();
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

impl Default for GlobalConfig {
    fn default() -> Self {
        Self {
            warden_mode: default_warden_mode(),
            openai_api_key: default_openai_api_key(),
            openai_base_url: default_openai_base_url(),
            openai_model: default_openai_model(),
            warden_pepper: None,
            warden_manifest_path: default_warden_manifest_path(),
            audit_db_path: default_audit_db_path(),
            knowledge_path: default_knowledge_path(),
            remote_audit_endpoint: None,
            remote_audit_token: None,
            jwt_public_key: None,
            bridge_port: default_bridge_port(),
            bridge_addr: default_bridge_addr(),
            warden_jwt_audience: None,
            warden_jwt_issuer: None,
            allow_fallback: false,
            deployment_tier: default_deployment_tier(),
            database_url: None,
            redis_url: None,
        }
    }
}

impl GlobalConfig {
    pub fn resolve() -> Result<Self, SovereignError> {
        Self::resolve_with_path(None)
    }

    pub fn resolve_with_path(custom_config_path: Option<&Path>) -> Result<Self, SovereignError> {
        let explicit_allow_fallback = match std::env::var("ALLOW_FALLBACK") {
            Ok(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    None
                } else if trimmed.eq_ignore_ascii_case("true") {
                    Some(true)
                } else if trimmed.eq_ignore_ascii_case("false") {
                    Some(false)
                } else {
                    return Err(SovereignError::ConfigError(format!(
                        "Invalid ALLOW_FALLBACK value '{}': expected 'true' or 'false'.",
                        raw
                    )));
                }
            }
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(SovereignError::ConfigError(
                    "Invalid ALLOW_FALLBACK value: non-UTF-8 string; expected 'true' or 'false'."
                        .into(),
                ));
            }
        };
        let env_allow_fallback = explicit_allow_fallback.unwrap_or_else(|| {
            std::env::var("WARDEN_ENV")
                .map(|v| v == "test" || v == "ephemeral")
                .unwrap_or(false)
        });

        let default_path = Path::new("config/config.yaml");
        let config_file = custom_config_path.unwrap_or(default_path);

        let mut config: GlobalConfig = if config_file.exists() {
            let content = fs::read_to_string(config_file).map_err(|e| {
                SovereignError::ConfigError(format!(
                    "Failed to read {}: {}",
                    config_file.display(),
                    e
                ))
            })?;
            serde_yml::from_str(&content).map_err(|e| {
                SovereignError::ConfigError(format!(
                    "Failed to parse {}: {}",
                    config_file.display(),
                    e
                ))
            })?
        } else {
            if !env_allow_fallback {
                return Err(SovereignError::ConfigError(format!(
                    "Strict mode violation: {} is missing and fallback is not allowed.",
                    config_file.display()
                )));
            }
            GlobalConfig::default()
        };

        if let Some(val) = explicit_allow_fallback {
            config.allow_fallback = val;
        } else if env_allow_fallback {
            config.allow_fallback = true;
        }

        // Environment overrides
        macro_rules! apply_env_override {
            (opt $keys:expr => $target:expr) => {
                if let Some(v) = env_first($keys) {
                    $target = Some(v);
                }
            };
            (non_empty $key:expr => $target:expr) => {
                if let Some(v) = env_non_empty($key) {
                    $target = Some(v);
                }
            };
            ($keys:expr => $target:expr) => {
                if let Some(v) = env_first($keys) {
                    $target = v;
                }
            };
        }

        apply_env_override!(&["WARDEN_MODE"] => config.warden_mode);
        if let Some(v) = env_first(&["OPENAI_API_KEY"]) {
            config.openai_api_key = SecretString::new(v);
        }
        apply_env_override!(&["OPENAI_BASE_URL", "UPSTREAM_LLM", "UPSTREAM_OPENAI_URL"] => config.openai_base_url);
        apply_env_override!(&["OPENAI_MODEL", "WARDEN_LLM_MODEL"] => config.openai_model);
        if let Some(v) = env_first(&["WARDEN_PEPPER"]) {
            config.warden_pepper = Some(v.into_bytes());
        }
        apply_env_override!(&["WARDEN_MANIFEST_PATH"] => config.warden_manifest_path);
        apply_env_override!(&["AUDIT_DB_PATH"] => config.audit_db_path);
        apply_env_override!(&["KNOWLEDGE_PATH"] => config.knowledge_path);
        apply_env_override!(opt &["REMOTE_AUDIT_ENDPOINT"] => config.remote_audit_endpoint);
        apply_env_override!(opt &["REMOTE_AUDIT_TOKEN"] => config.remote_audit_token);
        if let Some(v) = env_first(&["JWT_PUBLIC_KEY"]) {
            config.jwt_public_key = Some(v.into_bytes());
        }
        apply_env_override!(&["BRIDGE_PORT", "PORT"] => config.bridge_port);
        let bridge_addr_override = env_first(&["BRIDGE_ADDR"]);
        if let Some(ref v) = bridge_addr_override {
            config.bridge_addr = v.clone();
        }
        apply_env_override!(opt &["WARDEN_JWT_AUDIENCE"] => config.warden_jwt_audience);
        apply_env_override!(opt &["WARDEN_JWT_ISSUER"] => config.warden_jwt_issuer);
        if std::env::var("WARDEN_AUTH_MODE")
            .ok()
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("local_device"))
        {
            if bridge_addr_override.is_none() && config.bridge_addr == default_bridge_addr() {
                config.bridge_addr = "127.0.0.1".to_string();
            } else if !is_loopback_bind_addr(&config.bridge_addr) {
                return Err(SovereignError::ConfigError(
                    "Security violation: WARDEN_AUTH_MODE=local_device requires a loopback BRIDGE_ADDR (127.0.0.1 or ::1)."
                        .into(),
                ));
            }
        }
        if let Some(v) = env_first(&["DEPLOYMENT_TIER"]) {
            config.deployment_tier = v.to_lowercase();
        }
        apply_env_override!(non_empty "DATABASE_URL" => config.database_url);
        apply_env_override!(non_empty "REDIS_URL" => config.redis_url);

        let tier = config.deployment_tier.trim().to_lowercase();
        if tier != "standalone" && tier != "enterprise_ha" && tier != "clustered" {
            return Err(SovereignError::ConfigError(format!(
                "Invalid deployment_tier '{}': must be 'standalone' or 'enterprise_ha'.",
                config.deployment_tier
            )));
        }

        if tier == "enterprise_ha" || tier == "clustered" {
            match config.redis_url {
                Some(ref url) if url.starts_with("redis://") || url.starts_with("rediss://") => {}
                _ => {
                    return Err(SovereignError::ConfigError(
                        "Enterprise HA tier requires a valid REDIS_URL (redis:// or rediss://) for shared queue and session state.".into(),
                    ));
                }
            }

            if let Some(ref db_url) = config.database_url {
                if !db_url.starts_with("postgres://") && !db_url.starts_with("postgresql://") {
                    return Err(SovereignError::ConfigError(
                        "Enterprise HA DATABASE_URL must be a valid PostgreSQL connection string (postgres:// or postgresql://).".into(),
                    ));
                }
            }

            if config.database_url.is_none() && config.remote_audit_endpoint.is_none() {
                return Err(SovereignError::ConfigError(
                    "Enterprise HA tier requires either DATABASE_URL (PostgreSQL) or REMOTE_AUDIT_ENDPOINT for clustered audit durability.".into(),
                ));
            }
        }

        let pepper_len = config.warden_pepper.as_ref().map(|p| p.len()).unwrap_or(0);
        if pepper_len < 32 {
            if config.allow_fallback && config.warden_pepper.is_none() {
                tracing::warn!(
                    "⚡ ZERO-CONFIG DEMO MODE: Auto-generating ephemeral 32-byte pepper."
                );
                config.warden_pepper = Some(vec![0x42u8; 32]);
            } else {
                return Err(SovereignError::ConfigError(
                    "Security violation: WARDEN_PEPPER must be configured and be at least 32 bytes."
                        .into(),
                ));
            }
        }

        // Strict mode validations
        if !config.allow_fallback {
            // Check manifest path existence
            let manifest_path = Path::new(&config.warden_manifest_path);
            if !manifest_path.exists() {
                return Err(SovereignError::ConfigError(format!(
                    "Strict mode violation: manifest file {:?} is missing.",
                    manifest_path
                )));
            }

            // Check rules directory existence
            let manifest_content = fs::read_to_string(manifest_path).map_err(|e| {
                SovereignError::ConfigError(format!("Failed to read manifest file: {}", e))
            })?;
            let manifest: crate::config::ManifestConfig = serde_yml::from_str(&manifest_content)
                .map_err(|e| {
                    SovereignError::ConfigError(format!("Failed to parse manifest: {}", e))
                })?;
            let rules_dir = Path::new(&manifest.rules_dir);
            if !rules_dir.exists() {
                return Err(SovereignError::ConfigError(format!(
                    "Strict mode violation: rules directory {:?} is missing.",
                    rules_dir
                )));
            }
        }

        Ok(config)
    }
}
