use super::BridgeState;
use crate::metrics::RedactionEvent;
use crate::proxy::{authenticate_claims, merge_token_map, AuthPolicy};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse,
    },
    routing::{get, post},
    Json, Router,
};
use futures::Stream;
use hkdf::Hkdf;
use iw_core::{Redaction, SovereignError, TokenMap, KDF_SALT_GENESIS, KDF_SALT_INTEGRITY};
use iw_warden::presets::PresetId;
use rusqlite::{Connection, OpenFlags};
use secrecy::{ExposeSecret, SecretVec};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::convert::Infallible;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};
use zeroize::Zeroize;

const ADMIN_POLICY: AuthPolicy<'static> = AuthPolicy {
    require_strict_aud_iss: false,
    required_roles: &["admin"],
};

/// Callback allowing the Management API to hot-swap the active `WardenEngine` preset.
pub type PresetSwitchFn = Arc<dyn Fn(PresetId) -> Result<(), SovereignError> + Send + Sync>;

/// Managed enterprise policy payload accepted by `StartShieldConfig.managed_policy`
/// and `iw_apply_managed_policy(policy_json)`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ManagedPolicyPayload {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub org_id: Option<String>,
    #[serde(default)]
    pub org_name: Option<String>,
    #[serde(default)]
    pub policy_version: Option<u64>,
    #[serde(default = "default_unmanaged_mode")]
    pub mode: String,
    #[serde(default)]
    pub locked_preset: Option<String>,
    #[serde(default)]
    pub extra_rules_yaml: Option<String>,
    #[serde(default)]
    pub custom_ai_hosts: Vec<String>,
    #[serde(default)]
    pub blocked_ai_hosts: Vec<String>,
    #[serde(default)]
    pub gateway_url: Option<String>,
    #[serde(default)]
    pub remote_audit_endpoint: Option<String>,
    #[serde(default)]
    pub remote_audit_token: Option<String>,
}

fn default_unmanaged_mode() -> String {
    "unmanaged".to_string()
}

/// Active managed enterprise runtime state tracked in `ManagementContext`.
#[derive(Debug, Clone)]
pub struct ManagedRuntimeState {
    pub managed: bool,
    pub org_id: Option<String>,
    pub org_name: Option<String>,
    pub policy_version: Option<u64>,
    pub mode: String,
    pub locked_preset: Option<String>,
    pub extra_rules_yaml: Option<String>,
    pub custom_ai_hosts: Vec<String>,
    pub blocked_ai_hosts: Vec<String>,
    pub gateway_url: Option<String>,
    pub remote_audit_active: bool,
}

impl Default for ManagedRuntimeState {
    fn default() -> Self {
        Self {
            managed: false,
            org_id: None,
            org_name: None,
            policy_version: None,
            mode: default_unmanaged_mode(),
            locked_preset: None,
            extra_rules_yaml: None,
            custom_ai_hosts: Vec::new(),
            blocked_ai_hosts: Vec::new(),
            gateway_url: None,
            remote_audit_active: false,
        }
    }
}

/// Optional management configuration attached to the loopback `/api/v1/*` routes.
pub struct ManagementContext {
    pub active_preset: RwLock<PresetId>,
    pub preset_switcher: Option<PresetSwitchFn>,
    pub audit_db_path: Option<String>,
    pub pepper: Option<Arc<SecretVec<u8>>>,
    pub managed_state: RwLock<ManagedRuntimeState>,
}

impl Default for ManagementContext {
    fn default() -> Self {
        Self {
            active_preset: RwLock::new(PresetId::FullSovereign),
            preset_switcher: None,
            audit_db_path: None,
            pepper: None,
            managed_state: RwLock::new(ManagedRuntimeState::default()),
        }
    }
}

#[derive(Clone)]
pub(crate) struct MgmtState {
    pub bridge: Arc<BridgeState>,
    pub mgmt: Arc<ManagementContext>,
}

#[derive(Serialize)]
pub struct DiskSpaceDto {
    pub total_bytes: u64,
    pub available_bytes: u64,
}

#[derive(Serialize)]
pub struct StatusResponse {
    pub status: &'static str,
    pub version: &'static str,
    pub uptime_seconds: u64,
    pub active_preset: String,
    pub ner_mode: &'static str,
    pub prompts_scanned: u64,
    pub pii_entities_redacted: u64,
    pub injections_blocked: u64,
    pub ocr_capabilities: crate::OcrCapabilities,
    pub disk_space: Option<DiskSpaceDto>,
    pub managed: bool,
    pub managed_org_name: Option<String>,
    pub managed_policy_version: Option<u64>,
    pub managed_mode: String,
    pub locked_preset: Option<String>,
    pub blocked_ai_hosts: Vec<String>,
    pub remote_audit_active: bool,
}

#[derive(Deserialize)]
pub struct ScrubRequest {
    pub text: String,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub check_injection: Option<bool>,
    #[serde(default)]
    pub preview_only: bool,
}

#[derive(Serialize)]
pub struct ScrubResponse {
    pub sanitized_text: String,
    pub is_blocked: bool,
    pub redactions: Vec<Redaction>,
    pub token_map: TokenMap,
}

#[derive(Deserialize)]
pub struct RestoreRequest {
    pub text: String,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub token_map: Option<TokenMap>,
}

#[derive(Serialize)]
pub struct RestoreResponse {
    pub restored_text: String,
}

#[derive(Serialize)]
pub struct PresetDto {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub active: bool,
}

#[derive(Deserialize)]
pub struct SelectPresetRequest {
    pub preset: String,
}

#[derive(Serialize)]
pub struct SelectPresetResponse {
    pub ok: bool,
    pub active_preset: &'static str,
}

#[derive(Serialize)]
pub struct AuditVerifyResponse {
    pub configured: bool,
    pub chain_intact: bool,
    pub verified_count: usize,
    pub archived_count: usize,
    pub gdpr_redacted_count: usize,
    pub failures: Vec<String>,
}

fn is_allowed_extension_or_loopback_origin(origin: &str) -> bool {
    origin.starts_with("chrome-extension://")
        || origin.starts_with("moz-extension://")
        || origin.starts_with("extension://")
        || origin.starts_with("http://127.0.0.1")
        || origin.starts_with("http://localhost")
}

async fn local_extension_cors_middleware(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let allowed_origin = request
        .headers()
        .get(axum::http::header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .filter(|o| is_allowed_extension_or_loopback_origin(o))
        .map(ToOwned::to_owned);

    if request.method() == axum::http::Method::OPTIONS {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        if let Some(origin) = allowed_origin {
            if let Ok(val) = axum::http::HeaderValue::from_str(&origin) {
                resp.headers_mut()
                    .insert(axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN, val);
                resp.headers_mut().insert(
                    axum::http::header::ACCESS_CONTROL_ALLOW_METHODS,
                    axum::http::HeaderValue::from_static("GET, POST, OPTIONS"),
                );
                resp.headers_mut().insert(
                    axum::http::header::ACCESS_CONTROL_ALLOW_HEADERS,
                    axum::http::HeaderValue::from_static("Authorization, Content-Type"),
                );
            }
        }
        return resp;
    }

    let mut resp = next.run(request).await;
    if let Some(origin) = allowed_origin {
        if let Ok(val) = axum::http::HeaderValue::from_str(&origin) {
            resp.headers_mut()
                .insert(axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN, val);
            resp.headers_mut().insert(
                axum::http::header::VARY,
                axum::http::HeaderValue::from_static("Origin"),
            );
        }
    }
    resp
}

pub(crate) fn management_router(bridge: Arc<BridgeState>, mgmt: Arc<ManagementContext>) -> Router {
    Router::new()
        .route("/api/v1/status", get(handle_status))
        .route("/api/v1/scrub", post(handle_scrub))
        .route("/api/v1/restore", post(handle_restore))
        .route("/api/v1/presets", get(handle_list_presets))
        .route("/api/v1/presets/select", post(handle_select_preset))
        .route("/api/v1/events", get(handle_list_events))
        .route("/api/v1/events/stream", get(handle_events_stream))
        .route("/api/v1/audit/verify", get(handle_audit_verify))
        .with_state(MgmtState { bridge, mgmt })
        .layer(axum::middleware::from_fn(local_extension_cors_middleware))
}

fn current_preset(mgmt: &ManagementContext) -> PresetId {
    mgmt.active_preset
        .read()
        .map(|g| *g)
        .unwrap_or(PresetId::FullSovereign)
}

async fn handle_status(
    State(ctx): State<MgmtState>,
    headers: HeaderMap,
) -> Result<Json<StatusResponse>, (StatusCode, String)> {
    authenticate_claims(&headers, &ctx.bridge.jwt_public_key, &ADMIN_POLICY).await?;

    let storage_ok = ctx.bridge.storage.check_health().await.is_ok();
    let ner_mode = iw_warden::ai::NerMode::from_env()
        .map(|m| m.as_str())
        .unwrap_or("hybrid");
    let disk_path = ctx.mgmt.audit_db_path.as_deref().unwrap_or(".");
    let disk_space =
        iw_core::platform::disk_space_for_path(Path::new(disk_path)).map(|s| DiskSpaceDto {
            total_bytes: s.total_bytes,
            available_bytes: s.available_bytes,
        });

    let managed = ctx
        .mgmt
        .managed_state
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();

    Ok(Json(StatusResponse {
        status: if storage_ok { "HEALTHY" } else { "DEGRADED" },
        version: env!("CARGO_PKG_VERSION"),
        uptime_seconds: ctx.bridge.metrics.uptime_seconds(),
        active_preset: current_preset(&ctx.mgmt).as_str().to_string(),
        ner_mode,
        prompts_scanned: ctx.bridge.metrics.prompts_scanned.load(Ordering::Relaxed),
        pii_entities_redacted: ctx
            .bridge
            .metrics
            .pii_entities_redacted
            .load(Ordering::Relaxed),
        injections_blocked: ctx
            .bridge
            .metrics
            .injections_blocked
            .load(Ordering::Relaxed),
        ocr_capabilities: crate::ocr_capabilities(),
        disk_space,
        managed: managed.managed,
        managed_org_name: managed.org_name,
        managed_policy_version: managed.policy_version,
        managed_mode: managed.mode,
        locked_preset: managed.locked_preset,
        blocked_ai_hosts: managed.blocked_ai_hosts,
        remote_audit_active: managed.remote_audit_active,
    }))
}

async fn handle_scrub(
    State(ctx): State<MgmtState>,
    headers: HeaderMap,
    Json(req): Json<ScrubRequest>,
) -> Result<Json<ScrubResponse>, (StatusCode, String)> {
    let (auth_user, _) =
        authenticate_claims(&headers, &ctx.bridge.jwt_public_key, &ADMIN_POLICY).await?;

    if req.preview_only {
        let ephemeral_session = iw_core::SessionContext::new();
        let report = ctx
            .bridge
            .shield
            .sanitize_prompt_opts(
                &req.text,
                Some(&ephemeral_session),
                req.check_injection.unwrap_or(false),
            )
            .await
            .map_err(|e| match e {
                SovereignError::UnauthorizedAccess(msg) => (StatusCode::BAD_REQUEST, msg),
                other => (StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
            })?;

        return Ok(Json(ScrubResponse {
            sanitized_text: report.sanitized_text,
            is_blocked: report.is_blocked,
            redactions: report.redactions,
            token_map: report.token_map,
        }));
    }

    let session_owner = req
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&auth_user)
        .to_string();

    let session = ctx
        .bridge
        .session_manager
        .get_session(&session_owner)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let report = ctx
        .bridge
        .shield
        .sanitize_prompt_opts(
            &req.text,
            Some(&session),
            req.check_injection.unwrap_or(true),
        )
        .await
        .map_err(|e| match e {
            SovereignError::UnauthorizedAccess(msg) => (StatusCode::BAD_REQUEST, msg),
            other => (StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
        })?;

    if let Err(e) = ctx
        .bridge
        .storage
        .log_audit_event(&report, &req.text, &session_owner)
        .await
    {
        return Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()));
    }

    if report.is_blocked {
        ctx.bridge
            .metrics
            .injections_blocked
            .fetch_add(1, Ordering::Relaxed);
    }
    if !report.token_map.is_empty() {
        ctx.bridge
            .metrics
            .pii_entities_redacted
            .fetch_add(report.token_map.len() as u64, Ordering::Relaxed);
    }
    ctx.bridge
        .metrics
        .record_redaction_event("direct_scrub", &report);

    let _ = ctx
        .bridge
        .session_manager
        .save_session(&session_owner, &session)
        .await;

    Ok(Json(ScrubResponse {
        sanitized_text: report.sanitized_text,
        is_blocked: report.is_blocked,
        redactions: report.redactions,
        token_map: report.token_map,
    }))
}

async fn handle_restore(
    State(ctx): State<MgmtState>,
    headers: HeaderMap,
    Json(req): Json<RestoreRequest>,
) -> Result<Json<RestoreResponse>, (StatusCode, String)> {
    let (auth_user, _) =
        authenticate_claims(&headers, &ctx.bridge.jwt_public_key, &ADMIN_POLICY).await?;
    let session_owner = req
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&auth_user)
        .to_string();

    let session = ctx
        .bridge
        .session_manager
        .get_session(&session_owner)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let mut full_token_map: TokenMap = session
        .token_to_pii
        .iter()
        .map(|entry| (entry.key().clone(), entry.value().clone()))
        .collect();
    if let Some(ref extra) = req.token_map {
        merge_token_map(&mut full_token_map, extra);
    }

    let restored_text = ctx
        .bridge
        .shield
        .restore_prompt(&req.text, &full_token_map)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(RestoreResponse { restored_text }))
}

async fn handle_list_presets(
    State(ctx): State<MgmtState>,
    headers: HeaderMap,
) -> Result<Json<Vec<PresetDto>>, (StatusCode, String)> {
    authenticate_claims(&headers, &ctx.bridge.jwt_public_key, &ADMIN_POLICY).await?;
    let active = current_preset(&ctx.mgmt);
    let presets = PresetId::all()
        .iter()
        .map(|p| PresetDto {
            id: p.as_str(),
            name: p.display_name(),
            description: p.description(),
            active: *p == active,
        })
        .collect();
    Ok(Json(presets))
}

async fn handle_select_preset(
    State(ctx): State<MgmtState>,
    headers: HeaderMap,
    Json(req): Json<SelectPresetRequest>,
) -> Result<Json<SelectPresetResponse>, (StatusCode, String)> {
    authenticate_claims(&headers, &ctx.bridge.jwt_public_key, &ADMIN_POLICY).await?;
    let preset = PresetId::from_id(&req.preset).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            format!("Unknown preset '{}'", req.preset),
        )
    })?;

    if let Ok(managed) = ctx.mgmt.managed_state.read() {
        if managed.managed {
            if let Some(ref locked) = managed.locked_preset {
                if locked != preset.as_str() {
                    return Err((
                        StatusCode::FORBIDDEN,
                        "Preset is locked by organization policy".to_string(),
                    ));
                }
            }
        }
    }

    if let Some(ref switcher) = ctx.mgmt.preset_switcher {
        switcher(preset).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    }
    if let Ok(mut guard) = ctx.mgmt.active_preset.write() {
        *guard = preset;
    }

    Ok(Json(SelectPresetResponse {
        ok: true,
        active_preset: preset.as_str(),
    }))
}

async fn handle_list_events(
    State(ctx): State<MgmtState>,
    headers: HeaderMap,
) -> Result<Json<Vec<RedactionEvent>>, (StatusCode, String)> {
    authenticate_claims(&headers, &ctx.bridge.jwt_public_key, &ADMIN_POLICY).await?;
    Ok(Json(ctx.bridge.metrics.recent_events()))
}

async fn handle_events_stream(
    State(ctx): State<MgmtState>,
    headers: HeaderMap,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, (StatusCode, String)> {
    authenticate_claims(&headers, &ctx.bridge.jwt_public_key, &ADMIN_POLICY).await?;
    let rx = ctx.bridge.metrics.subscribe_events();
    let stream = futures::stream::unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    let payload = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string());
                    return Some((Ok(Event::default().event("redaction").data(payload)), rx));
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
            }
        }
    });
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

/// Runs HMAC-SHA256 audit ledger verification against `audit_db_path` using `pepper`.
pub fn verify_audit_database(
    db_path: &str,
    pepper: &[u8],
) -> Result<AuditVerifyResponse, SovereignError> {
    if !Path::new(db_path).exists() {
        return Ok(AuditVerifyResponse {
            configured: true,
            chain_intact: false,
            verified_count: 0,
            archived_count: 0,
            gdpr_redacted_count: 0,
            failures: vec![format!("Audit database file does not exist: {}", db_path)],
        });
    }

    let conn = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| SovereignError::StorageError(format!("Failed to open audit DB: {}", e)))?;
    let _ = conn.busy_timeout(std::time::Duration::from_millis(5000));

    let hk = Hkdf::<Sha256>::new(None, pepper);
    let mut hmac_key_bytes = [0u8; 32];
    if hk.expand(KDF_SALT_INTEGRITY, &mut hmac_key_bytes).is_err() {
        hmac_key_bytes.zeroize();
        return Err(SovereignError::InternalError(
            "HKDF expansion failed for audit integrity key".into(),
        ));
    }
    let mut genesis_hash = [0u8; 32];
    if hk.expand(KDF_SALT_GENESIS, &mut genesis_hash).is_err() {
        hmac_key_bytes.zeroize();
        genesis_hash.zeroize();
        return Err(SovereignError::InternalError(
            "HKDF expansion failed for audit genesis hash".into(),
        ));
    }

    let verification = iw_core::audit::verify_audit_chain_diagnostic(
        &conn,
        db_path,
        &genesis_hash,
        &hmac_key_bytes,
    );
    hmac_key_bytes.zeroize();
    genesis_hash.zeroize();

    match verification {
        Ok(summary) => Ok(AuditVerifyResponse {
            configured: true,
            chain_intact: summary.failures.is_empty(),
            verified_count: summary.verified_count,
            archived_count: summary.archived_count,
            gdpr_redacted_count: summary.gdpr_redacted_count,
            failures: summary.failures,
        }),
        Err(msg) => Ok(AuditVerifyResponse {
            configured: true,
            chain_intact: false,
            verified_count: 0,
            archived_count: 0,
            gdpr_redacted_count: 0,
            failures: vec![msg],
        }),
    }
}

async fn handle_audit_verify(
    State(ctx): State<MgmtState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    authenticate_claims(&headers, &ctx.bridge.jwt_public_key, &ADMIN_POLICY).await?;

    let (Some(db_path), Some(pepper)) = (ctx.mgmt.audit_db_path.clone(), ctx.mgmt.pepper.clone())
    else {
        return Ok(Json(AuditVerifyResponse {
            configured: false,
            chain_intact: false,
            verified_count: 0,
            archived_count: 0,
            gdpr_redacted_count: 0,
            failures: Vec::new(),
        }));
    };

    let result = tokio::task::spawn_blocking(move || {
        verify_audit_database(&db_path, pepper.expose_secret())
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(result))
}
