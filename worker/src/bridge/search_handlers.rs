use super::{map_error, BridgeState, SearchRequest};
use crate::proxy::{authenticate_claims, authenticate_with_session, AuthPolicy};
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use serde::Serialize;
use std::sync::atomic::Ordering;
use std::sync::Arc;

const SEARCH_AUTH_POLICY: AuthPolicy<'static> = AuthPolicy {
    require_strict_aud_iss: true,
    required_roles: &["admin", "privileged_search"],
};

#[derive(Serialize)]
pub struct EnqueueResponse<'a> {
    pub status: &'a str,
    pub id: String,
    pub pii_scrubbed: bool,
}

pub async fn handle_enqueue(
    State(state): State<Arc<BridgeState>>,
    headers: HeaderMap,
    Json(payload): Json<SearchRequest>,
) -> impl IntoResponse {
    // 1. Authenticate, verify strict JWT audience/issuer + RBAC, and fetch local session
    let auth = match authenticate_with_session(
        &headers,
        &state.jwt_public_key,
        &state.session_manager,
        &SEARCH_AUTH_POLICY,
    )
    .await
    {
        Ok(a) => a,
        Err((status, msg)) => return (status, msg).into_response(),
    };

    // 2. Scrub PII from the query using the isolated session context
    let report = match state
        .shield
        .sanitize_prompt(&payload.query, Some(&auth.session))
        .await
    {
        Ok(r) => r,
        Err(e) => return map_error(e).into_response(),
    };

    // --- SECURITY FIX: Log to Audit Ledger ---
    if let Err(e) = state
        .storage
        .log_audit_event(&report, &payload.query, &auth.username)
        .await
    {
        tracing::error!(
            "AUDIT LOG FAILURE: {}. Request aborted to prevent un-audited access!",
            e
        );
        return map_error(e).into_response();
    }

    // --- SECURITY FIX (V-14): Hard-Block Circuit Breaker & Leak Prevention ---
    if report.is_blocked {
        return map_error(iw_core::SovereignError::PiiViolation(
            "[POLICY VIOLATION] Your request was blocked due to sensitive data leakage.".into(),
        ))
        .into_response();
    }

    // 3. Persist updated session state
    if let Err(e) = state
        .session_manager
        .save_session(&auth.username, &auth.session)
        .await
    {
        tracing::error!("Failed to save session for {}: {}", auth.username, e);
    }

    // 4. Delegate to Storage & Queue (V-14 / WP-97: enqueue sanitized query only)
    tracing::info!(
        "PII Scrubbed for {}: replaced {} terms",
        auth.username,
        report.token_map.len()
    );

    let options = payload.options.unwrap_or_default();
    state
        .metrics
        .requests_enqueue
        .fetch_add(1, Ordering::Relaxed);
    if !report.token_map.is_empty() {
        state
            .metrics
            .pii_entities_redacted
            .fetch_add(report.token_map.len() as u64, Ordering::Relaxed);
    }

    match state
        .queue
        .enqueue(
            report.sanitized_text,
            options,
            payload.thread_id,
            auth.username,
        )
        .await
    {
        Ok(job_id) => (
            StatusCode::OK,
            Json(EnqueueResponse {
                status: "queued",
                id: job_id,
                pii_scrubbed: !report.token_map.is_empty(),
            }),
        )
            .into_response(),
        Err(e) => {
            tracing::error!("Failed to enqueue SearchBoost job: {}", e);
            map_error(e).into_response()
        }
    }
}

pub async fn handle_get_result(
    State(state): State<Arc<BridgeState>>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
) -> impl IntoResponse {
    state
        .metrics
        .requests_get_result
        .fetch_add(1, Ordering::Relaxed);

    let (username, roles) =
        match authenticate_claims(&headers, &state.jwt_public_key, &SEARCH_AUTH_POLICY).await {
            Ok(v) => v,
            Err((status, msg)) => return (status, msg).into_response(),
        };

    let is_admin = roles.iter().any(|r| r == "admin");
    match state.queue.get_result(&job_id, &username, is_admin).await {
        Ok(Some(res)) => (StatusCode::OK, res).into_response(),
        Ok(None) => (StatusCode::ACCEPTED, "Processing...").into_response(),
        Err(e) => map_error(e).into_response(),
    }
}
