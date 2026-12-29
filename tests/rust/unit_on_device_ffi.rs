use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use ironwarden_ffi::{
    iw_apply_managed_policy, iw_clear_managed_policy, iw_free_string, iw_restore_text,
    iw_scrub_text, iw_set_preset, iw_shield_status, iw_start_shield, iw_stop_shield,
    iw_verify_audit, iw_version,
};
use iw_core::crypto::{
    encode_local_bearer_verifier, generate_local_device_secrets, is_local_bearer_verifier,
    verify_local_bearer_token,
};
use iw_core::PiiShield;
use secrecy::SecretVec;
use serde_json::{json, Value};
use std::ffi::{CStr, CString};
use std::net::SocketAddr;
use std::os::raw::c_char;
use std::sync::Arc;
use tempfile::TempDir;
use tower::ServiceExt;
use warden::{GlobalConfig, PresetId};
use worker::{
    create_bridge_router_with_management, BridgeState, GroundingQueue, LocalSessionManager,
    ManagementContext, WorkerStorage, TEST_ENV_MUTEX,
};

static FFI_SINGLETON_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn take_json(ptr: *mut c_char) -> Value {
    assert!(!ptr.is_null(), "FFI returned null pointer");
    let raw = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .expect("FFI returned invalid UTF-8")
        .to_string();
    unsafe { iw_free_string(ptr) };
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("Invalid FFI JSON '{raw}': {e}"))
}

#[tokio::test]
async fn test_embedded_presets_compile_and_redact() {
    let pepper = SecretVec::new(vec![0x5Au8; 32]);
    for preset in PresetId::all() {
        let engine = preset
            .compile_engine(&pepper, false)
            .unwrap_or_else(|e| panic!("Preset {} failed to compile: {e}", preset.as_str()));
        assert!(PresetId::from_id(preset.as_str()) == Some(*preset));

        match preset {
            PresetId::FullSovereign | PresetId::GreekEu | PresetId::Gdpr => {
                let report = engine
                    .sanitize_prompt("AFM 123456789 IBAN GR1201101250000000012345678", None)
                    .await
                    .unwrap();
                assert!(
                    !report.token_map.is_empty(),
                    "Preset {} must redact Greek/EU PII",
                    preset.as_str()
                );
            }
            PresetId::Hipaa => {
                let report = engine
                    .sanitize_prompt("Patient MRN 987654 SSN 123-45-6789", None)
                    .await
                    .unwrap();
                assert!(
                    !report.token_map.is_empty(),
                    "HIPAA preset must redact MRN/SSN"
                );
            }
            PresetId::PciDss => {
                let report = engine
                    .sanitize_prompt("Visa 4111-1111-1111-1111 CVV 999", None)
                    .await
                    .unwrap();
                assert!(
                    !report.token_map.is_empty(),
                    "PCI-DSS preset must redact PAN/CVV"
                );
            }
        }
    }
}

#[test]
fn test_local_device_token_crypto_and_config_loopback_enforcement() {
    let (pepper, token) = generate_local_device_secrets();
    assert_eq!(pepper.len(), 32);
    assert!(token.starts_with("iw_local_"));
    assert_eq!(token.len(), "iw_local_".len() + 64);

    let verifier = encode_local_bearer_verifier(&token);
    assert!(is_local_bearer_verifier(&verifier));
    let claims = verify_local_bearer_token(&token, &verifier).expect("valid token must pass");
    assert_eq!(claims.sub, "local_device");
    assert!(claims.roles.contains(&"admin".to_string()));
    assert!(verify_local_bearer_token("iw_local_wrong", &verifier).is_err());

    assert!(warden::configurator::is_loopback_bind_addr("127.0.0.1"));
    assert!(warden::configurator::is_loopback_bind_addr("::1"));
    assert!(warden::configurator::is_loopback_bind_addr("localhost"));
    assert!(!warden::configurator::is_loopback_bind_addr("0.0.0.0"));

    // Verify GlobalConfig rejects non-loopback BRIDGE_ADDR under local_device auth mode.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let _lock = TEST_ENV_MUTEX.lock().await;
        let saved_auth = std::env::var("WARDEN_AUTH_MODE").ok();
        let saved_addr = std::env::var("BRIDGE_ADDR").ok();
        let saved_fb = std::env::var("ALLOW_FALLBACK").ok();

        std::env::set_var("ALLOW_FALLBACK", "true");
        std::env::set_var("WARDEN_AUTH_MODE", "local_device");
        std::env::remove_var("BRIDGE_ADDR");

        let cfg = GlobalConfig::resolve().expect("local_device default bind should succeed");
        assert_eq!(cfg.bridge_addr, "127.0.0.1");

        std::env::set_var("BRIDGE_ADDR", "0.0.0.0");
        assert!(
            GlobalConfig::resolve().is_err(),
            "local_device must reject 0.0.0.0"
        );

        match saved_auth {
            Some(v) => std::env::set_var("WARDEN_AUTH_MODE", v),
            None => std::env::remove_var("WARDEN_AUTH_MODE"),
        }
        match saved_addr {
            Some(v) => std::env::set_var("BRIDGE_ADDR", v),
            None => std::env::remove_var("BRIDGE_ADDR"),
        }
        match saved_fb {
            Some(v) => std::env::set_var("ALLOW_FALLBACK", v),
            None => std::env::remove_var("ALLOW_FALLBACK"),
        }
    });
}

#[tokio::test]
async fn test_management_api_and_loopback_peer_guard() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("audit.db").to_string_lossy().into_owned();
    let knowledge_path = tmp.path().join("knowledge").to_string_lossy().into_owned();
    std::fs::create_dir_all(&knowledge_path).unwrap();

    let (pepper_raw, local_token) = generate_local_device_secrets();
    let pepper = Arc::new(SecretVec::new(pepper_raw));
    let engine = Arc::new(
        PresetId::GreekEu
            .compile_engine(&pepper, false)
            .expect("greek_eu preset should compile"),
    );

    let pool = worker::sqlite_pool::create_shared_pool(&db_path, 4).unwrap();
    let queue = Arc::new(
        GroundingQueue::with_pool(
            db_path.clone(),
            pool.clone(),
            Arc::clone(&pepper),
            Some(engine.clone()),
            Some(engine.clone()),
        )
        .unwrap(),
    );
    let session_manager =
        LocalSessionManager::with_pool(db_path.clone(), pool.clone(), Arc::clone(&pepper)).unwrap();
    let storage = Arc::new(
        WorkerStorage::with_pool(
            &db_path,
            &knowledge_path,
            Arc::clone(&pepper),
            pool,
            Some((*queue).clone()),
            None,
        )
        .await
        .unwrap(),
    );

    let state = Arc::new(BridgeState {
        shield: engine.clone(),
        grounding_shield: engine,
        queue: queue.clone(),
        storage: storage.clone(),
        session_manager,
        jwt_public_key: SecretVec::new(encode_local_bearer_verifier(&local_token)),
        ingress_semaphore: Arc::new(tokio::sync::Semaphore::new(16)),
        metrics: Arc::new(worker::GatewayMetrics::new()),
        http_client: BridgeState::default_http_client(),
        pinned_clients: BridgeState::default_pinned_clients(),
    });
    let mgmt = Arc::new(ManagementContext {
        active_preset: std::sync::RwLock::new(PresetId::GreekEu),
        preset_switcher: None,
        audit_db_path: Some(db_path),
        pepper: Some(Arc::clone(&pepper)),
        managed_state: std::sync::RwLock::new(worker::ManagedRuntimeState::default()),
    });
    let app = create_bridge_router_with_management(state, mgmt);
    let auth_header = format!("Bearer {local_token}");

    // Wrong token -> 401
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/status")
                .header("Authorization", "Bearer iw_local_bad")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Non-loopback peer -> 403
    let mut non_loopback_req = Request::builder()
        .uri("/api/v1/status")
        .header("Authorization", &auth_header)
        .body(Body::empty())
        .unwrap();
    non_loopback_req.extensions_mut().insert(ConnectInfo(
        "192.168.1.50:50000".parse::<SocketAddr>().unwrap(),
    ));
    let resp = app.clone().oneshot(non_loopback_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Preview-only scrub must detect PII without persisting sessions or emitting audit events.
    let preview_req = Request::builder()
        .method("POST")
        .uri("/api/v1/scrub")
        .header("Authorization", &auth_header)
        .header("Content-Type", "application/json")
        .body(Body::from(
            json!({
                "text": "Preview SSN 123-45-6789",
                "preview_only": true
            })
            .to_string(),
        ))
        .unwrap();
    let preview_resp = app.clone().oneshot(preview_req).await.unwrap();
    assert_eq!(preview_resp.status(), StatusCode::OK);
    let preview_json: Value =
        serde_json::from_slice(&preview_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert!(!preview_json["sanitized_text"]
        .as_str()
        .unwrap()
        .contains("123-45-6789"));

    let events_before = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/events")
                .header("Authorization", &auth_header)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let events_before_json: Value = serde_json::from_slice(
        &events_before
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    assert_eq!(events_before_json.as_array().unwrap().len(), 0);

    // Direct scrub + restore + events + presets + audit verify
    let scrub_req = Request::builder()
        .method("POST")
        .uri("/api/v1/scrub")
        .header("Authorization", &auth_header)
        .header("Content-Type", "application/json")
        .body(Body::from(
            json!({
                "text": "My SSN is 123-45-6789 and email is test@example.com",
                "session_id": "mgmt_test"
            })
            .to_string(),
        ))
        .unwrap();
    let scrub_resp = app.clone().oneshot(scrub_req).await.unwrap();
    assert_eq!(scrub_resp.status(), StatusCode::OK);
    let scrub_json: Value =
        serde_json::from_slice(&scrub_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    let sanitized = scrub_json["sanitized_text"].as_str().unwrap().to_string();
    assert!(!sanitized.contains("123-45-6789"));

    let restore_req = Request::builder()
        .method("POST")
        .uri("/api/v1/restore")
        .header("Authorization", &auth_header)
        .header("Content-Type", "application/json")
        .body(Body::from(
            json!({
                "text": sanitized,
                "session_id": "mgmt_test"
            })
            .to_string(),
        ))
        .unwrap();
    let restore_resp = app.clone().oneshot(restore_req).await.unwrap();
    assert_eq!(restore_resp.status(), StatusCode::OK);
    let restore_json: Value =
        serde_json::from_slice(&restore_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert!(restore_json["restored_text"]
        .as_str()
        .unwrap()
        .contains("123-45-6789"));

    let events_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/events")
                .header("Authorization", &auth_header)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(events_resp.status(), StatusCode::OK);
    let events_json: Value =
        serde_json::from_slice(&events_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(events_json.as_array().unwrap().len(), 1);

    let presets_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/presets")
                .header("Authorization", &auth_header)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(presets_resp.status(), StatusCode::OK);
    let presets_json: Value =
        serde_json::from_slice(&presets_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(
        presets_json.as_array().unwrap().len(),
        PresetId::all().len()
    );

    let select_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/presets/select")
                .header("Authorization", &auth_header)
                .header("Content-Type", "application/json")
                .body(Body::from(json!({ "preset": "hipaa" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(select_resp.status(), StatusCode::OK);

    // Flush auditor so SQLite rows are committed before verify.
    storage.shutdown().await;
    queue.shutdown().await;

    let verify_resp = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/audit/verify")
                .header("Authorization", &auth_header)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(verify_resp.status(), StatusCode::OK);
    let verify_json: Value =
        serde_json::from_slice(&verify_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(verify_json["configured"], true);
    assert_eq!(verify_json["chain_intact"], true);
}

#[test]
fn test_c_abi_on_device_shield_lifecycle() {
    let _guard = FFI_SINGLETON_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // Ensure clean state even if prior run left shield active.
    let _ = take_json(iw_stop_shield());

    let ver = take_json(iw_version());
    assert_eq!(ver["ok"], true);
    assert!(!ver["version"].as_str().unwrap().is_empty());

    // Null input safety check.
    let null_res = take_json(iw_scrub_text(std::ptr::null(), std::ptr::null()));
    assert_eq!(null_res["ok"], false);

    let tmp = TempDir::new().unwrap();
    let cfg = CString::new(
        json!({
            "data_dir": tmp.path().to_string_lossy(),
            "bind_port": 0,
            "fallback_ephemeral_port": true,
            "preset": "full_sovereign",
            "ai_enabled": false
        })
        .to_string(),
    )
    .unwrap();

    let started = take_json(iw_start_shield(cfg.as_ptr()));
    assert_eq!(started["ok"], true, "start failed: {started}");
    assert_eq!(started["running"], true);
    let listen_addr = started["listen_addr"].as_str().unwrap().to_string();
    let local_token = started["local_token"].as_str().unwrap().to_string();
    assert!(listen_addr.starts_with("http://127.0.0.1:"));

    let text = CString::new("Send payment for SSN 123-45-6789 to alice@example.com").unwrap();
    let session = CString::new("ffi_session").unwrap();
    let scrubbed = take_json(iw_scrub_text(text.as_ptr(), session.as_ptr()));
    assert_eq!(scrubbed["ok"], true);
    let sanitized = scrubbed["sanitized_text"].as_str().unwrap().to_string();
    assert!(!sanitized.contains("123-45-6789"));

    let sanitized_c = CString::new(sanitized).unwrap();
    let restored = take_json(iw_restore_text(sanitized_c.as_ptr(), session.as_ptr()));
    assert_eq!(restored["ok"], true);
    assert!(restored["restored_text"]
        .as_str()
        .unwrap()
        .contains("123-45-6789"));

    // Verify live loopback HTTP Management API with the generated local token.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let client = reqwest::Client::new();
        let status_res = client
            .get(format!("{listen_addr}/api/v1/status"))
            .bearer_auth(&local_token)
            .send()
            .await
            .expect("status request should succeed");
        assert_eq!(status_res.status(), StatusCode::OK);
        let status_json: Value = status_res.json().await.unwrap();
        assert_eq!(status_json["prompts_scanned"], 1);

        let events_res = client
            .get(format!("{listen_addr}/api/v1/events"))
            .bearer_auth(&local_token)
            .send()
            .await
            .expect("events request should succeed");
        assert_eq!(events_res.status(), StatusCode::OK);
        let events_json: Value = events_res.json().await.unwrap();
        assert_eq!(events_json.as_array().unwrap().len(), 1);
    });

    let preset_c = CString::new("hipaa").unwrap();
    let preset_res = take_json(iw_set_preset(preset_c.as_ptr()));
    assert_eq!(preset_res["ok"], true);
    assert_eq!(preset_res["preset"], "hipaa");

    let status = take_json(iw_shield_status());
    assert_eq!(status["running"], true);
    assert_eq!(status["preset"], "hipaa");

    let verify = take_json(iw_verify_audit());
    assert_eq!(verify["ok"], true);
    assert_eq!(verify["chain_intact"], true);

    let stopped = take_json(iw_stop_shield());
    assert_eq!(stopped["ok"], true);
    assert_eq!(stopped["running"], false);

    let paused_scrub = take_json(iw_scrub_text(text.as_ptr(), session.as_ptr()));
    assert_eq!(paused_scrub["ok"], false);
    assert_eq!(paused_scrub["running"], false);
}

#[tokio::test]
async fn test_lowercase_and_contextual_person_names_redact_without_ai() {
    let pepper = SecretVec::new(vec![0x7Bu8; 32]);
    let engine = PresetId::FullSovereign
        .compile_engine(&pepper, false)
        .expect("full_sovereign preset should compile");

    // Lowercase self-introduction with single-letter middle initial (period-less).
    let r1 = engine
        .sanitize_prompt("my name is donald j trump", None)
        .await
        .unwrap();
    assert!(
        !r1.sanitized_text.to_lowercase().contains("donald")
            && !r1.sanitized_text.to_lowercase().contains("trump"),
        "expected 'donald j trump' to be redacted, got: {}",
        r1.sanitized_text
    );
    assert!(
        r1.sanitized_text.starts_with("my name is [NAME_"),
        "expected prefix preserved + [NAME_*] token, got: {}",
        r1.sanitized_text
    );
    let restored = engine
        .restore_prompt(&r1.sanitized_text, &r1.token_map)
        .unwrap();
    assert_eq!(restored, "my name is donald j trump");

    // Trailing clause must not be eaten into the redacted name.
    let r2 = engine
        .sanitize_prompt("my name is donald j trump and I live in Greece", None)
        .await
        .unwrap();
    assert!(
        r2.sanitized_text.contains("and I live in Greece"),
        "expected trailing clause preserved, got: {}",
        r2.sanitized_text
    );
    assert!(!r2.sanitized_text.to_lowercase().contains("donald"));

    // Title Case with period-less middle initial.
    let r3 = engine
        .sanitize_prompt("My name is Donald J Trump", None)
        .await
        .unwrap();
    assert!(
        !r3.sanitized_text.contains("Donald") && !r3.sanitized_text.contains("Trump"),
        "expected 'Donald J Trump' to be redacted, got: {}",
        r3.sanitized_text
    );

    // Lowercase Greek self-introduction.
    let r4 = engine
        .sanitize_prompt("το όνομά μου είναι νίκος παπαδόπουλος", None)
        .await
        .unwrap();
    assert!(
        !r4.sanitized_text.contains("νίκος") && !r4.sanitized_text.contains("παπαδόπουλος"),
        "expected Greek name to be redacted, got: {}",
        r4.sanitized_text
    );
    assert!(
        r4.sanitized_text.starts_with("το όνομά μου είναι [NAME_"),
        "expected Greek intro preserved + [NAME_*], got: {}",
        r4.sanitized_text
    );

    // Non-name stopword phrase must not false-positive.
    let r5 = engine
        .sanitize_prompt("my name is not important", None)
        .await
        .unwrap();
    assert_eq!(r5.sanitized_text, "my name is not important");
}

#[test]
fn test_selective_mitm_ca_pac_and_provider_scrubbing() {
    use worker::mitm::certs::LocalCaAuthority;
    use worker::mitm::scrub_formats::{
        is_inspected_ai_host, is_prompt_endpoint, scrub_provider_request, StreamRestorer,
    };

    let _guard = FFI_SINGLETON_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    // 1. Per-device Root CA persistence & reload
    let tmp = TempDir::new().unwrap();
    let certs_dir = tmp.path().join("certs");
    let ca1 = LocalCaAuthority::load_or_create(&certs_dir).expect("create local CA");
    let pem1 = ca1.ca_cert_pem().to_string();
    assert!(pem1.contains("BEGIN CERTIFICATE"));
    assert!(ca1.server_config_for_host("chatgpt.com").is_ok());
    assert!(ca1.server_config_for_host("claude.ai").is_ok());
    assert!(ca1.server_config_for_host("gemini.google.com").is_ok());

    let ca2 = LocalCaAuthority::load_or_create(&certs_dir).expect("reload local CA");
    assert_eq!(
        ca2.ca_cert_pem(),
        pem1,
        "CA cert must stay stable across restarts"
    );
    assert!(ca2.server_config_for_host("chatgpt.com").is_ok());

    // 2. Allowlist and non-AI passthrough checks
    assert!(is_inspected_ai_host("chatgpt.com"));
    assert!(is_inspected_ai_host("claude.ai"));
    assert!(is_inspected_ai_host("gemini.google.com"));
    assert!(!is_inspected_ai_host("mybank.example.com"));
    assert!(is_prompt_endpoint(
        "chatgpt.com",
        "POST",
        "/backend-api/f/conversation"
    ));
    assert!(!is_prompt_endpoint(
        "chatgpt.com",
        "GET",
        "/backend-api/f/conversation"
    ));
    assert!(is_prompt_endpoint(
        "claude.ai",
        "POST",
        "/api/organizations/1/chat_conversations/2/completion"
    ));
    assert!(is_prompt_endpoint(
        "gemini.google.com",
        "POST",
        "/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate"
    ));

    // 3. Provider format scrubbing across ChatGPT Web, Claude Web, and Gemini Web
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let cg_token_map = rt.block_on(async {
        let pepper = SecretVec::new(vec![0x33u8; 32]);
        let engine = PresetId::FullSovereign
            .compile_engine(&pepper, false)
            .unwrap();

        // ChatGPT Web
        let chatgpt_body = json!({
            "messages": [{
                "content": { "content_type": "text", "parts": ["my name is donald j trump"] }
            }]
        })
        .to_string();
        let cg = scrub_provider_request(
            &engine,
            "chatgpt.com",
            "/backend-api/conversation",
            "application/json",
            None,
            chatgpt_body.as_bytes(),
        )
        .await
        .unwrap();
        assert!(cg.modified);
        let cg_str = String::from_utf8(cg.body).unwrap();
        assert!(!cg_str.to_lowercase().contains("donald"));
        assert!(cg_str.contains("[NAME_"));

        // Claude Web
        let claude_body = json!({ "prompt": "my name is donald j trump" }).to_string();
        let cl = scrub_provider_request(
            &engine,
            "claude.ai",
            "/api/organizations/abc/chat_conversations/123/completion",
            "application/json",
            None,
            claude_body.as_bytes(),
        )
        .await
        .unwrap();
        assert!(cl.modified);
        let cl_str = String::from_utf8(cl.body).unwrap();
        assert!(!cl_str.to_lowercase().contains("donald"));

        // Gemini Web (form-urlencoded f.req)
        let inner = serde_json::to_string(&json!([["my name is donald j trump", 0]])).unwrap();
        let freq = serde_json::to_string(&json!([null, inner])).unwrap();
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        ser.append_pair("f.req", &freq);
        let gemini_body = ser.finish();
        let gm = scrub_provider_request(
            &engine,
            "gemini.google.com",
            "/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate",
            "application/x-www-form-urlencoded",
            None,
            gemini_body.as_bytes(),
        )
        .await
        .unwrap();
        assert!(gm.modified);
        let gm_str = String::from_utf8(gm.body).unwrap();
        assert!(!gm_str.to_lowercase().contains("donald"));

        // Gemini Web (batchexecute triple-nested f.req)
        let batch_inner =
            serde_json::to_string(&json!([["my name is donald j trump", 0, null]])).unwrap();
        let batch_freq =
            serde_json::to_string(&json!([[["ESY5D", batch_inner, null, "generic"]]])).unwrap();
        let mut ser_batch = url::form_urlencoded::Serializer::new(String::new());
        ser_batch.append_pair("f.req", &batch_freq);
        let gemini_batch_body = ser_batch.finish();
        assert!(is_prompt_endpoint(
            "gemini.google.com",
            "POST",
            "/_/BardChatUi/data/batchexecute?rpcids=ESY5D&rt=c"
        ));
        let gmb = scrub_provider_request(
            &engine,
            "gemini.google.com",
            "/_/BardChatUi/data/batchexecute?rpcids=ESY5D&rt=c",
            "application/x-www-form-urlencoded;charset=UTF-8",
            None,
            gemini_batch_body.as_bytes(),
        )
        .await
        .unwrap();
        assert!(gmb.modified, "Gemini batchexecute f.req must be scrubbed");
        let gmb_str = String::from_utf8(gmb.body).unwrap();
        assert!(!gmb_str.to_lowercase().contains("donald"));
        assert!(gmb_str.contains("ESY5D"), "RPC ID must be preserved");

        cg.token_map
    });

    // 4. Boundary-safe streaming SSE restoration (placeholder split across chunks!)
    let mut restorer = StreamRestorer::new(cg_token_map);
    let out1 = restorer.push_chunk("Hello [NA");
    let out2 = restorer.push_chunk("ME_1], nice to meet you!");
    let out3 = restorer.finish();
    let full = format!("{out1}{out2}{out3}");
    assert_eq!(full, "Hello donald j trump, nice to meet you!");

    // 5. FFI lifecycle with enable_mitm_proxy=true serving /proxy.pac and /ca.crt on loopback
    let _ = take_json(iw_stop_shield());
    let cfg = CString::new(
        json!({
            "data_dir": tmp.path().to_string_lossy(),
            "bind_port": 0,
            "enable_mitm_proxy": true,
            "mitm_port": 0,
            "preset": "full_sovereign",
            "ai_enabled": false
        })
        .to_string(),
    )
    .unwrap();
    let started = take_json(iw_start_shield(cfg.as_ptr()));
    assert_eq!(started["ok"], true, "start with mitm failed: {started}");
    assert_eq!(started["mitm_running"], true);
    let pac_url = started["pac_url"].as_str().unwrap().to_string();
    let mitm_port = started["mitm_port"].as_u64().unwrap();
    assert!(pac_url.ends_with("/proxy.pac"));

    rt.block_on(async {
        let client = reqwest::Client::new();
        let pac_text = client
            .get(&pac_url)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(pac_text.contains("chatgpt.com"));
        assert!(pac_text.contains("claude.ai"));
        assert!(pac_text.contains("gemini.google.com"));
        assert!(pac_text.contains(&format!("PROXY 127.0.0.1:{mitm_port}")));

        let ca_text = client
            .get(format!("http://127.0.0.1:{mitm_port}/ca.crt"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(ca_text.contains("BEGIN CERTIFICATE"));
    });

    let stopped = take_json(iw_stop_shield());
    assert_eq!(stopped["ok"], true);
}

#[test]
fn test_managed_policy_extra_rules_preset_lock_and_clear() {
    let _guard = FFI_SINGLETON_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _ = take_json(iw_stop_shield());

    let tmp = TempDir::new().unwrap();
    let cfg = CString::new(
        json!({
            "data_dir": tmp.path().to_string_lossy(),
            "bind_port": 0,
            "enable_mitm_proxy": true,
            "mitm_port": 0,
            "preset": "full_sovereign",
            "ai_enabled": false
        })
        .to_string(),
    )
    .unwrap();
    let started = take_json(iw_start_shield(cfg.as_ptr()));
    assert_eq!(started["ok"], true, "start failed: {started}");
    let listen_addr = started["listen_addr"].as_str().unwrap().to_string();
    let local_token = started["local_token"].as_str().unwrap().to_string();
    let pac_url = started["pac_url"].as_str().unwrap().to_string();

    // (a) Apply managed policy with custom rule ACME-[0-9]{6}, locked_preset: "hipaa", and blocked host
    let extra_yaml = r#"
rules:
  - id: acme_ticket
    pattern: "ACME-[0-9]{6}"
    type: Regex
    action: Redact
    category: InternalAsset
"#;
    let policy_json = CString::new(
        json!({
            "enabled": true,
            "org_id": "org_acme",
            "org_name": "Acme Corp",
            "policy_version": 2,
            "mode": "hybrid_enforced",
            "locked_preset": "hipaa",
            "extra_rules_yaml": extra_yaml,
            "custom_ai_hosts": ["llm.acme.internal"],
            "blocked_ai_hosts": ["deepseek.com"],
            "gateway_url": null,
            "remote_audit_endpoint": "http://127.0.0.1:9/audit/ingest",
            "remote_audit_token": "iw_dev_dummy_token"
        })
        .to_string(),
    )
    .unwrap();
    let applied = take_json(iw_apply_managed_policy(policy_json.as_ptr()));
    assert_eq!(
        applied["ok"], true,
        "apply managed policy failed: {applied}"
    );
    assert_eq!(applied["managed"], true);
    assert_eq!(applied["locked_preset"], "hipaa");
    assert_eq!(applied["remote_audit_active"], true);

    // Extra rule must redact ACME-123456
    let acme_input = CString::new("Internal ticket ACME-123456 needs review").unwrap();
    let sess = CString::new("managed_sess").unwrap();
    let scrubbed = take_json(iw_scrub_text(acme_input.as_ptr(), sess.as_ptr()));
    assert_eq!(scrubbed["ok"], true, "scrub failed: {scrubbed}");
    let sanitized = scrubbed["sanitized_text"].as_str().unwrap();
    assert!(
        !sanitized.contains("ACME-123456"),
        "expected ACME-123456 to be redacted, got: {sanitized}"
    );

    // Locked preset rejects iw_set_preset("gdpr")
    let gdpr_c = CString::new("gdpr").unwrap();
    let rejected = take_json(iw_set_preset(gdpr_c.as_ptr()));
    assert_eq!(rejected["ok"], false);
    assert_eq!(
        rejected["error"].as_str().unwrap(),
        "Preset is locked by organization policy"
    );

    // Status exposes all required managed fields via FFI and HTTP /api/v1/status
    let ffi_status = take_json(iw_shield_status());
    assert_eq!(ffi_status["managed"], true);
    assert_eq!(ffi_status["managed_org_name"], "Acme Corp");
    assert_eq!(ffi_status["managed_policy_version"], 2);
    assert_eq!(ffi_status["managed_mode"], "hybrid_enforced");
    assert_eq!(ffi_status["locked_preset"], "hipaa");
    assert_eq!(ffi_status["remote_audit_active"], true);
    assert_eq!(ffi_status["blocked_ai_hosts"], json!(["deepseek.com"]));

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let client = reqwest::Client::new();
        let http_status: Value = client
            .get(format!("{listen_addr}/api/v1/status"))
            .bearer_auth(&local_token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(http_status["managed"], true);
        assert_eq!(http_status["managed_org_name"], "Acme Corp");
        assert_eq!(http_status["managed_policy_version"], 2);
        assert_eq!(http_status["managed_mode"], "hybrid_enforced");
        assert_eq!(http_status["locked_preset"], "hipaa");
        assert_eq!(http_status["remote_audit_active"], true);
        assert_eq!(http_status["blocked_ai_hosts"], json!(["deepseek.com"]));

        // HTTP preset switch must return 403 FORBIDDEN when locked
        let lock_resp = client
            .post(format!("{listen_addr}/api/v1/presets/select"))
            .bearer_auth(&local_token)
            .json(&json!({ "preset": "gdpr" }))
            .send()
            .await
            .unwrap();
        assert_eq!(lock_resp.status(), StatusCode::FORBIDDEN);

        // PAC script contains custom and blocked hosts dynamically
        let pac_text = client
            .get(&pac_url)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(pac_text.contains("llm.acme.internal"));
        assert!(pac_text.contains("deepseek.com"));
        assert!(pac_text.contains(".deepseek.com"));
    });

    // (d) Clear managed policy unlocks preset switching and disables remote forwarding
    let cleared = take_json(iw_clear_managed_policy());
    assert_eq!(cleared["ok"], true);
    assert_eq!(cleared["managed"], false);
    assert_eq!(cleared["managed_mode"], "unmanaged");
    assert_eq!(cleared["remote_audit_active"], false);

    let unlocked_switch = take_json(iw_set_preset(gdpr_c.as_ptr()));
    assert_eq!(unlocked_switch["ok"], true);
    assert_eq!(unlocked_switch["preset"], "gdpr");

    let status_after = take_json(iw_shield_status());
    assert_eq!(status_after["managed"], false);
    assert_eq!(status_after["locked_preset"], Value::Null);
    assert_eq!(status_after["remote_audit_active"], false);
    assert_eq!(status_after["blocked_ai_hosts"], json!([]));

    let _ = take_json(iw_stop_shield());
}

#[tokio::test]
async fn test_dynamic_remote_forwarder_streams_encrypted_audit_payload() {
    use axum::http::HeaderMap;
    use axum::routing::post;
    use axum::Json;
    use axum::Router;
    use secrecy::SecretString;
    use tokio::sync::Mutex;
    use worker::audit::{AsyncAuditor, DynamicRemoteForwarder, RemoteAuditForwarder};

    let received: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    let received_srv = Arc::clone(&received);
    let app = Router::new().route(
        "/api/v1/managed/audit/ingest",
        post(move |headers: HeaderMap, Json(payload): Json<Value>| {
            let store = Arc::clone(&received_srv);
            async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                store.lock().await.push((auth, payload));
                (
                    StatusCode::OK,
                    Json(json!({ "ok": true, "ingested": true })),
                )
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tmp = TempDir::new().unwrap();
    let db_path = tmp
        .path()
        .join("dyn_audit.db")
        .to_string_lossy()
        .into_owned();
    let pepper = SecretVec::new(vec![0x42u8; 32]);
    let dyn_fwd = Arc::new(DynamicRemoteForwarder::new());
    assert!(!dyn_fwd.is_active());

    let auditor = AsyncAuditor::spawn(&db_path, pepper, Some(dyn_fwd.clone()))
        .await
        .unwrap();

    let report = iw_core::ScrubbingReport {
        sanitized_text: "redacted".to_string(),
        is_blocked: false,
        redactions: Vec::new(),
        token_map: iw_core::TokenMap::new(),
        potential_misses: Vec::new(),
        execution_time_ms: 3,
    };

    // Inactive forwarder must not send anything
    auditor
        .log_report(
            report.clone(),
            "raw before enable".to_string(),
            "alice".to_string(),
        )
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    assert!(received.lock().await.is_empty());

    // Hot-enable forwarder -> next audit event streams encrypted payload
    let endpoint = format!("http://{addr}/api/v1/managed/audit/ingest");
    dyn_fwd.set(endpoint, SecretString::new("iw_dev_secret_123".to_string()));
    assert!(dyn_fwd.is_active());

    auditor
        .log_report(report, "raw after enable".to_string(), "bob".to_string())
        .await
        .unwrap();

    let mut got = None;
    for _ in 0..40 {
        let guard = received.lock().await;
        if !guard.is_empty() {
            got = Some(guard[0].clone());
            break;
        }
        drop(guard);
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    let (auth, payload) = got.expect("expected mock audit sink to receive encrypted payload");
    assert_eq!(auth, "Bearer iw_dev_secret_123");
    assert!(payload["ciphertext"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));
    assert!(payload["nonce"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(payload["integrity_hash"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));
    assert_eq!(payload["username"], "bob");
    assert_eq!(payload["is_blocked"], false);
    assert_eq!(payload["execution_time_ms"], 3);

    // Clear disables forwarding again
    dyn_fwd.clear();
    assert!(!dyn_fwd.is_active());

    auditor.shutdown().await;
    server.abort();
}

#[tokio::test]
async fn test_mitm_blocked_ai_hosts_returns_403_and_updates_pac_and_metrics() {
    use arc_swap::ArcSwap;
    use std::sync::atomic::Ordering;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use worker::mitm::{
        render_pac_script_with_policy, spawn_selective_mitm_proxy_with_policy, DynamicMitmPolicy,
        MitmHostPolicy,
    };

    let tmp = TempDir::new().unwrap();
    let db_path = tmp
        .path()
        .join("mitm_block.db")
        .to_string_lossy()
        .into_owned();
    let knowledge_path = tmp.path().join("knowledge").to_string_lossy().into_owned();
    std::fs::create_dir_all(&knowledge_path).unwrap();

    let (pepper_raw, local_token) = generate_local_device_secrets();
    let pepper = Arc::new(SecretVec::new(pepper_raw));
    let engine = Arc::new(
        PresetId::FullSovereign
            .compile_engine(&pepper, false)
            .unwrap(),
    );
    let pool = worker::sqlite_pool::create_shared_pool(&db_path, 4).unwrap();
    let queue = Arc::new(
        GroundingQueue::with_pool(
            db_path.clone(),
            pool.clone(),
            Arc::clone(&pepper),
            Some(engine.clone()),
            Some(engine.clone()),
        )
        .unwrap(),
    );
    let session_manager =
        LocalSessionManager::with_pool(db_path.clone(), pool.clone(), Arc::clone(&pepper)).unwrap();
    let storage = Arc::new(
        WorkerStorage::with_pool(
            &db_path,
            &knowledge_path,
            Arc::clone(&pepper),
            pool,
            Some((*queue).clone()),
            None,
        )
        .await
        .unwrap(),
    );
    let bridge = Arc::new(BridgeState {
        shield: engine.clone(),
        grounding_shield: engine,
        queue: queue.clone(),
        storage: storage.clone(),
        session_manager,
        jwt_public_key: SecretVec::new(encode_local_bearer_verifier(&local_token)),
        ingress_semaphore: Arc::new(tokio::sync::Semaphore::new(16)),
        metrics: Arc::new(worker::GatewayMetrics::new()),
        http_client: BridgeState::default_http_client(),
        pinned_clients: BridgeState::default_pinned_clients(),
    });

    let policy: DynamicMitmPolicy = Arc::new(ArcSwap::from_pointee(MitmHostPolicy::new(
        Vec::new(),
        vec!["shadow-ai.example".to_string()],
    )));
    let pac = render_pac_script_with_policy(9999, &policy.load());
    assert!(pac.contains("shadow-ai.example"));
    assert!(pac.contains(".shadow-ai.example"));

    let handle = spawn_selective_mitm_proxy_with_policy(
        bridge.clone(),
        &tmp.path().join("certs"),
        0,
        true,
        policy,
    )
    .await
    .unwrap();

    // Send raw CONNECT for a subdomain of blocked host -> must return 403 and increment injections_blocked
    let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", handle.port))
        .await
        .unwrap();
    tcp.write_all(
        b"CONNECT chat.shadow-ai.example:443 HTTP/1.1\r\nHost: chat.shadow-ai.example:443\r\n\r\n",
    )
    .await
    .unwrap();
    let mut resp_buf = Vec::new();
    tcp.read_to_end(&mut resp_buf).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp_buf);
    assert!(
        resp_str.starts_with("HTTP/1.1 403 Forbidden"),
        "expected 403 Forbidden, got: {resp_str}"
    );
    assert!(resp_str.contains("Blocked by IronWarden Managed Organization Policy"));
    assert!(resp_str.contains("chat.shadow-ai.example"));
    assert_eq!(bridge.metrics.injections_blocked.load(Ordering::Relaxed), 1);

    let events = bridge.metrics.recent_events();
    assert_eq!(events.len(), 1);
    assert!(events[0].is_blocked);
    assert_eq!(
        events[0].source,
        "managed_policy_block:chat.shadow-ai.example"
    );

    handle.shutdown().await;
    queue.shutdown().await;
    storage.shutdown().await;
}
