//! Unit tests extracted from `iw_mcp` (StdioMcpServer and JSON-RPC dispatch).

use async_trait::async_trait;
use iw_core::{
    ComplianceReport, InferenceGateway, PiiShield, ScrubbingReport, SessionContext, SovereignError,
    StorageProvider, TokenMap,
};
use mcp::server::*;
use serde_json::json;
use std::sync::Arc;
use std::sync::OnceLock;
use std::time::Duration;
use tokio::sync::{Mutex as AsyncMutex, Semaphore};
use worker::LocalSessionManager;

// Serializes process-level env mutations across async test tasks.
// Must be async-aware (tokio Mutex) since it is held across .await points.
fn test_env_mutex() -> &'static AsyncMutex<()> {
    static M: OnceLock<AsyncMutex<()>> = OnceLock::new();
    M.get_or_init(|| AsyncMutex::new(()))
}

struct MockShield;
#[async_trait]
impl PiiShield for MockShield {
    async fn sanitize_prompt(
        &self,
        prompt: &str,
        _session: Option<&SessionContext>,
    ) -> Result<ScrubbingReport, SovereignError> {
        std::thread::sleep(Duration::from_millis(50));
        Ok(ScrubbingReport {
            sanitized_text: prompt.to_string(),
            is_blocked: false,
            redactions: vec![],
            token_map: TokenMap::new(),
            execution_time_ms: 10,
            potential_misses: vec![],
        })
    }
    fn restore_prompt(&self, response: &str, _map: &TokenMap) -> Result<String, SovereignError> {
        Ok(response.to_string())
    }
}

struct MockStorage;
#[async_trait]
impl StorageProvider for MockStorage {
    async fn fetch_context(
        &self,
        _query: &str,
        _user: &str,
    ) -> Result<Vec<String>, SovereignError> {
        Ok(vec![])
    }
    async fn log_audit_event(
        &self,
        _report: &ScrubbingReport,
        _raw: &str,
        _user: &str,
    ) -> Result<(), SovereignError> {
        Ok(())
    }
    async fn validate_job_access(&self, _id: &str, _user: &str) -> Result<bool, SovereignError> {
        Ok(true)
    }
    async fn purge_user_data(&self, _user: &str) -> Result<(), SovereignError> {
        Ok(())
    }
    async fn check_health(&self) -> Result<(), SovereignError> {
        Ok(())
    }
    async fn get_compliance_report(&self) -> Result<ComplianceReport, SovereignError> {
        Ok(ComplianceReport {
            timestamp: "".into(),
            total_redactions: 0,
            total_blocks: 0,
            period_start: "".into(),
            period_end: "".into(),
            integrity_hash: "".into(),
        })
    }
}

struct MockRouter;
#[async_trait]
impl InferenceGateway for MockRouter {
    async fn route_prompt(&self, prompt: &str, _ctx: &[String]) -> Result<String, SovereignError> {
        Ok(prompt.to_string())
    }

    async fn route_prompt_with_model(
        &self,
        prompt: &str,
        _ctx: &[String],
        model_override: Option<&str>,
    ) -> Result<String, SovereignError> {
        match model_override {
            Some(m) => Ok(format!("[model:{}] {}", m, prompt)),
            None => Ok(prompt.to_string()),
        }
    }
}

#[tokio::test]
async fn test_malformed_json_rpc() {
    let shield = Arc::new(MockShield);
    let storage = Arc::new(MockStorage);
    let router = Arc::new(MockRouter);
    let sm = LocalSessionManager::new(
        format!(
            "file:iw_mcp_test_{}?mode=memory&cache=shared",
            uuid::Uuid::new_v4()
        ),
        &secrecy::SecretVec::new(vec![0u8; 32]),
    )
    .unwrap();
    let sem = Arc::new(Semaphore::new(4));

    let res = handle_request_internal(
        "NOT JSON".to_string(),
        shield.clone(),
        storage.clone(),
        router.clone(),
        sm.clone(),
        sem.clone(),
        "test_user".to_string(),
        "conn1".to_string(),
        "test_secret".to_string(),
    )
    .await;
    assert!(res.is_err());
    if let Err(SovereignError::InternalError(msg)) = res {
        assert!(msg.contains("Malformed JSON-RPC request"));
    } else {
        panic!("Expected InternalError for malformed JSON");
    }
}

#[tokio::test]
async fn test_missing_prompt_parameter() {
    let shield = Arc::new(MockShield);
    let storage = Arc::new(MockStorage);
    let router = Arc::new(MockRouter);
    let sm = LocalSessionManager::new(
        format!(
            "file:iw_mcp_test_{}?mode=memory&cache=shared",
            uuid::Uuid::new_v4()
        ),
        &secrecy::SecretVec::new(vec![0u8; 32]),
    )
    .unwrap();
    let sem = Arc::new(Semaphore::new(4));

    let req = json!({
        "jsonrpc": "2.0",
        "method": "mcp_sanitize_prompt",
        "params": {},
        "id": "1"
    });

    let res = handle_request_internal(
        req.to_string(),
        shield.clone(),
        storage.clone(),
        router.clone(),
        sm.clone(),
        sem.clone(),
        "test_user".to_string(),
        "conn1".to_string(),
        "test_secret".to_string(),
    )
    .await;
    assert!(res.is_err());
    if let Err(SovereignError::InternalError(msg)) = res {
        assert!(msg.contains("requires a 'prompt' or 'text' parameter"));
    } else {
        panic!("Expected InternalError for missing parameter");
    }
}

#[tokio::test]
async fn test_semaphore_concurrency_limit() {
    let shield = Arc::new(MockShield);
    let storage = Arc::new(MockStorage);
    let router = Arc::new(MockRouter);
    let sm = LocalSessionManager::new(
        format!(
            "file:iw_mcp_test_{}?mode=memory&cache=shared",
            uuid::Uuid::new_v4()
        ),
        &secrecy::SecretVec::new(vec![0u8; 32]),
    )
    .unwrap();
    // Only 1 permit means requests must be sequential
    let sem = Arc::new(Semaphore::new(1));

    let req = json!({
        "jsonrpc": "2.0",
        "method": "mcp_sanitize_prompt",
        "params": { "prompt": "Hello" },
        "id": "1"
    });

    let start = std::time::Instant::now();
    // Use tokio::spawn for concurrency limit test
    let shield1 = shield.clone();
    let storage1 = storage.clone();
    let router1 = router.clone();
    let sm1 = sm.clone();
    let sem1 = sem.clone();
    let req_str = req.to_string();
    let f1 = tokio::spawn(async move {
        handle_request_internal(
            req_str,
            shield1,
            storage1,
            router1,
            sm1,
            sem1,
            "test_user".to_string(),
            "conn1".to_string(),
            "test_secret".to_string(),
        )
        .await
    });

    let shield2 = shield.clone();
    let storage2 = storage.clone();
    let router2 = router.clone();
    let sm2 = sm.clone();
    let sem2 = sem.clone();
    let req_str2 = req.to_string();
    let f2 = tokio::spawn(async move {
        handle_request_internal(
            req_str2,
            shield2,
            storage2,
            router2,
            sm2,
            sem2,
            "test_user".to_string(),
            "conn1".to_string(),
            "test_secret".to_string(),
        )
        .await
    });

    let (r1, r2) = tokio::join!(f1, f2);
    let elapsed = start.elapsed().as_millis();

    assert!(r1.unwrap().is_ok());
    assert!(r2.unwrap().is_ok());
    // 2 sequential tasks of 50ms each should take at least 100ms
    assert!(elapsed >= 100);
}

#[tokio::test]
async fn test_identity_spoofing_blocked() {
    let shield = Arc::new(MockShield);
    let storage = Arc::new(MockStorage);
    let router = Arc::new(MockRouter);
    let sm = LocalSessionManager::new(
        format!(
            "file:iw_mcp_test_{}?mode=memory&cache=shared",
            uuid::Uuid::new_v4()
        ),
        &secrecy::SecretVec::new(vec![0u8; 32]),
    )
    .unwrap();
    let sem = Arc::new(Semaphore::new(4));

    let req = json!({
        "jsonrpc": "2.0",
        "method": "mcp_sanitize_prompt",
        "params": {
            "username": "victim",
            "prompt": "Hello"
        },
        "id": "1"
    });

    // Temporarily remove WARDEN_ENV so MAC enforcement is triggered
    // regardless of whether the test suite was invoked with WARDEN_ENV=test.
    // This must be serialized under test_env_mutex() to prevent races with
    // other tests that also manipulate process env.
    let _lock = test_env_mutex().lock().await;
    let saved_env = std::env::var("WARDEN_ENV").ok();
    unsafe { std::env::remove_var("WARDEN_ENV") };

    // host_user is "attacker"; mcp_secret is "not_test_secret" (not the bypass value).
    // With WARDEN_ENV unset and secret != "test_secret", MAC enforcement kicks in
    // and the missing _auth block causes UnauthorizedAccess.
    let res = handle_request_internal(
        req.to_string(),
        shield.clone(),
        storage.clone(),
        router.clone(),
        sm.clone(),
        sem.clone(),
        "attacker".to_string(),
        "conn1".to_string(),
        "not_test_secret".to_string(),
    )
    .await;

    // Restore WARDEN_ENV before any assertions that could panic
    unsafe {
        match saved_env {
            Some(v) => std::env::set_var("WARDEN_ENV", v),
            None => std::env::remove_var("WARDEN_ENV"),
        }
    }
    drop(_lock);

    assert!(res.is_err());
    // Should fail because of missing _auth block since it's now enforcing MAC
    if let Err(SovereignError::UnauthorizedAccess(msg)) = res {
        assert!(msg.contains("Missing _auth block"));
    } else {
        panic!("Expected UnauthorizedAccess for missing auth block");
    }
}

#[tokio::test]
async fn test_identity_prefix_allowed() {
    let shield = Arc::new(MockShield);
    let storage = Arc::new(MockStorage);
    let router = Arc::new(MockRouter);
    let sm = LocalSessionManager::new(
        format!(
            "file:iw_mcp_test_{}?mode=memory&cache=shared",
            uuid::Uuid::new_v4()
        ),
        &secrecy::SecretVec::new(vec![0u8; 32]),
    )
    .unwrap();
    let sem = Arc::new(Semaphore::new(4));

    let req = json!({
        "jsonrpc": "2.0",
        "method": "mcp_sanitize_prompt",
        "params": {
            "username": "user1:sessionA",
            "prompt": "Hello"
        },
        "id": "1"
    });

    // host_user is "user1"
    let res = handle_request_internal(
        req.to_string(),
        shield.clone(),
        storage.clone(),
        router.clone(),
        sm.clone(),
        sem.clone(),
        "user1".to_string(),
        "conn1".to_string(),
        "test_secret".to_string(),
    )
    .await;

    assert!(res.is_ok());
}

#[tokio::test]
async fn test_kill_switch_requires_host_user() {
    let shield = Arc::new(MockShield);
    let storage = Arc::new(MockStorage);
    let router = Arc::new(MockRouter);
    let sm = LocalSessionManager::new(
        format!(
            "file:iw_mcp_test_{}?mode=memory&cache=shared",
            uuid::Uuid::new_v4()
        ),
        &secrecy::SecretVec::new(vec![0u8; 32]),
    )
    .unwrap();
    let sem = Arc::new(Semaphore::new(4));

    let req = json!({
        "jsonrpc": "2.0",
        "method": "mcp_halt_system",
        "params": {
            "username": "attacker"
        },
        "id": "kill-1"
    });

    let res = handle_request_internal(
        req.to_string(),
        shield.clone(),
        storage.clone(),
        router.clone(),
        sm.clone(),
        sem.clone(),
        "admin_host".to_string(),
        "conn1".to_string(),
        "test_secret".to_string(),
    )
    .await;

    assert!(res.is_err());
    if let Err(SovereignError::UnauthorizedAccess(msg)) = res {
        assert!(msg.contains("primary host administrator"));
    } else {
        panic!("Expected UnauthorizedAccess for non-host kill-switch attempt");
    }
}

#[tokio::test]
async fn test_kill_switch_executes_for_host_user() {
    let shield = Arc::new(MockShield);
    let storage = Arc::new(MockStorage);
    let router = Arc::new(MockRouter);
    let sm = LocalSessionManager::new(
        format!(
            "file:iw_mcp_test_{}?mode=memory&cache=shared",
            uuid::Uuid::new_v4()
        ),
        &secrecy::SecretVec::new(vec![0u8; 32]),
    )
    .unwrap();
    let sem = Arc::new(Semaphore::new(4));

    let req = json!({
        "jsonrpc": "2.0",
        "method": "mcp_halt_system",
        "params": {
            "username": "admin_host"
        },
        "id": "kill-2"
    });

    let res = handle_request_internal(
        req.to_string(),
        shield.clone(),
        storage.clone(),
        router.clone(),
        sm.clone(),
        sem.clone(),
        "admin_host".to_string(),
        "conn1".to_string(),
        "test_secret".to_string(),
    )
    .await;

    assert!(res.is_ok());
    let res_str = res.unwrap();
    assert!(res_str.contains("HALTED"));
    assert!(res_str.contains("fail-closed"));
}

#[tokio::test]
async fn test_configurable_mcp_semaphore_permits() {
    let _lock = test_env_mutex().lock().await;

    let saved_permits = std::env::var("MCP_SEMAPHORE_PERMITS").ok();
    unsafe { std::env::remove_var("MCP_SEMAPHORE_PERMITS") };

    let shield = Arc::new(MockShield);
    let storage = Arc::new(MockStorage);
    let router = Arc::new(MockRouter);
    let sm = LocalSessionManager::new(
        format!(
            "file:iw_mcp_test_{}?mode=memory&cache=shared",
            uuid::Uuid::new_v4()
        ),
        &secrecy::SecretVec::new(vec![0u8; 32]),
    )
    .unwrap();

    // Default permits: when MCP_SEMAPHORE_PERMITS is unset, defaults to 4
    let server_default =
        StdioMcpServer::new(shield.clone(), storage.clone(), router.clone(), sm.clone());
    assert_eq!(server_default.ai_semaphore.available_permits(), 4);

    // Custom permits: set to 16
    unsafe { std::env::set_var("MCP_SEMAPHORE_PERMITS", "16") };
    let server_custom =
        StdioMcpServer::new(shield.clone(), storage.clone(), router.clone(), sm.clone());
    assert_eq!(server_custom.ai_semaphore.available_permits(), 16);

    // Invalid permits: "0" should be filtered out by filter(|&p| p > 0) and fallback to 4
    unsafe { std::env::set_var("MCP_SEMAPHORE_PERMITS", "0") };
    let server_zero =
        StdioMcpServer::new(shield.clone(), storage.clone(), router.clone(), sm.clone());
    assert_eq!(server_zero.ai_semaphore.available_permits(), 4);

    // Non-numeric permits: should fallback to 4
    unsafe { std::env::set_var("MCP_SEMAPHORE_PERMITS", "not_a_number") };
    let server_nan =
        StdioMcpServer::new(shield.clone(), storage.clone(), router.clone(), sm.clone());
    assert_eq!(server_nan.ai_semaphore.available_permits(), 4);

    // Restore environment variable
    unsafe {
        match saved_permits {
            Some(v) => std::env::set_var("MCP_SEMAPHORE_PERMITS", v),
            None => std::env::remove_var("MCP_SEMAPHORE_PERMITS"),
        }
    }
}

#[tokio::test]
async fn test_mcp_initialize_version_and_orchestrate_model_override() {
    let shield = Arc::new(MockShield);
    let storage = Arc::new(MockStorage);
    let router = Arc::new(MockRouter);
    let sm = LocalSessionManager::new(
        format!(
            "file:iw_mcp_test_{}?mode=memory&cache=shared",
            uuid::Uuid::new_v4()
        ),
        &secrecy::SecretVec::new(vec![0u8; 32]),
    )
    .unwrap();
    let sem = Arc::new(Semaphore::new(4));

    let init_req = json!({
        "jsonrpc": "2.0",
        "method": "initialize",
        "id": "init-1"
    });
    let init_res = handle_request_internal(
        init_req.to_string(),
        shield.clone(),
        storage.clone(),
        router.clone(),
        sm.clone(),
        sem.clone(),
        "test_user".to_string(),
        "conn1".to_string(),
        "test_secret".to_string(),
    )
    .await
    .unwrap();
    let init_json: serde_json::Value = serde_json::from_str(&init_res).unwrap();
    assert_eq!(
        init_json["result"]["serverInfo"]["version"],
        env!("CARGO_PKG_VERSION")
    );

    let orch_req = json!({
        "jsonrpc": "2.0",
        "method": "mcp_orchestrate",
        "params": {
            "prompt": "hello world",
            "model": "qwen2.5:14b"
        },
        "id": "orch-1"
    });
    let orch_res = handle_request_internal(
        orch_req.to_string(),
        shield,
        storage,
        router,
        sm,
        sem,
        "test_user".to_string(),
        "conn1".to_string(),
        "test_secret".to_string(),
    )
    .await
    .unwrap();
    let orch_json: serde_json::Value = serde_json::from_str(&orch_res).unwrap();
    assert_eq!(
        orch_json["result"]["text"],
        "[model:qwen2.5:14b] hello world"
    );
}

#[tokio::test]
async fn test_mcp_get_compliance_report_and_ocr_ingest_docx() {
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    let shield = Arc::new(MockShield);
    let storage = Arc::new(MockStorage);
    let router = Arc::new(MockRouter);
    let sm = LocalSessionManager::new(
        format!(
            "file:iw_mcp_test_{}?mode=memory&cache=shared",
            uuid::Uuid::new_v4()
        ),
        &secrecy::SecretVec::new(vec![0u8; 32]),
    )
    .unwrap();
    let sem = Arc::new(Semaphore::new(4));

    let comp_req = json!({
        "jsonrpc": "2.0",
        "method": "mcp_get_compliance_report",
        "params": { "username": "audit_admin" },
        "id": "comp-1"
    });
    let comp_res = handle_request_internal(
        comp_req.to_string(),
        shield.clone(),
        storage.clone(),
        router.clone(),
        sm.clone(),
        sem.clone(),
        "test_user".to_string(),
        "conn1".to_string(),
        "test_secret".to_string(),
    )
    .await
    .unwrap();
    let comp_json: serde_json::Value = serde_json::from_str(&comp_res).unwrap();
    let report_obj = comp_json["result"]
        .as_object()
        .expect("Compliance report result must be an object");
    for field in [
        "timestamp",
        "total_redactions",
        "total_blocks",
        "period_start",
        "period_end",
        "integrity_hash",
    ] {
        assert!(
            report_obj.contains_key(field),
            "Missing field '{}' in compliance report: {:?}",
            field,
            report_obj
        );
    }

    // Build an in-memory .docx ZIP containing word/document.xml
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut zip = zip::ZipWriter::new(&mut cursor);
        zip.start_file("word/document.xml", SimpleFileOptions::default())
            .unwrap();
        zip.write_all(
            br#"<w:document><w:body><w:p><w:r><w:t>Confidential patient Georgios</w:t></w:r></w:p></w:body></w:document>"#,
        )
        .unwrap();
        zip.finish().unwrap();
    }
    let docx_hex = hex::encode(cursor.into_inner());

    let ocr_req = json!({
        "jsonrpc": "2.0",
        "method": "mcp_ocr_ingest",
        "params": {
            "username": "audit_admin",
            "data": docx_hex,
            "mime_type": "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        },
        "id": "ocr-1"
    });
    let ocr_res = handle_request_internal(
        ocr_req.to_string(),
        shield,
        storage,
        router,
        sm,
        sem,
        "test_user".to_string(),
        "conn1".to_string(),
        "test_secret".to_string(),
    )
    .await
    .unwrap();
    let ocr_json: serde_json::Value = serde_json::from_str(&ocr_res).unwrap();
    let extracted = ocr_json["result"]["extracted_text"]
        .as_str()
        .expect("mcp_ocr_ingest must return extracted_text string");
    assert!(
        extracted.contains("Confidential patient Georgios"),
        "Unexpected DOCX extracted text: {}",
        extracted
    );
}

#[tokio::test]
async fn test_mcp_hmac_auth_rejects_expired_ttl_and_tampered_signature() {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;

    struct EnvGuard(Option<String>);
    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match self.0.take() {
                Some(v) => std::env::set_var("WARDEN_ENV", v),
                None => std::env::remove_var("WARDEN_ENV"),
            }
        }
    }

    let _env_lock = test_env_mutex().lock().await;
    let _guard = EnvGuard(std::env::var("WARDEN_ENV").ok());
    std::env::remove_var("WARDEN_ENV");

    let shield = Arc::new(MockShield);
    let storage = Arc::new(MockStorage);
    let router = Arc::new(MockRouter);
    let sm = LocalSessionManager::new(
        format!(
            "file:iw_mcp_test_{}?mode=memory&cache=shared",
            uuid::Uuid::new_v4()
        ),
        &secrecy::SecretVec::new(vec![0u8; 32]),
    )
    .unwrap();
    let sem = Arc::new(Semaphore::new(4));
    let secret = "prod_hmac_secret_for_auth_verification_32b";

    let sign = |method: &str, username: &str, ts: i64, business_json: &str| -> String {
        let target = format!("{}:{}:{}:{}", method, username, ts, business_json);
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(target.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    };

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let business_json = serde_json::to_string(&json!({
        "prompt": "hello",
        "username": "alice"
    }))
    .unwrap();

    // 1. Expired timestamp (> 5-second TTL window)
    let expired_ts = now - 30;
    let expired_sig = sign("mcp_sanitize_prompt", "alice", expired_ts, &business_json);
    let expired_req = json!({
        "jsonrpc": "2.0",
        "method": "mcp_sanitize_prompt",
        "params": {
            "username": "alice",
            "prompt": "hello",
            "_auth": { "timestamp": expired_ts, "signature": expired_sig }
        },
        "id": "auth-exp"
    });
    let exp_err = handle_request_internal(
        expired_req.to_string(),
        shield.clone(),
        storage.clone(),
        router.clone(),
        sm.clone(),
        sem.clone(),
        "test_user".to_string(),
        "conn1".to_string(),
        secret.to_string(),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(exp_err, SovereignError::UnauthorizedAccess(ref msg) if msg.contains("5-second TTL")),
        "Expected 5-second TTL UnauthorizedAccess, got: {:?}",
        exp_err
    );

    // 2. Fresh timestamp + tampered signature
    let tampered_sig = "0000000000000000000000000000000000000000000000000000000000000000";
    let tampered_req = json!({
        "jsonrpc": "2.0",
        "method": "mcp_sanitize_prompt",
        "params": {
            "username": "alice",
            "prompt": "hello",
            "_auth": { "timestamp": now, "signature": tampered_sig }
        },
        "id": "auth-tamper"
    });
    let tamper_err = handle_request_internal(
        tampered_req.to_string(),
        shield.clone(),
        storage.clone(),
        router.clone(),
        sm.clone(),
        sem.clone(),
        "test_user".to_string(),
        "conn1".to_string(),
        secret.to_string(),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(tamper_err, SovereignError::UnauthorizedAccess(ref msg) if msg.contains("Invalid MAC signature")),
        "Expected Invalid MAC signature UnauthorizedAccess, got: {:?}",
        tamper_err
    );

    // 3. Valid canonical signature succeeds
    let valid_sig = sign("mcp_sanitize_prompt", "alice", now, &business_json);
    let valid_req = json!({
        "jsonrpc": "2.0",
        "method": "mcp_sanitize_prompt",
        "params": {
            "username": "alice",
            "prompt": "hello",
            "_auth": { "timestamp": now, "signature": valid_sig }
        },
        "id": "auth-ok"
    });
    let valid_res = handle_request_internal(
        valid_req.to_string(),
        shield,
        storage,
        router,
        sm,
        sem,
        "test_user".to_string(),
        "conn1".to_string(),
        secret.to_string(),
    )
    .await
    .unwrap();
    let valid_json: serde_json::Value = serde_json::from_str(&valid_res).unwrap();
    assert_eq!(valid_json["result"]["sanitized_text"], "hello");
}

#[tokio::test]
async fn test_mcp_orchestrate_blocked_prompt_skips_upstream_router() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct BlockingShield;
    #[async_trait]
    impl PiiShield for BlockingShield {
        async fn sanitize_prompt(
            &self,
            _prompt: &str,
            _session: Option<&SessionContext>,
        ) -> Result<ScrubbingReport, SovereignError> {
            Ok(ScrubbingReport {
                sanitized_text: "[BLOCKED]".to_string(),
                is_blocked: true,
                redactions: vec![iw_core::Redaction {
                    rule_id: "BLK-001".to_string(),
                    action: iw_core::EnforcementAction::Block,
                    offset: 0,
                    length: 6,
                    placeholder: "[BLOCKED]".to_string(),
                    category: iw_core::PiiCategory::InternalAsset,
                }],
                token_map: TokenMap::new(),
                execution_time_ms: 1,
                potential_misses: vec![],
            })
        }
        fn restore_prompt(
            &self,
            response: &str,
            _map: &TokenMap,
        ) -> Result<String, SovereignError> {
            Ok(response.to_string())
        }
    }

    struct CountingRouter(Arc<AtomicUsize>);
    #[async_trait]
    impl InferenceGateway for CountingRouter {
        async fn route_prompt(
            &self,
            _prompt: &str,
            _ctx: &[String],
        ) -> Result<String, SovereignError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok("should not be called".into())
        }
        async fn route_prompt_with_model(
            &self,
            _prompt: &str,
            _ctx: &[String],
            _model: Option<&str>,
        ) -> Result<String, SovereignError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok("should not be called".into())
        }
    }

    let router_calls = Arc::new(AtomicUsize::new(0));
    let shield = Arc::new(BlockingShield);
    let storage = Arc::new(MockStorage);
    let router = Arc::new(CountingRouter(router_calls.clone()));
    let sm = LocalSessionManager::new(
        format!(
            "file:iw_mcp_test_{}?mode=memory&cache=shared",
            uuid::Uuid::new_v4()
        ),
        &secrecy::SecretVec::new(vec![0u8; 32]),
    )
    .unwrap();
    let sem = Arc::new(Semaphore::new(4));

    let req = json!({
        "jsonrpc": "2.0",
        "method": "mcp_orchestrate",
        "params": { "prompt": "secret api key" },
        "id": "blk-1"
    });
    let res = handle_request_internal(
        req.to_string(),
        shield,
        storage,
        router,
        sm,
        sem,
        "test_user".to_string(),
        "conn1".to_string(),
        "test_secret".to_string(),
    )
    .await
    .unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&res).unwrap();
    assert!(
        parsed["result"]["text"]
            .as_str()
            .unwrap()
            .contains("[POLICY VIOLATION]"),
        "Expected policy violation text, got: {}",
        parsed
    );
    assert_eq!(parsed["result"]["policy_report"][0]["rule_id"], "BLK-001");
    assert_eq!(
        router_calls.load(Ordering::SeqCst),
        0,
        "Upstream router must NEVER be called when query_report.is_blocked == true"
    );
}
