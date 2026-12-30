use arc_swap::ArcSwap;
use iw_core::crypto::{encode_local_bearer_verifier, generate_local_device_secrets};
use iw_core::{
    GroundingShield, PiiShield, ScrubbingReport, SessionContext, SovereignError, TokenMap,
};
use iw_warden::{PresetId, WardenEngine};
use iw_worker::mitm::{DynamicMitmPolicy, MitmHostPolicy};
use iw_worker::{
    create_bridge_router_with_management, BridgeState, DynamicRemoteForwarder, GroundingQueue,
    LocalSessionManager, ManagedPolicyPayload, ManagedRuntimeState, ManagementContext,
    RemoteAuditForwarder, WorkerStorage,
};
use secrecy::{ExposeSecret, SecretString, SecretVec};
use serde::Deserialize;
use serde_json::json;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::oneshot;

struct DynamicPresetShield {
    engine: ArcSwap<WardenEngine>,
}

#[async_trait::async_trait]
impl PiiShield for DynamicPresetShield {
    async fn sanitize_prompt(
        &self,
        input: &str,
        session: Option<&SessionContext>,
    ) -> Result<ScrubbingReport, SovereignError> {
        let engine = self.engine.load();
        engine.sanitize_prompt(input, session).await
    }

    async fn sanitize_prompt_opts(
        &self,
        input: &str,
        session: Option<&SessionContext>,
        check_injection: bool,
    ) -> Result<ScrubbingReport, SovereignError> {
        let engine = self.engine.load();
        engine
            .sanitize_prompt_opts(input, session, check_injection)
            .await
    }

    fn restore_prompt(&self, response: &str, map: &TokenMap) -> Result<String, SovereignError> {
        let engine = self.engine.load();
        engine.restore_prompt(response, map)
    }
}

impl GroundingShield for DynamicPresetShield {
    fn seal_query(&self, query: &str, username: &str) -> Result<Vec<u8>, SovereignError> {
        let engine = self.engine.load();
        engine.seal_query(query, username)
    }

    fn unseal_query(&self, blob: &[u8], username: &str) -> Result<String, SovereignError> {
        let engine = self.engine.load();
        engine.unseal_query(blob, username)
    }
}

#[derive(Debug, Default, Deserialize)]
struct StartShieldConfig {
    #[serde(default)]
    data_dir: Option<String>,
    #[serde(default)]
    bind_port: Option<u16>,
    #[serde(default = "default_true")]
    fallback_ephemeral_port: bool,
    #[serde(default)]
    pepper_hex: Option<String>,
    #[serde(default)]
    local_token: Option<String>,
    #[serde(default)]
    preset: Option<String>,
    #[serde(default)]
    ai_enabled: bool,
    #[serde(default)]
    enable_mitm_proxy: bool,
    #[serde(default)]
    mitm_port: Option<u16>,
    #[serde(default)]
    custom_ai_hosts: Vec<String>,
    #[serde(default)]
    managed_policy: Option<ManagedPolicyPayload>,
}

fn default_true() -> bool {
    true
}

struct RunningShield {
    runtime: tokio::runtime::Runtime,
    shutdown_tx: Option<oneshot::Sender<()>>,
    server_task: Option<tokio::task::JoinHandle<()>>,
    mitm_handle: Option<iw_worker::mitm::MitmProxyHandle>,
    dynamic_shield: Arc<DynamicPresetShield>,
    bridge_state: Arc<BridgeState>,
    mgmt: Arc<ManagementContext>,
    queue: Arc<GroundingQueue>,
    storage: Arc<WorkerStorage>,
    pepper: Arc<SecretVec<u8>>,
    local_token: String,
    listen_addr: String,
    port: u16,
    mitm_port: Option<u16>,
    pac_url: Option<String>,
    ca_cert_path: Option<String>,
    mitm_policy: DynamicMitmPolicy,
    remote_forwarder: Arc<DynamicRemoteForwarder>,
    base_custom_ai_hosts: Vec<String>,
    audit_db_path: String,
    ai_enabled: bool,
}

#[derive(Clone)]
struct ShieldCallHandle {
    runtime_handle: tokio::runtime::Handle,
    dynamic_shield: Arc<DynamicPresetShield>,
    bridge_state: Arc<BridgeState>,
    mgmt: Arc<ManagementContext>,
    pepper: Arc<SecretVec<u8>>,
    mitm_policy: DynamicMitmPolicy,
    remote_forwarder: Arc<DynamicRemoteForwarder>,
    base_custom_ai_hosts: Vec<String>,
    local_token: String,
    listen_addr: String,
    port: u16,
    mitm_port: Option<u16>,
    pac_url: Option<String>,
    ca_cert_path: Option<String>,
    audit_db_path: String,
    ai_enabled: bool,
}

static SHIELD_INSTANCE: OnceLock<Mutex<Option<RunningShield>>> = OnceLock::new();

fn shield_slot() -> &'static Mutex<Option<RunningShield>> {
    SHIELD_INSTANCE.get_or_init(|| Mutex::new(None))
}

fn active_handle() -> Option<ShieldCallHandle> {
    let guard = shield_slot().lock().unwrap_or_else(|e| e.into_inner());
    guard.as_ref().map(|r| ShieldCallHandle {
        runtime_handle: r.runtime.handle().clone(),
        dynamic_shield: r.dynamic_shield.clone(),
        bridge_state: r.bridge_state.clone(),
        mgmt: r.mgmt.clone(),
        pepper: r.pepper.clone(),
        mitm_policy: r.mitm_policy.clone(),
        remote_forwarder: r.remote_forwarder.clone(),
        base_custom_ai_hosts: r.base_custom_ai_hosts.clone(),
        local_token: r.local_token.clone(),
        listen_addr: r.listen_addr.clone(),
        port: r.port,
        mitm_port: r.mitm_port,
        pac_url: r.pac_url.clone(),
        ca_cert_path: r.ca_cert_path.clone(),
        audit_db_path: r.audit_db_path.clone(),
        ai_enabled: r.ai_enabled,
    })
}

fn error_json(msg: impl Into<String>) -> String {
    json!({ "ok": false, "error": msg.into() }).to_string()
}

fn resolve_data_dir(config_dir: Option<&str>) -> Result<PathBuf, String> {
    let dir = match config_dir.map(str::trim).filter(|s| !s.is_empty()) {
        Some(explicit) => PathBuf::from(explicit),
        None => std::env::temp_dir().join("ironwarden_on_device"),
    };
    std::fs::create_dir_all(dir.join("knowledge"))
        .map_err(|e| format!("Failed to create data_dir '{}': {}", dir.display(), e))?;
    Ok(dir)
}

fn resolve_secrets(cfg: &StartShieldConfig) -> Result<(Vec<u8>, String), String> {
    let (default_pepper, default_token) = generate_local_device_secrets();
    let pepper = match cfg
        .pepper_hex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(hex_str) => {
            let bytes = hex::decode(hex_str)
                .map_err(|e| format!("Invalid pepper_hex (expected hex string): {}", e))?;
            if bytes.len() < 32 {
                return Err(format!(
                    "pepper_hex must decode to at least 32 bytes (got {})",
                    bytes.len()
                ));
            }
            bytes
        }
        None => default_pepper,
    };
    let local_token = cfg
        .local_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or(default_token);
    Ok((pepper, local_token))
}

fn current_preset(mgmt: &ManagementContext) -> PresetId {
    mgmt.active_preset
        .read()
        .map(|g| *g)
        .unwrap_or(PresetId::FullSovereign)
}

fn current_managed_state(mgmt: &ManagementContext) -> ManagedRuntimeState {
    mgmt.managed_state
        .read()
        .map(|g| g.clone())
        .unwrap_or_default()
}

fn merge_unique_hosts(base: &[String], extra: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in base.iter().chain(extra.iter()) {
        if let Some(norm) = iw_worker::mitm::scrub_formats::normalize_custom_host(raw) {
            if !out.contains(&norm) {
                out.push(norm);
            }
        }
    }
    out
}

fn normalize_managed_mode(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "server_gateway" => "server_gateway".to_string(),
        "hybrid_enforced" => "hybrid_enforced".to_string(),
        "unmanaged" => "unmanaged".to_string(),
        _ => "hybrid_enforced".to_string(),
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_managed_policy_inner(
    dynamic_shield: &DynamicPresetShield,
    mgmt: &ManagementContext,
    pepper: &SecretVec<u8>,
    mitm_policy: &DynamicMitmPolicy,
    remote_forwarder: &DynamicRemoteForwarder,
    base_custom_ai_hosts: &[String],
    ai_enabled: bool,
    policy: ManagedPolicyPayload,
) -> Result<serde_json::Value, String> {
    if !policy.enabled {
        return clear_managed_policy_inner(
            dynamic_shield,
            mgmt,
            pepper,
            mitm_policy,
            remote_forwarder,
            base_custom_ai_hosts,
            ai_enabled,
        );
    }

    let locked_preset_id = match policy
        .locked_preset
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            Some(PresetId::from_id(raw).ok_or_else(|| format!("Unknown locked_preset '{}'", raw))?)
        }
        None => None,
    };

    let target_preset = locked_preset_id.unwrap_or_else(|| current_preset(mgmt));
    let extra_yaml = policy
        .extra_rules_yaml
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let new_engine = target_preset
        .compile_engine_with_extra_yaml(pepper, ai_enabled, extra_yaml.as_deref())
        .map_err(|e| format!("Failed to compile managed policy engine: {}", e))?;
    dynamic_shield.engine.store(Arc::new(new_engine));
    if let Ok(mut guard) = mgmt.active_preset.write() {
        *guard = target_preset;
    }

    let merged_custom = merge_unique_hosts(base_custom_ai_hosts, &policy.custom_ai_hosts);
    let normalized_blocked = merge_unique_hosts(&[], &policy.blocked_ai_hosts);
    mitm_policy.store(Arc::new(MitmHostPolicy {
        custom_ai_hosts: merged_custom.clone(),
        blocked_ai_hosts: normalized_blocked.clone(),
    }));

    let endpoint = policy
        .remote_audit_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let token = policy
        .remote_audit_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let remote_audit_active = match (endpoint, token) {
        (Some(ep), Some(tok)) => {
            remote_forwarder.set(ep.to_string(), SecretString::new(tok.to_string()));
            true
        }
        _ => {
            remote_forwarder.clear();
            false
        }
    };

    let mode = normalize_managed_mode(&policy.mode);
    let locked_preset_str = locked_preset_id.map(|p| p.as_str().to_string());
    let org_id = policy.org_id.filter(|s| !s.trim().is_empty());
    let org_name = policy.org_name.filter(|s| !s.trim().is_empty());
    let gateway_url = policy.gateway_url.filter(|s| !s.trim().is_empty());

    if let Ok(mut guard) = mgmt.managed_state.write() {
        *guard = ManagedRuntimeState {
            managed: true,
            org_id: org_id.clone(),
            org_name: org_name.clone(),
            policy_version: policy.policy_version,
            mode: mode.clone(),
            locked_preset: locked_preset_str.clone(),
            extra_rules_yaml: extra_yaml,
            custom_ai_hosts: merged_custom.clone(),
            blocked_ai_hosts: normalized_blocked.clone(),
            gateway_url: gateway_url.clone(),
            remote_audit_active,
        };
    }

    Ok(json!({
        "ok": true,
        "managed": true,
        "managed_org_name": org_name,
        "managed_policy_version": policy.policy_version,
        "managed_mode": mode,
        "locked_preset": locked_preset_str,
        "preset": target_preset.as_str(),
        "custom_ai_hosts": merged_custom,
        "blocked_ai_hosts": normalized_blocked,
        "remote_audit_active": remote_audit_active,
    }))
}

#[allow(clippy::too_many_arguments)]
fn clear_managed_policy_inner(
    dynamic_shield: &DynamicPresetShield,
    mgmt: &ManagementContext,
    pepper: &SecretVec<u8>,
    mitm_policy: &DynamicMitmPolicy,
    remote_forwarder: &DynamicRemoteForwarder,
    base_custom_ai_hosts: &[String],
    ai_enabled: bool,
) -> Result<serde_json::Value, String> {
    let preset = current_preset(mgmt);
    let new_engine = preset
        .compile_engine(pepper, ai_enabled)
        .map_err(|e| format!("Failed to recompile unmanaged preset engine: {}", e))?;
    dynamic_shield.engine.store(Arc::new(new_engine));

    mitm_policy.store(Arc::new(MitmHostPolicy::new(
        base_custom_ai_hosts.to_vec(),
        Vec::new(),
    )));
    remote_forwarder.clear();

    if let Ok(mut guard) = mgmt.managed_state.write() {
        *guard = ManagedRuntimeState::default();
    }

    Ok(json!({
        "ok": true,
        "managed": false,
        "managed_org_name": null,
        "managed_policy_version": null,
        "managed_mode": "unmanaged",
        "locked_preset": null,
        "preset": preset.as_str(),
        "blocked_ai_hosts": [],
        "remote_audit_active": false,
    }))
}

pub fn version_json() -> String {
    json!({
        "ok": true,
        "version": env!("CARGO_PKG_VERSION"),
    })
    .to_string()
}

pub fn start_shield_json(config_json: &str) -> String {
    let cfg: StartShieldConfig = if config_json.trim().is_empty() {
        StartShieldConfig::default()
    } else {
        match serde_json::from_str(config_json) {
            Ok(c) => c,
            Err(e) => return error_json(format!("Invalid config_json: {}", e)),
        }
    };

    let mut slot = shield_slot().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = slot.as_ref() {
        let preset = current_preset(&existing.mgmt);
        return json!({
            "ok": true,
            "running": true,
            "already_running": true,
            "listen_addr": existing.listen_addr,
            "port": existing.port,
            "mitm_running": existing.mitm_port.is_some(),
            "mitm_port": existing.mitm_port,
            "pac_url": existing.pac_url,
            "ca_cert_path": existing.ca_cert_path,
            "preset": preset.as_str(),
            "pepper_hex": hex::encode(existing.pepper.expose_secret()),
            "local_token": existing.local_token,
            "audit_db_path": existing.audit_db_path,
        })
        .to_string();
    }

    let data_dir = match resolve_data_dir(cfg.data_dir.as_deref()) {
        Ok(d) => d,
        Err(e) => return error_json(e),
    };
    let (pepper_bytes, local_token) = match resolve_secrets(&cfg) {
        Ok(pair) => pair,
        Err(e) => return error_json(e),
    };
    let pepper_hex = hex::encode(&pepper_bytes);
    let pepper = Arc::new(SecretVec::new(pepper_bytes));

    let preset = match cfg
        .preset
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match PresetId::from_id(raw) {
            Some(p) => p,
            None => return error_json(format!("Unknown preset '{}'", raw)),
        },
        None => PresetId::FullSovereign,
    };

    let ai_enabled = cfg.ai_enabled;
    let initial_engine = match preset.compile_engine(&pepper, ai_enabled) {
        Ok(e) => e,
        Err(e) => return error_json(format!("Failed to compile preset engine: {}", e)),
    };

    let dynamic_shield = Arc::new(DynamicPresetShield {
        engine: ArcSwap::from_pointee(initial_engine),
    });
    let shield: Arc<dyn PiiShield + Send + Sync> = dynamic_shield.clone();
    let grounding_shield: Arc<dyn GroundingShield + Send + Sync> = dynamic_shield.clone();

    let audit_db_path = data_dir.join("audit.db").to_string_lossy().into_owned();
    let knowledge_path = data_dir.join("knowledge").to_string_lossy().into_owned();

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return error_json(format!("Failed to create Tokio runtime: {}", e)),
    };

    let bind_port = cfg.bind_port.unwrap_or(8080);
    let fallback_ephemeral = cfg.fallback_ephemeral_port;
    let enable_mitm_proxy = cfg.enable_mitm_proxy;
    let mitm_bind_port = cfg.mitm_port.unwrap_or(8081);
    let base_custom_ai_hosts = cfg.custom_ai_hosts.clone();
    let initial_managed_policy = cfg.managed_policy.clone();
    let mitm_policy: DynamicMitmPolicy = Arc::new(ArcSwap::from_pointee(MitmHostPolicy::new(
        base_custom_ai_hosts.clone(),
        Vec::new(),
    )));
    let remote_forwarder = Arc::new(DynamicRemoteForwarder::new());
    let forwarder_trait: Arc<dyn RemoteAuditForwarder> = remote_forwarder.clone();
    let certs_dir = data_dir.join("certs");
    let verifier_blob = SecretVec::new(encode_local_bearer_verifier(&local_token));

    let init_res = runtime.block_on(async {
        let pool = iw_worker::sqlite_pool::create_shared_pool(&audit_db_path, 8)?;
        let queue = Arc::new(GroundingQueue::with_pool(
            audit_db_path.clone(),
            pool.clone(),
            Arc::clone(&pepper),
            Some(shield.clone()),
            Some(grounding_shield.clone()),
        )?);
        let session_manager = LocalSessionManager::with_pool(
            audit_db_path.clone(),
            pool.clone(),
            Arc::clone(&pepper),
        )?;
        let storage = Arc::new(
            WorkerStorage::with_pool(
                &audit_db_path,
                &knowledge_path,
                Arc::clone(&pepper),
                pool,
                Some((*queue).clone()),
                Some(forwarder_trait),
            )
            .await?,
        );

        let bridge_state = Arc::new(BridgeState {
            shield: shield.clone(),
            grounding_shield: grounding_shield.clone(),
            queue: queue.clone(),
            storage: storage.clone(),
            session_manager,
            jwt_public_key: verifier_blob,
            ingress_semaphore: Arc::new(tokio::sync::Semaphore::new(64)),
            metrics: Arc::new(iw_worker::GatewayMetrics::new()),
            http_client: BridgeState::default_http_client(),
            pinned_clients: BridgeState::default_pinned_clients(),
        });

        let switch_shield = dynamic_shield.clone();
        let switch_pepper = Arc::clone(&pepper);
        let audit_db_for_mgmt = audit_db_path.clone();
        let pepper_for_mgmt = Arc::clone(&pepper);
        let mgmt = Arc::new_cyclic(|weak_mgmt: &std::sync::Weak<ManagementContext>| {
            let switch_mgmt = weak_mgmt.clone();
            let preset_switcher: iw_worker::PresetSwitchFn =
                Arc::new(move |new_preset: PresetId| {
                    let extra_yaml = switch_mgmt.upgrade().and_then(|m| {
                        m.managed_state
                            .read()
                            .ok()
                            .and_then(|g| g.extra_rules_yaml.clone())
                    });
                    let new_engine = new_preset.compile_engine_with_extra_yaml(
                        &switch_pepper,
                        ai_enabled,
                        extra_yaml.as_deref(),
                    )?;
                    switch_shield.engine.store(Arc::new(new_engine));
                    Ok(())
                });
            ManagementContext {
                active_preset: std::sync::RwLock::new(preset),
                preset_switcher: Some(preset_switcher),
                audit_db_path: Some(audit_db_for_mgmt),
                pepper: Some(pepper_for_mgmt),
                managed_state: std::sync::RwLock::new(ManagedRuntimeState::default()),
            }
        });

        if let Some(mp) = initial_managed_policy {
            if mp.enabled {
                apply_managed_policy_inner(
                    &dynamic_shield,
                    &mgmt,
                    &pepper,
                    &mitm_policy,
                    &remote_forwarder,
                    &base_custom_ai_hosts,
                    ai_enabled,
                    mp,
                )
                .map_err(SovereignError::ConfigError)?;
            }
        }

        let primary_addr = format!("127.0.0.1:{}", bind_port);
        let listener = match tokio::net::TcpListener::bind(&primary_addr).await {
            Ok(l) => l,
            Err(primary_err) => {
                if fallback_ephemeral && bind_port != 0 {
                    tokio::net::TcpListener::bind("127.0.0.1:0")
                        .await
                        .map_err(|e| {
                            SovereignError::InternalError(format!(
                                "Failed to bind loopback port ({}) and ephemeral fallback ({})",
                                primary_err, e
                            ))
                        })?
                } else {
                    return Err(SovereignError::InternalError(format!(
                        "Failed to bind {}: {}",
                        primary_addr, primary_err
                    )));
                }
            }
        };

        let local_addr = listener.local_addr().map_err(|e| {
            SovereignError::InternalError(format!("Failed to inspect bound address: {}", e))
        })?;
        let listen_addr = format!("http://{}", local_addr);
        let bound_port = local_addr.port();

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let router = create_bridge_router_with_management(bridge_state.clone(), mgmt.clone());
        let server_task = tokio::spawn(async move {
            let server = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            );
            let _ = server
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await;
        });

        let mitm_handle = if enable_mitm_proxy {
            Some(
                iw_worker::mitm::spawn_selective_mitm_proxy_with_policy(
                    bridge_state.clone(),
                    &certs_dir,
                    mitm_bind_port,
                    fallback_ephemeral,
                    mitm_policy.clone(),
                )
                .await?,
            )
        } else {
            None
        };

        Ok::<_, SovereignError>((
            bridge_state,
            mgmt,
            queue,
            storage,
            shutdown_tx,
            server_task,
            mitm_handle,
            listen_addr,
            bound_port,
        ))
    });

    match init_res {
        Ok((
            bridge_state,
            mgmt,
            queue,
            storage,
            shutdown_tx,
            server_task,
            mitm_handle,
            listen_addr,
            port,
        )) => {
            let mitm_port = mitm_handle.as_ref().map(|h| h.port);
            let pac_url = mitm_handle.as_ref().map(|h| h.pac_url.clone());
            let ca_cert_path = mitm_handle
                .as_ref()
                .map(|h| h.ca_cert_path.to_string_lossy().into_owned());
            let active_preset = current_preset(&mgmt);
            let managed = current_managed_state(&mgmt);
            *slot = Some(RunningShield {
                runtime,
                shutdown_tx: Some(shutdown_tx),
                server_task: Some(server_task),
                mitm_handle,
                dynamic_shield,
                bridge_state,
                mgmt,
                queue,
                storage,
                pepper,
                local_token: local_token.clone(),
                listen_addr: listen_addr.clone(),
                port,
                mitm_port,
                pac_url: pac_url.clone(),
                ca_cert_path: ca_cert_path.clone(),
                mitm_policy,
                remote_forwarder,
                base_custom_ai_hosts,
                audit_db_path: audit_db_path.clone(),
                ai_enabled,
            });
            json!({
                "ok": true,
                "running": true,
                "already_running": false,
                "listen_addr": listen_addr,
                "port": port,
                "mitm_running": mitm_port.is_some(),
                "mitm_port": mitm_port,
                "pac_url": pac_url,
                "ca_cert_path": ca_cert_path,
                "preset": active_preset.as_str(),
                "pepper_hex": pepper_hex,
                "local_token": local_token,
                "audit_db_path": audit_db_path,
                "managed": managed.managed,
                "managed_org_name": managed.org_name,
                "managed_policy_version": managed.policy_version,
                "managed_mode": managed.mode,
                "locked_preset": managed.locked_preset,
                "blocked_ai_hosts": managed.blocked_ai_hosts,
                "remote_audit_active": managed.remote_audit_active,
            })
            .to_string()
        }
        Err(e) => {
            runtime.shutdown_timeout(Duration::from_millis(250));
            error_json(format!("Failed to start on-device shield: {}", e))
        }
    }
}

pub fn stop_shield_json() -> String {
    let taken = {
        let mut slot = shield_slot().lock().unwrap_or_else(|e| e.into_inner());
        slot.take()
    };

    let Some(mut running) = taken else {
        return json!({ "ok": true, "running": false }).to_string();
    };

    if let Some(tx) = running.shutdown_tx.take() {
        let _ = tx.send(());
    }

    running.runtime.block_on(async {
        if let Some(mitm) = running.mitm_handle.take() {
            mitm.shutdown().await;
        }
        if let Some(mut task) = running.server_task.take() {
            if tokio::time::timeout(Duration::from_secs(1), &mut task)
                .await
                .is_err()
            {
                task.abort();
                let _ = task.await;
            }
        }
        running.queue.shutdown().await;
        let _ = running.bridge_state.session_manager.flush_to_db().await;
        running.storage.shutdown().await;
    });

    drop(running.bridge_state);
    drop(running.storage);
    drop(running.queue);
    drop(running.dynamic_shield);
    running.runtime.shutdown_timeout(Duration::from_millis(500));

    json!({ "ok": true, "running": false }).to_string()
}

pub fn shield_status_json() -> String {
    let Some(handle) = active_handle() else {
        return json!({
            "ok": true,
            "running": false,
            "version": env!("CARGO_PKG_VERSION"),
            "ocr_capabilities": iw_worker::ocr_capabilities(),
            "managed": false,
            "managed_org_name": null,
            "managed_policy_version": null,
            "managed_mode": "unmanaged",
            "locked_preset": null,
            "blocked_ai_hosts": [],
            "remote_audit_active": false,
        })
        .to_string();
    };

    let managed = current_managed_state(&handle.mgmt);
    json!({
        "ok": true,
        "running": true,
        "version": env!("CARGO_PKG_VERSION"),
        "listen_addr": handle.listen_addr,
        "port": handle.port,
        "mitm_running": handle.mitm_port.is_some(),
        "mitm_port": handle.mitm_port,
        "pac_url": handle.pac_url,
        "ca_cert_path": handle.ca_cert_path,
        "preset": current_preset(&handle.mgmt).as_str(),
        "uptime_seconds": handle.bridge_state.metrics.uptime_seconds(),
        "prompts_scanned": handle.bridge_state.metrics.prompts_scanned.load(Ordering::Relaxed),
        "pii_entities_redacted": handle.bridge_state.metrics.pii_entities_redacted.load(Ordering::Relaxed),
        "injections_blocked": handle.bridge_state.metrics.injections_blocked.load(Ordering::Relaxed),
        "recent_events": handle.bridge_state.metrics.recent_events(),
        "ocr_capabilities": iw_worker::ocr_capabilities(),
        "audit_db_path": handle.audit_db_path,
        "ai_enabled": handle.ai_enabled,
        "local_token": handle.local_token,
        "managed": managed.managed,
        "managed_org_name": managed.org_name,
        "managed_policy_version": managed.policy_version,
        "managed_mode": managed.mode,
        "locked_preset": managed.locked_preset,
        "blocked_ai_hosts": managed.blocked_ai_hosts,
        "remote_audit_active": managed.remote_audit_active,
    })
    .to_string()
}

pub fn scrub_text_json(text: &str, session_id: &str) -> String {
    let Some(handle) = active_handle() else {
        return json!({
            "ok": false,
            "running": false,
            "error": "Shield is paused",
        })
        .to_string();
    };

    let owner = if session_id.trim().is_empty() {
        "local_device".to_string()
    } else {
        session_id.trim().to_string()
    };

    let res = handle.runtime_handle.block_on(async {
        let session = handle
            .bridge_state
            .session_manager
            .get_session(&owner)
            .await?;
        let report = handle
            .bridge_state
            .shield
            .sanitize_prompt_opts(text, Some(&session), true)
            .await?;
        handle
            .bridge_state
            .storage
            .log_audit_event(&report, text, &owner)
            .await?;
        if report.is_blocked {
            handle
                .bridge_state
                .metrics
                .injections_blocked
                .fetch_add(1, Ordering::Relaxed);
        }
        if !report.token_map.is_empty() {
            handle
                .bridge_state
                .metrics
                .pii_entities_redacted
                .fetch_add(report.token_map.len() as u64, Ordering::Relaxed);
        }
        handle
            .bridge_state
            .metrics
            .record_redaction_event("on_device_ffi", &report);
        let _ = handle
            .bridge_state
            .session_manager
            .save_session(&owner, &session)
            .await;
        Ok::<_, SovereignError>(report)
    });

    match res {
        Ok(report) => json!({
            "ok": true,
            "sanitized_text": report.sanitized_text,
            "is_blocked": report.is_blocked,
            "redaction_count": report.redactions.len(),
            "redactions": report.redactions,
            "token_map": report.token_map,
        })
        .to_string(),
        Err(e) => error_json(e.to_string()),
    }
}

pub fn restore_text_json(text: &str, session_id: &str) -> String {
    let Some(handle) = active_handle() else {
        return json!({
            "ok": false,
            "running": false,
            "error": "Shield is paused",
        })
        .to_string();
    };

    let owner = if session_id.trim().is_empty() {
        "local_device".to_string()
    } else {
        session_id.trim().to_string()
    };

    // Synchronous hot-cache fast path avoids Tokio block_on when session is resident.
    let res = if let Some(session_ref) = handle.bridge_state.session_manager.sessions.get(&owner) {
        session_ref.touch();
        let token_map: TokenMap = session_ref
            .token_to_pii
            .iter()
            .map(|entry| (entry.key().clone(), entry.value().clone()))
            .collect();
        drop(session_ref);
        handle.bridge_state.shield.restore_prompt(text, &token_map)
    } else {
        handle.runtime_handle.block_on(async {
            let session = handle
                .bridge_state
                .session_manager
                .get_session(&owner)
                .await?;
            let token_map: TokenMap = session
                .token_to_pii
                .iter()
                .map(|entry| (entry.key().clone(), entry.value().clone()))
                .collect();
            handle.bridge_state.shield.restore_prompt(text, &token_map)
        })
    };

    match res {
        Ok(restored_text) => json!({
            "ok": true,
            "restored_text": restored_text,
        })
        .to_string(),
        Err(e) => error_json(e.to_string()),
    }
}

pub fn set_preset_json(preset_id: &str) -> String {
    let Some(handle) = active_handle() else {
        return json!({
            "ok": false,
            "running": false,
            "error": "Shield is paused",
        })
        .to_string();
    };

    let Some(preset) = PresetId::from_id(preset_id) else {
        return error_json(format!("Unknown preset '{}'", preset_id));
    };

    if let Ok(managed) = handle.mgmt.managed_state.read() {
        if managed.managed {
            if let Some(ref locked) = managed.locked_preset {
                if locked != preset.as_str() {
                    return error_json("Preset is locked by organization policy");
                }
            }
        }
    }

    if let Some(ref switcher) = handle.mgmt.preset_switcher {
        if let Err(e) = switcher(preset) {
            return error_json(e.to_string());
        }
    }
    if let Ok(mut guard) = handle.mgmt.active_preset.write() {
        *guard = preset;
    }

    json!({
        "ok": true,
        "preset": preset.as_str(),
        "name": preset.display_name(),
    })
    .to_string()
}

pub fn apply_managed_policy_json(policy_json: &str) -> String {
    let Some(handle) = active_handle() else {
        return json!({
            "ok": false,
            "running": false,
            "error": "Shield is paused",
        })
        .to_string();
    };

    let policy: ManagedPolicyPayload = match serde_json::from_str(policy_json) {
        Ok(p) => p,
        Err(e) => return error_json(format!("Invalid policy_json: {}", e)),
    };

    match apply_managed_policy_inner(
        &handle.dynamic_shield,
        &handle.mgmt,
        &handle.pepper,
        &handle.mitm_policy,
        &handle.remote_forwarder,
        &handle.base_custom_ai_hosts,
        handle.ai_enabled,
        policy,
    ) {
        Ok(v) => v.to_string(),
        Err(e) => error_json(e),
    }
}

pub fn clear_managed_policy_json() -> String {
    let Some(handle) = active_handle() else {
        return json!({
            "ok": false,
            "running": false,
            "error": "Shield is paused",
        })
        .to_string();
    };

    match clear_managed_policy_inner(
        &handle.dynamic_shield,
        &handle.mgmt,
        &handle.pepper,
        &handle.mitm_policy,
        &handle.remote_forwarder,
        &handle.base_custom_ai_hosts,
        handle.ai_enabled,
    ) {
        Ok(v) => v.to_string(),
        Err(e) => error_json(e),
    }
}

pub fn verify_audit_json() -> String {
    let Some(handle) = active_handle() else {
        return json!({
            "ok": false,
            "running": false,
            "error": "Shield is paused",
        })
        .to_string();
    };

    match iw_worker::bridge::verify_audit_database(
        &handle.audit_db_path,
        handle.pepper.expose_secret(),
    ) {
        Ok(report) => json!({
            "ok": true,
            "configured": report.configured,
            "chain_intact": report.chain_intact,
            "verified_count": report.verified_count,
            "archived_count": report.archived_count,
            "gdpr_redacted_count": report.gdpr_redacted_count,
            "failures": report.failures,
        })
        .to_string(),
        Err(e) => error_json(e.to_string()),
    }
}

fn into_c_string(s: String) -> *mut c_char {
    CString::new(s)
        .unwrap_or_else(|_| CString::new(r#"{"ok":false,"error":"interior nul byte"}"#).unwrap())
        .into_raw()
}

fn read_c_str<'a>(ptr: *const c_char) -> Result<&'a str, String> {
    if ptr.is_null() {
        return Err("null pointer".to_string());
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|e| format!("invalid UTF-8: {}", e))
}

fn safe_ffi_call<F: FnOnce() -> String + std::panic::UnwindSafe>(f: F) -> *mut c_char {
    let out = std::panic::catch_unwind(f)
        .unwrap_or_else(|_| error_json("internal panic inside ironwarden_ffi"));
    into_c_string(out)
}

#[no_mangle]
pub extern "C" fn iw_version() -> *mut c_char {
    safe_ffi_call(version_json)
}

#[no_mangle]
pub extern "C" fn iw_start_shield(config_json: *const c_char) -> *mut c_char {
    safe_ffi_call(|| match read_c_str(config_json) {
        Ok(s) => start_shield_json(s),
        Err(e) => error_json(e),
    })
}

#[no_mangle]
pub extern "C" fn iw_stop_shield() -> *mut c_char {
    safe_ffi_call(stop_shield_json)
}

#[no_mangle]
pub extern "C" fn iw_shield_status() -> *mut c_char {
    safe_ffi_call(shield_status_json)
}

#[no_mangle]
pub extern "C" fn iw_scrub_text(text: *const c_char, session_id: *const c_char) -> *mut c_char {
    safe_ffi_call(|| {
        let text_str = match read_c_str(text) {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let session_str = if session_id.is_null() {
            "local_device"
        } else {
            match read_c_str(session_id) {
                Ok(s) => s,
                Err(e) => return error_json(e),
            }
        };
        scrub_text_json(text_str, session_str)
    })
}

#[no_mangle]
pub extern "C" fn iw_restore_text(text: *const c_char, session_id: *const c_char) -> *mut c_char {
    safe_ffi_call(|| {
        let text_str = match read_c_str(text) {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let session_str = if session_id.is_null() {
            "local_device"
        } else {
            match read_c_str(session_id) {
                Ok(s) => s,
                Err(e) => return error_json(e),
            }
        };
        restore_text_json(text_str, session_str)
    })
}

#[no_mangle]
pub extern "C" fn iw_set_preset(preset_id: *const c_char) -> *mut c_char {
    safe_ffi_call(|| match read_c_str(preset_id) {
        Ok(s) => set_preset_json(s),
        Err(e) => error_json(e),
    })
}

#[no_mangle]
pub extern "C" fn iw_verify_audit() -> *mut c_char {
    safe_ffi_call(verify_audit_json)
}

#[no_mangle]
pub extern "C" fn iw_apply_managed_policy(policy_json: *const c_char) -> *mut c_char {
    safe_ffi_call(|| match read_c_str(policy_json) {
        Ok(s) => apply_managed_policy_json(s),
        Err(e) => error_json(e),
    })
}

#[no_mangle]
pub extern "C" fn iw_clear_managed_policy() -> *mut c_char {
    safe_ffi_call(clear_managed_policy_json)
}

/// Frees a string previously returned by any `iw_*` C-ABI function.
///
/// # Safety
/// `ptr` must be either null or a pointer returned by an `iw_*` function in this library,
/// and must not be freed more than once.
#[no_mangle]
pub unsafe extern "C" fn iw_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        let _ = CString::from_raw(ptr);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpStream;

    fn call_c_str(ptr: *mut c_char) -> String {
        assert!(!ptr.is_null());
        unsafe {
            let s = CStr::from_ptr(ptr).to_string_lossy().into_owned();
            iw_free_string(ptr);
            s
        }
    }

    #[test]
    fn hot_cache_restore_and_cache_busted_pac_work_end_to_end() {
        let unique = format!(
            "ironwarden_ffi_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        );
        let data_dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&data_dir).expect("create temp data_dir");

        let cfg = json!({
            "data_dir": data_dir.to_string_lossy(),
            "bind_port": 0,
            "enable_mitm_proxy": true,
            "mitm_port": 0,
            "ai_enabled": false,
        })
        .to_string();

        let start_out: serde_json::Value =
            serde_json::from_str(&start_shield_json(&cfg)).expect("start json");
        assert_eq!(start_out["ok"], true, "start failed: {}", start_out);

        let mitm_port = start_out["mitm_port"].as_u64().expect("mitm_port") as u16;
        let session_id = "hot_cache_test_session";
        let original = "Please email alice.smith@example.com about invoice 42.";

        let c_text = CString::new(original).expect("c_text");
        let c_session = CString::new(session_id).expect("c_session");
        let scrub_raw = call_c_str(iw_scrub_text(c_text.as_ptr(), c_session.as_ptr()));
        let scrub_out: serde_json::Value = serde_json::from_str(&scrub_raw).expect("scrub json");
        assert_eq!(scrub_out["ok"], true, "scrub failed: {}", scrub_out);
        let sanitized = scrub_out["sanitized_text"]
            .as_str()
            .expect("sanitized_text");
        assert!(
            !sanitized.contains("alice.smith@example.com"),
            "email should be redacted: {}",
            sanitized
        );

        // Ensure the session is resident in DashMap so restore hits the sync fast path.
        {
            let handle = active_handle().expect("active handle");
            assert!(handle
                .bridge_state
                .session_manager
                .sessions
                .contains_key(session_id));
        }

        let c_sanitized = CString::new(sanitized).expect("c_sanitized");
        let restore_raw = call_c_str(iw_restore_text(c_sanitized.as_ptr(), c_session.as_ptr()));
        let restore_out: serde_json::Value =
            serde_json::from_str(&restore_raw).expect("restore json");
        assert_eq!(restore_out["ok"], true, "restore failed: {}", restore_out);
        assert_eq!(
            restore_out["restored_text"]
                .as_str()
                .expect("restored_text"),
            original
        );

        // Verify live loopback MITM server serves cache-busted /proxy.pac and /ca.crt.
        for (req_path, must_contain) in [
            ("/proxy.pac?v=1767090000", "FindProxyForURL"),
            ("/ca.crt?v=1", "BEGIN CERTIFICATE"),
        ] {
            let mut stream =
                TcpStream::connect(("127.0.0.1", mitm_port)).expect("connect loopback mitm");
            let req = format!(
                "GET {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                req_path, mitm_port
            );
            stream.write_all(req.as_bytes()).expect("write request");
            let mut resp = String::new();
            stream.read_to_string(&mut resp).expect("read response");
            assert!(
                resp.starts_with("HTTP/1.1 200 OK\r\n"),
                "unexpected status for {}: {}",
                req_path,
                resp
            );
            assert!(
                resp.contains(must_contain),
                "missing '{}' in response for {}: {}",
                must_contain,
                req_path,
                resp
            );
            if req_path.starts_with("/proxy.pac") {
                assert!(resp.contains("Cache-Control: no-store, no-cache, must-revalidate\r\n"));
                assert!(resp.contains("Pragma: no-cache\r\n"));
                assert!(resp.contains("Expires: 0\r\n"));
            }
        }

        let stop_out: serde_json::Value =
            serde_json::from_str(&stop_shield_json()).expect("stop json");
        assert_eq!(stop_out["ok"], true, "stop failed: {}", stop_out);

        let _ = std::fs::remove_dir_all(&data_dir);
    }
}
