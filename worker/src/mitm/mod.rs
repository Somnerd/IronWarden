pub mod certs;
pub mod scrub_formats;

use crate::bridge::BridgeState;
use arc_swap::ArcSwap;
use certs::LocalCaAuthority;
use iw_core::{ScrubbingReport, SovereignError, TokenMap};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use scrub_formats::{
    is_blocked_ai_host, is_inspected_ai_host_with_custom, is_prompt_endpoint,
    normalize_custom_host, scrub_provider_request, StreamRestorer, INSPECTED_AI_HOSTS,
    INSPECTED_AI_SUFFIXES,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::{debug, info, warn};

const MAX_HEADER_BYTES: usize = 256 * 1024;
const MAX_INSPECT_BODY_BYTES: usize = 8 * 1024 * 1024;

/// Dynamically swappable host policy for the Selective AI MITM proxy.
#[derive(Debug, Clone, Default)]
pub struct MitmHostPolicy {
    pub custom_ai_hosts: Vec<String>,
    pub blocked_ai_hosts: Vec<String>,
}

impl MitmHostPolicy {
    pub fn new(custom_ai_hosts: Vec<String>, blocked_ai_hosts: Vec<String>) -> Self {
        let mut custom = Vec::new();
        for raw in custom_ai_hosts {
            if let Some(norm) = normalize_custom_host(&raw) {
                if !custom.contains(&norm) {
                    custom.push(norm);
                }
            }
        }
        let mut blocked = Vec::new();
        for raw in blocked_ai_hosts {
            if let Some(norm) = normalize_custom_host(&raw) {
                if !blocked.contains(&norm) {
                    blocked.push(norm);
                }
            }
        }
        Self {
            custom_ai_hosts: custom,
            blocked_ai_hosts: blocked,
        }
    }
}

pub type DynamicMitmPolicy = Arc<ArcSwap<MitmHostPolicy>>;

pub struct MitmProxyHandle {
    pub port: u16,
    pub pac_url: String,
    pub ca_cert_path: PathBuf,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl MitmProxyHandle {
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(mut task) = self.task.take() {
            if tokio::time::timeout(std::time::Duration::from_secs(1), &mut task)
                .await
                .is_err()
            {
                task.abort();
                let _ = task.await;
            }
        }
    }
}

/// Generates a Selective AI PAC file so ONLY allowlisted AI hosts traverse `127.0.0.1:<port>`.
/// Banking, video, OS updates, and all non-AI sites go `DIRECT`.
pub fn render_pac_script(port: u16) -> String {
    render_pac_script_with_custom(port, &[])
}

/// Generates a Selective AI PAC file including enterprise wildcard suffixes and validated custom AI domains.
pub fn render_pac_script_with_custom(port: u16, custom_hosts: &[String]) -> String {
    render_pac_script_with_policy(
        port,
        &MitmHostPolicy {
            custom_ai_hosts: custom_hosts.to_vec(),
            blocked_ai_hosts: Vec::new(),
        },
    )
}

/// Generates a Selective AI PAC file including custom AI domains and managed blocked shadow-AI domains.
pub fn render_pac_script_with_policy(port: u16, policy: &MitmHostPolicy) -> String {
    let mut exact_hosts: Vec<String> = INSPECTED_AI_HOSTS.iter().map(|s| s.to_string()).collect();
    let mut suffixes: Vec<String> = INSPECTED_AI_SUFFIXES
        .iter()
        .map(|s| s.to_string())
        .collect();

    for raw in &policy.custom_ai_hosts {
        let Some(norm) = normalize_custom_host(raw) else {
            continue;
        };
        if let Some(base) = norm.strip_prefix("*.") {
            if !exact_hosts.iter().any(|h| h == base) {
                exact_hosts.push(base.to_string());
            }
            let dot_suf = format!(".{}", base);
            if !suffixes.iter().any(|s| s == &dot_suf) {
                suffixes.push(dot_suf);
            }
        } else if !exact_hosts.iter().any(|h| h == &norm) {
            exact_hosts.push(norm);
        }
    }

    // Route blocked shadow-AI domains (and their subdomains) through loopback proxy so 403 enforcement runs.
    for raw in &policy.blocked_ai_hosts {
        let Some(norm) = normalize_custom_host(raw) else {
            continue;
        };
        let base = norm.strip_prefix("*.").unwrap_or(norm.as_str());
        if !exact_hosts.iter().any(|h| h == base) {
            exact_hosts.push(base.to_string());
        }
        let dot_suf = format!(".{}", base);
        if !suffixes.iter().any(|s| s == &dot_suf) {
            suffixes.push(dot_suf);
        }
    }

    let exact_conds: Vec<String> = exact_hosts
        .iter()
        .map(|h| format!("h === \"{h}\""))
        .collect();
    let suffix_conds: Vec<String> = suffixes
        .iter()
        .map(|s| {
            format!(
                "(h.length > {} && h.slice(-{}) === \"{}\")",
                s.len(),
                s.len(),
                s
            )
        })
        .collect();

    let mut all_conds = exact_conds;
    all_conds.extend(suffix_conds);
    all_conds.push(
        "(h.indexOf(\"bedrock-runtime.\") === 0 && h.slice(-14) === \".amazonaws.com\")"
            .to_string(),
    );

    format!(
        "function FindProxyForURL(url, host) {{\n  var h = (host || \"\").toLowerCase();\n  if ({}) {{\n    return \"PROXY 127.0.0.1:{}\";\n  }}\n  return \"DIRECT\";\n}}\n",
        all_conds.join(" || "),
        port
    )
}

fn build_upstream_tls_connector() -> Result<TlsConnector, SovereignError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| SovereignError::InternalError(format!("rustls client config error: {}", e)))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsConnector::from(Arc::new(cfg)))
}

/// Spawns IronWarden's loopback selective AI HTTPS CONNECT + PAC server on `127.0.0.1:<port>`.
pub async fn spawn_selective_mitm_proxy(
    bridge_state: Arc<BridgeState>,
    certs_dir: &Path,
    preferred_port: u16,
    fallback_ephemeral: bool,
) -> Result<MitmProxyHandle, SovereignError> {
    spawn_selective_mitm_proxy_with_custom_hosts(
        bridge_state,
        certs_dir,
        preferred_port,
        fallback_ephemeral,
        Vec::new(),
    )
    .await
}

/// Spawns IronWarden's loopback selective AI proxy with optional user-configured custom AI domains.
pub async fn spawn_selective_mitm_proxy_with_custom_hosts(
    bridge_state: Arc<BridgeState>,
    certs_dir: &Path,
    preferred_port: u16,
    fallback_ephemeral: bool,
    custom_ai_hosts: Vec<String>,
) -> Result<MitmProxyHandle, SovereignError> {
    let policy = Arc::new(ArcSwap::from_pointee(MitmHostPolicy::new(
        custom_ai_hosts,
        Vec::new(),
    )));
    spawn_selective_mitm_proxy_with_policy(
        bridge_state,
        certs_dir,
        preferred_port,
        fallback_ephemeral,
        policy,
    )
    .await
}

/// Spawns IronWarden's loopback selective AI proxy with a dynamically swappable host policy.
pub async fn spawn_selective_mitm_proxy_with_policy(
    bridge_state: Arc<BridgeState>,
    certs_dir: &Path,
    preferred_port: u16,
    fallback_ephemeral: bool,
    policy: DynamicMitmPolicy,
) -> Result<MitmProxyHandle, SovereignError> {
    let ca = Arc::new(LocalCaAuthority::load_or_create(certs_dir)?);
    let upstream_tls = build_upstream_tls_connector()?;

    let primary_addr = format!("127.0.0.1:{}", preferred_port);
    let listener = match TcpListener::bind(&primary_addr).await {
        Ok(l) => l,
        Err(primary_err) => {
            if fallback_ephemeral && preferred_port != 0 {
                TcpListener::bind("127.0.0.1:0").await.map_err(|e| {
                    SovereignError::InternalError(format!(
                        "Failed to bind MITM proxy ({}) and ephemeral fallback ({})",
                        primary_err, e
                    ))
                })?
            } else {
                return Err(SovereignError::InternalError(format!(
                    "Failed to bind MITM proxy {}: {}",
                    primary_addr, primary_err
                )));
            }
        }
    };

    let bound_port = listener
        .local_addr()
        .map_err(|e| SovereignError::InternalError(format!("MITM local_addr error: {}", e)))?
        .port();
    let pac_url = format!("http://127.0.0.1:{}/proxy.pac", bound_port);
    let ca_cert_path = ca.ca_cert_path().to_path_buf();
    let trace_log_path = certs_dir
        .parent()
        .unwrap_or(certs_dir)
        .join("mitm_trace.log");
    let shared_tokens = Arc::new(std::sync::RwLock::new(TokenMap::new()));
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    info!(
        port = bound_port,
        pac_url = %pac_url,
        ca_cert = %ca_cert_path.display(),
        "IronWarden Selective AI HTTPS Proxy listening on loopback"
    );

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    break;
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, peer)) => {
                            if !peer.ip().is_loopback() {
                                continue;
                            }
                            let ca_c = Arc::clone(&ca);
                            let state_c = Arc::clone(&bridge_state);
                            let tls_c = upstream_tls.clone();
                            let trace_c = trace_log_path.clone();
                            let tokens_c = Arc::clone(&shared_tokens);
                            let policy_c = Arc::clone(&policy);
                            tokio::spawn(async move {
                                if let Err(e) = handle_client(
                                    stream, bound_port, ca_c, state_c, tls_c, trace_c, tokens_c,
                                    policy_c,
                                )
                                .await
                                {
                                    debug!("MITM proxy connection closed: {}", e);
                                }
                            });
                        }
                        Err(e) => {
                            warn!("MITM accept error: {}", e);
                            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                        }
                    }
                }
            }
        }
    });

    Ok(MitmProxyHandle {
        port: bound_port,
        pac_url,
        ca_cert_path,
        shutdown_tx: Some(shutdown_tx),
        task: Some(task),
    })
}

fn build_managed_block_response(host: &str) -> String {
    let body = serde_json::json!({
        "error": "Blocked by IronWarden Managed Organization Policy",
        "host": host,
    })
    .to_string();
    format!(
        "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    )
}

fn record_managed_block(bridge: &BridgeState, host: &str) {
    bridge
        .metrics
        .injections_blocked
        .fetch_add(1, Ordering::Relaxed);
    let blocked_report = ScrubbingReport {
        sanitized_text: String::new(),
        is_blocked: true,
        redactions: Vec::new(),
        token_map: TokenMap::new(),
        potential_misses: Vec::new(),
        execution_time_ms: 0,
    };
    bridge
        .metrics
        .record_redaction_event(&format!("managed_policy_block:{}", host), &blocked_report);
}

#[allow(clippy::too_many_arguments)]
async fn handle_client(
    stream: TcpStream,
    bound_port: u16,
    ca: Arc<LocalCaAuthority>,
    bridge: Arc<BridgeState>,
    upstream_tls: TlsConnector,
    trace_log_path: PathBuf,
    shared_tokens: Arc<std::sync::RwLock<TokenMap>>,
    policy: DynamicMitmPolicy,
) -> Result<(), String> {
    let mut reader = BufReader::new(stream);
    let head_bytes = read_http_head(&mut reader).await?;
    if head_bytes.is_empty() {
        return Ok(());
    }

    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut req = httparse::Request::new(&mut headers);
    let status = req
        .parse(&head_bytes)
        .map_err(|e| format!("Invalid proxy request: {}", e))?;
    if !status.is_complete() {
        return Err("Incomplete proxy request headers".into());
    }

    let method = req.method.unwrap_or("");
    let path = req.path.unwrap_or("");

    // 1. PAC file & local Root CA download endpoints on loopback
    if let Some(resp) = build_local_http_response(method, path, bound_port, &ca, &policy) {
        let mut s = reader.into_inner();
        s.write_all(resp.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        return Ok(());
    }

    // 2. HTTPS CONNECT tunnel
    if !method.eq_ignore_ascii_case("CONNECT") {
        let mut s = reader.into_inner();
        let _ = s
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        return Ok(());
    }

    let (host, port) = parse_authority(path)?;
    let mut client_tcp = reader.into_inner();
    let active_policy = policy.load();

    // Managed shadow-AI blocklist enforcement: refuse tunnel before any upstream connection.
    if is_blocked_ai_host(&host, &active_policy.blocked_ai_hosts) {
        record_managed_block(bridge.as_ref(), &host);
        let resp = build_managed_block_response(&host);
        client_tcp
            .write_all(resp.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        return Ok(());
    }

    // Non-AI hosts or non-443 ports: zero-touch raw TCP tunnel (never MITM non-AI traffic!).
    if port != 443 || !is_inspected_ai_host_with_custom(&host, &active_policy.custom_ai_hosts) {
        let mut upstream = TcpStream::connect((host.as_str(), port))
            .await
            .map_err(|e| format!("Upstream TCP connect failed for {}:{}: {}", host, port, e))?;
        client_tcp
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|e| e.to_string())?;
        let _ = tokio::io::copy_bidirectional(&mut client_tcp, &mut upstream).await;
        return Ok(());
    }

    // Inspected AI host: establish upstream TLS + local leaf-cert TLS termination.
    let server_cfg = ca
        .server_config_for_host(&host)
        .map_err(|e| e.to_string())?;
    let upstream_tcp = TcpStream::connect((host.as_str(), port))
        .await
        .map_err(|e| format!("Upstream connect failed for {}:{}: {}", host, port, e))?;
    let server_name =
        ServerName::try_from(host.clone()).map_err(|e| format!("Invalid SNI '{}': {}", host, e))?;
    let upstream_tls_stream = upstream_tls
        .connect(server_name, upstream_tcp)
        .await
        .map_err(|e| format!("Upstream TLS handshake failed for {}: {}", host, e))?;

    client_tcp
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .map_err(|e| e.to_string())?;

    let acceptor = TlsAcceptor::from(server_cfg);
    let client_tls_stream = acceptor
        .accept(client_tcp)
        .await
        .map_err(|e| format!("Client TLS handshake failed for {}: {}", host, e))?;

    relay_inspected_http1(
        client_tls_stream,
        upstream_tls_stream,
        &host,
        bridge,
        &trace_log_path,
        shared_tokens,
        policy,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
fn append_mitm_trace(
    trace_log_path: &Path,
    host: &str,
    method: &str,
    path: &str,
    content_type: &str,
    content_encoding: Option<&str>,
    body_len: usize,
    inspected: bool,
    modified: bool,
    redactions: usize,
) {
    let path_clean = path.split('?').next().unwrap_or(path);
    let line = format!(
        "{} host={} method={} path={} ct={} ce={} len={} inspected={} modified={} redactions={}\n",
        chrono::Utc::now().to_rfc3339(),
        host,
        method,
        path_clean,
        content_type.split(';').next().unwrap_or(""),
        content_encoding.unwrap_or("none"),
        body_len,
        inspected,
        modified,
        redactions,
    );
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(trace_log_path)
    {
        use std::io::Write;
        let _ = f.write_all(line.as_bytes());
    }
}

async fn relay_inspected_http1<C, U>(
    client: C,
    upstream: U,
    host: &str,
    bridge: Arc<BridgeState>,
    trace_log_path: &Path,
    shared_tokens: Arc<std::sync::RwLock<TokenMap>>,
    policy: DynamicMitmPolicy,
) -> Result<(), String>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let mut client_reader = BufReader::new(client);
    let mut upstream_reader = BufReader::new(upstream);

    loop {
        let req_head = read_http_head(&mut client_reader).await?;
        if req_head.is_empty() {
            break;
        }

        // Re-check dynamic managed blocklist on keep-alive tunnels.
        if is_blocked_ai_host(host, &policy.load().blocked_ai_hosts) {
            record_managed_block(bridge.as_ref(), host);
            let resp = build_managed_block_response(host);
            let _ = client_reader.get_mut().write_all(resp.as_bytes()).await;
            let _ = client_reader.get_mut().flush().await;
            break;
        }

        let mut hdr_buf = [httparse::EMPTY_HEADER; 128];
        let mut parsed_req = httparse::Request::new(&mut hdr_buf);
        let status = parsed_req
            .parse(&req_head)
            .map_err(|e| format!("HTTP/1.1 parse error: {}", e))?;
        if !status.is_complete() {
            return Err("Incomplete HTTP/1.1 request head".into());
        }

        let method = parsed_req.method.unwrap_or("").to_string();
        let path = parsed_req.path.unwrap_or("").to_string();
        let req_headers: Vec<(String, String)> = parsed_req
            .headers
            .iter()
            .map(|h| {
                (
                    h.name.to_string(),
                    String::from_utf8_lossy(h.value).trim().to_string(),
                )
            })
            .collect();

        let is_chunked = header_has_chunked(&req_headers);
        let content_length = header_content_length(&req_headers);
        let content_type = header_value(&req_headers, "content-type").unwrap_or("");
        let content_encoding = header_value(&req_headers, "content-encoding");
        let inspect_prompt = is_prompt_endpoint(host, &method, &path);

        let body_bytes = if is_chunked {
            read_chunked_body(&mut client_reader, MAX_INSPECT_BODY_BYTES).await?
        } else if content_length > 0 {
            if content_length > MAX_INSPECT_BODY_BYTES {
                return Err("Request body exceeds MITM inspection cap".into());
            }
            let mut buf = vec![0u8; content_length];
            client_reader
                .read_exact(&mut buf)
                .await
                .map_err(|e| e.to_string())?;
            buf
        } else {
            Vec::new()
        };

        let mut out_body = body_bytes;
        let mut strip_req_content_encoding = false;
        let mut req_modified = false;
        let mut redaction_count_log = 0usize;

        if inspect_prompt && !out_body.is_empty() {
            match scrub_provider_request(
                bridge.shield.as_ref(),
                host,
                &path,
                content_type,
                content_encoding,
                &out_body,
            )
            .await
            {
                Ok(res) => {
                    bridge
                        .metrics
                        .prompts_scanned
                        .fetch_add(1, Ordering::Relaxed);
                    if res.modified {
                        out_body = res.body;
                        strip_req_content_encoding = res.content_encoding_removed;
                        req_modified = true;
                        redaction_count_log = res.redactions.len();

                        let redaction_count = res.redactions.len() as u64;
                        bridge
                            .metrics
                            .pii_entities_redacted
                            .fetch_add(redaction_count, Ordering::Relaxed);
                        if let Ok(mut guard) = shared_tokens.write() {
                            for (k, v) in &res.token_map {
                                guard.insert(k.clone(), v.clone());
                            }
                        }
                        let synth_report = ScrubbingReport {
                            sanitized_text: String::new(),
                            is_blocked: res.is_blocked,
                            redactions: res.redactions,
                            token_map: res.token_map,
                            potential_misses: Vec::new(),
                            execution_time_ms: 0,
                        };
                        bridge
                            .metrics
                            .record_redaction_event(&format!("mitm_proxy:{}", host), &synth_report);
                        let path_clean = path.split('?').next().unwrap_or(&path);
                        if let Err(e) = bridge
                            .storage
                            .log_audit_event(
                                &synth_report,
                                &format!(
                                    "[MITM_SCRUB host={} path={} count={}]",
                                    host, path_clean, redaction_count_log
                                ),
                                "local_device",
                            )
                            .await
                        {
                            warn!("Failed to record MITM audit event for {}: {}", host, e);
                        }
                    }
                }
                Err(e) => {
                    warn!("MITM prompt scrub failed for {}: {}", host, e);
                }
            }
        }

        if method.eq_ignore_ascii_case("POST") {
            append_mitm_trace(
                trace_log_path,
                host,
                &method,
                &path,
                content_type,
                content_encoding,
                out_body.len(),
                inspect_prompt,
                req_modified,
                redaction_count_log,
            );
        }

        // Write HTTP/1.1 request upstream
        let mut out_req_head = format!("{} {} HTTP/1.1\r\n", method, path);
        let mut has_cl = false;
        let mut has_accept_encoding = false;
        for (name, val) in &req_headers {
            if name.eq_ignore_ascii_case("transfer-encoding") && (req_modified || is_chunked) {
                continue;
            }
            if name.eq_ignore_ascii_case("content-length") {
                has_cl = true;
                out_req_head.push_str(&format!("Content-Length: {}\r\n", out_body.len()));
                continue;
            }
            if strip_req_content_encoding && name.eq_ignore_ascii_case("content-encoding") {
                continue;
            }
            // Force uncompressed response on prompt endpoints so SSE/JSON restores live with 0 buffering lag.
            if inspect_prompt && name.eq_ignore_ascii_case("accept-encoding") {
                has_accept_encoding = true;
                out_req_head.push_str("Accept-Encoding: identity\r\n");
                continue;
            }
            out_req_head.push_str(&format!("{}: {}\r\n", name, val));
        }
        if !has_cl && (!out_body.is_empty() || method.eq_ignore_ascii_case("POST")) {
            out_req_head.push_str(&format!("Content-Length: {}\r\n", out_body.len()));
        }
        if inspect_prompt && !has_accept_encoding {
            out_req_head.push_str("Accept-Encoding: identity\r\n");
        }
        out_req_head.push_str("\r\n");

        upstream_reader
            .get_mut()
            .write_all(out_req_head.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        if !out_body.is_empty() {
            upstream_reader
                .get_mut()
                .write_all(&out_body)
                .await
                .map_err(|e| e.to_string())?;
        }
        upstream_reader
            .get_mut()
            .flush()
            .await
            .map_err(|e| e.to_string())?;

        // Read upstream HTTP/1.1 response head & stream response back to client (restoring tokens if active).
        // Skip response body rewriting on WebChannel hosts (length-prefixed frames) so framing stays exact.
        let active_tokens =
            if inspect_prompt && !host.eq_ignore_ascii_case("geminiweb-pa.clients6.google.com") {
                shared_tokens
                    .read()
                    .ok()
                    .filter(|g| !g.is_empty())
                    .map(|g| g.clone())
            } else {
                None
            };
        let keep_alive = forward_http1_response(
            &mut upstream_reader,
            client_reader.get_mut(),
            &method,
            active_tokens,
        )
        .await?;

        if !keep_alive {
            break;
        }
    }

    Ok(())
}

async fn forward_http1_response<U, C>(
    upstream: &mut BufReader<U>,
    client: &mut C,
    req_method: &str,
    restore_tokens: Option<TokenMap>,
) -> Result<bool, String>
where
    U: AsyncRead + Unpin,
    C: AsyncWrite + Unpin,
{
    let resp_head = read_http_head(upstream).await?;
    if resp_head.is_empty() {
        return Ok(false);
    }

    let mut hdr_buf = [httparse::EMPTY_HEADER; 128];
    let mut parsed_resp = httparse::Response::new(&mut hdr_buf);
    let status = parsed_resp
        .parse(&resp_head)
        .map_err(|e| format!("Upstream HTTP response parse error: {}", e))?;
    if !status.is_complete() {
        return Err("Incomplete upstream HTTP response head".into());
    }

    let code = parsed_resp.code.unwrap_or(200);
    let reason = parsed_resp.reason.unwrap_or("OK");
    let resp_headers: Vec<(String, String)> = parsed_resp
        .headers
        .iter()
        .map(|h| {
            (
                h.name.to_string(),
                String::from_utf8_lossy(h.value).trim().to_string(),
            )
        })
        .collect();

    let is_chunked = header_has_chunked(&resp_headers);
    let content_length = header_content_length(&resp_headers);
    let has_content_length = header_value(&resp_headers, "content-length").is_some();
    let content_encoding = header_value(&resp_headers, "content-encoding")
        .unwrap_or("")
        .to_ascii_lowercase();
    let content_type = header_value(&resp_headers, "content-type")
        .unwrap_or("")
        .to_ascii_lowercase();
    let conn_close = header_value(&resp_headers, "connection")
        .map(|v| v.to_ascii_lowercase().contains("close"))
        .unwrap_or(false);

    let no_body = req_method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&code)
        || code == 204
        || code == 304;

    // Strip Alt-Svc so browsers do not silently upgrade inspected AI hosts to HTTP/3 (QUIC)
    // and bypass the local loopback proxy on subsequent turns.
    let filtered_resp_head = strip_alt_svc_header(code, reason, &resp_headers);

    if no_body {
        client
            .write_all(&filtered_resp_head)
            .await
            .map_err(|e| e.to_string())?;
        client.flush().await.map_err(|e| e.to_string())?;
        return Ok(!conn_close);
    }

    let is_text_like = content_type.contains("event-stream")
        || content_type.contains("json")
        || content_type.contains("text/")
        || content_type.contains("javascript");
    let can_stream_restore = restore_tokens.as_ref().is_some_and(|t| !t.is_empty())
        && is_text_like
        && (content_encoding.is_empty() || content_encoding == "identity");

    // Chunked streaming response (SSE / streamed chat): restore token-by-token live!
    if is_chunked {
        client
            .write_all(&filtered_resp_head)
            .await
            .map_err(|e| e.to_string())?;
        let mut restorer =
            can_stream_restore.then(|| StreamRestorer::new(restore_tokens.unwrap_or_default()));

        loop {
            let mut size_line = String::new();
            let n = upstream
                .read_line(&mut size_line)
                .await
                .map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            let hex_part = size_line.split(';').next().unwrap_or("").trim();
            let chunk_size = usize::from_str_radix(hex_part, 16)
                .map_err(|_| format!("Invalid chunk size line '{}'", size_line.trim()))?;

            if chunk_size == 0 {
                if let Some(ref mut r) = restorer {
                    let tail = r.finish();
                    if !tail.is_empty() {
                        write_http_chunk(client, tail.as_bytes()).await?;
                    }
                }
                // Consume trailing headers/CRLF
                loop {
                    let mut trailer = String::new();
                    let tn = upstream
                        .read_line(&mut trailer)
                        .await
                        .map_err(|e| e.to_string())?;
                    if tn == 0 || trailer == "\r\n" || trailer == "\n" {
                        break;
                    }
                }
                client
                    .write_all(b"0\r\n\r\n")
                    .await
                    .map_err(|e| e.to_string())?;
                client.flush().await.map_err(|e| e.to_string())?;
                break;
            }

            let mut chunk_data = vec![0u8; chunk_size];
            upstream
                .read_exact(&mut chunk_data)
                .await
                .map_err(|e| e.to_string())?;
            let mut crlf = [0u8; 2];
            upstream
                .read_exact(&mut crlf)
                .await
                .map_err(|e| e.to_string())?;

            if let Some(ref mut r) = restorer {
                let text = String::from_utf8_lossy(&chunk_data);
                let restored = r.push_chunk(&text);
                if !restored.is_empty() {
                    write_http_chunk(client, restored.as_bytes()).await?;
                }
            } else {
                write_http_chunk(client, &chunk_data).await?;
            }
            client.flush().await.map_err(|e| e.to_string())?;
        }
        return Ok(!conn_close);
    }

    // Content-Length response
    if has_content_length {
        if can_stream_restore && content_length <= MAX_INSPECT_BODY_BYTES {
            let mut body = vec![0u8; content_length];
            if content_length > 0 {
                upstream
                    .read_exact(&mut body)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            let mut restorer = StreamRestorer::new(restore_tokens.unwrap_or_default());
            let mut restored = restorer.push_chunk(&String::from_utf8_lossy(&body));
            restored.push_str(&restorer.finish());
            let out_bytes = restored.into_bytes();

            let mut new_head = format!("HTTP/1.1 {} {}\r\n", code, reason);
            for (name, val) in &resp_headers {
                if name.eq_ignore_ascii_case("alt-svc") {
                    continue;
                }
                if name.eq_ignore_ascii_case("content-length") {
                    new_head.push_str(&format!("Content-Length: {}\r\n", out_bytes.len()));
                } else {
                    new_head.push_str(&format!("{}: {}\r\n", name, val));
                }
            }
            new_head.push_str("\r\n");
            client
                .write_all(new_head.as_bytes())
                .await
                .map_err(|e| e.to_string())?;
            if !out_bytes.is_empty() {
                client
                    .write_all(&out_bytes)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            client.flush().await.map_err(|e| e.to_string())?;
            return Ok(!conn_close);
        }

        client
            .write_all(&filtered_resp_head)
            .await
            .map_err(|e| e.to_string())?;
        let mut remaining = content_length;
        let mut buf = [0u8; 16384];
        while remaining > 0 {
            let to_read = remaining.min(buf.len());
            let n = upstream
                .read(&mut buf[..to_read])
                .await
                .map_err(|e| e.to_string())?;
            if n == 0 {
                return Ok(false);
            }
            client
                .write_all(&buf[..n])
                .await
                .map_err(|e| e.to_string())?;
            remaining -= n;
        }
        client.flush().await.map_err(|e| e.to_string())?;
        return Ok(!conn_close);
    }

    // Close-delimited fallback
    client
        .write_all(&filtered_resp_head)
        .await
        .map_err(|e| e.to_string())?;
    let mut buf = [0u8; 16384];
    loop {
        let n = upstream.read(&mut buf).await.map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        client
            .write_all(&buf[..n])
            .await
            .map_err(|e| e.to_string())?;
    }
    client.flush().await.map_err(|e| e.to_string())?;
    Ok(false)
}

async fn write_http_chunk<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
) -> Result<(), String> {
    let header = format!("{:x}\r\n", data.len());
    writer
        .write_all(header.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    writer.write_all(data).await.map_err(|e| e.to_string())?;
    writer.write_all(b"\r\n").await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn read_http_head<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let mut line = Vec::new();
        let n = reader
            .read_until(b'\n', &mut line)
            .await
            .map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&line);
        if out.len() > MAX_HEADER_BYTES {
            return Err("HTTP header exceeded limit".into());
        }
        if line == b"\r\n" || line == b"\n" {
            break;
        }
    }
    Ok(out)
}

async fn read_chunked_body<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        let n = reader
            .read_line(&mut size_line)
            .await
            .map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| format!("Invalid request chunk size '{}'", size_line.trim()))?;
        if size == 0 {
            let mut trailer = String::new();
            let _ = reader.read_line(&mut trailer).await;
            break;
        }
        if out.len() + size > max_bytes {
            return Err("Chunked request body exceeds inspection cap".into());
        }
        let mut chunk = vec![0u8; size];
        reader
            .read_exact(&mut chunk)
            .await
            .map_err(|e| e.to_string())?;
        out.extend_from_slice(&chunk);
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(out)
}

fn parse_authority(authority: &str) -> Result<(String, u16), String> {
    let trimmed = authority.trim();
    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        let port = port_str
            .parse::<u16>()
            .map_err(|_| format!("Invalid CONNECT port in '{}'", trimmed))?;
        Ok((host.trim_matches(&['[', ']'][..]).to_string(), port))
    } else {
        Ok((trimmed.to_string(), 443))
    }
}

fn header_value<'a>(headers: &'a [(String, String)], target: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(target))
        .map(|(_, v)| v.as_str())
}

fn header_has_chunked(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    })
}

fn strip_alt_svc_header(code: u16, reason: &str, headers: &[(String, String)]) -> Vec<u8> {
    let mut head = format!("HTTP/1.1 {} {}\r\n", code, reason);
    for (name, val) in headers {
        if name.eq_ignore_ascii_case("alt-svc") {
            continue;
        }
        head.push_str(&format!("{}: {}\r\n", name, val));
    }
    head.push_str("\r\n");
    head.into_bytes()
}

fn header_content_length(headers: &[(String, String)]) -> usize {
    header_value(headers, "content-length")
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0)
}
fn build_local_http_response(
    method: &str,
    path: &str,
    bound_port: u16,
    ca: &LocalCaAuthority,
    policy: &DynamicMitmPolicy,
) -> Option<String> {
    if !method.eq_ignore_ascii_case("GET") {
        return None;
    }
    let route_path = path.split('?').next().unwrap_or(path);
    if route_path == "/proxy.pac" {
        let active_policy = policy.load();
        let pac = render_pac_script_with_policy(bound_port, &active_policy);
        return Some(format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nCache-Control: no-store, no-cache, must-revalidate\r\nPragma: no-cache\r\nExpires: 0\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            pac.len(),
            pac
        ));
    }
    if route_path == "/ca.crt" {
        let pem = ca.ca_cert_pem();
        return Some(format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-x509-ca-cert\r\nContent-Disposition: attachment; filename=\"ironwarden-local-ca.crt\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            pem.len(),
            pem
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pac_and_ca_endpoints_accept_cache_busted_queries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ca = LocalCaAuthority::load_or_create(dir.path()).expect("local ca");
        let policy: DynamicMitmPolicy = Arc::new(ArcSwap::from_pointee(MitmHostPolicy::default()));

        let pac_resp =
            build_local_http_response("GET", "/proxy.pac?v=1767090000", 8899, &ca, &policy)
                .expect("cache-busted /proxy.pac must match");
        assert!(pac_resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(pac_resp.contains("Cache-Control: no-store, no-cache, must-revalidate\r\n"));
        assert!(pac_resp.contains("Pragma: no-cache\r\n"));
        assert!(pac_resp.contains("Expires: 0\r\n"));
        assert!(pac_resp.contains("FindProxyForURL"));
        assert!(pac_resp.contains("PROXY 127.0.0.1:8899"));

        let pac_plain = build_local_http_response("GET", "/proxy.pac", 8899, &ca, &policy)
            .expect("plain /proxy.pac must match");
        assert!(pac_plain.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(pac_plain.contains("no-store"));

        let ca_resp = build_local_http_response("GET", "/ca.crt?v=1", 8899, &ca, &policy)
            .expect("cache-busted /ca.crt must match");
        assert!(ca_resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(ca_resp.contains("BEGIN CERTIFICATE"));

        assert!(build_local_http_response("GET", "/proxy.pac.bak", 8899, &ca, &policy).is_none());
        assert!(
            build_local_http_response("POST", "/proxy.pac?v=1767090000", 8899, &ca, &policy)
                .is_none()
        );
    }
}
