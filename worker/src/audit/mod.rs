pub mod forwarder;
pub mod storage;

pub use forwarder::*;

use chrono::{Duration, Utc};
use hkdf::Hkdf;
use hmac::Hmac;
use iw_core::{AadCipher, Redaction, ScrubbingReport, SovereignError};
use iw_core::{KDF_SALT_ENCRYPTION, KDF_SALT_GENESIS, KDF_SALT_INTEGRITY};
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::{Connection, ErrorCode};
use secrecy::{ExposeSecret, SecretVec};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::sync::mpsc;
use tracing::{error, info, warn};
use zeroize::Zeroize;

#[doc(hidden)]
pub type HmacSha256 = Hmac<Sha256>;

pub enum AuditMessage {
    LogReport(
        ScrubbingReport,
        String,
        String,
        tokio::sync::oneshot::Sender<Result<(), SovereignError>>,
    ), // report, raw_input, username, ack
    PurgeUser(
        String,
        tokio::sync::oneshot::Sender<Result<(), SovereignError>>,
    ),
    Purge,
    Shutdown(tokio::sync::oneshot::Sender<()>),
    SiemAck(i64),
}

#[derive(Clone)]
pub struct AsyncAuditor {
    sender: mpsc::Sender<AuditMessage>,
    is_healthy: Arc<std::sync::atomic::AtomicBool>,
    db_path: String,
    read_pool: Option<r2d2::Pool<SqliteConnectionManager>>,
}

impl AsyncAuditor {
    pub async fn spawn(
        db_path: &str,
        pepper: SecretVec<u8>,
        remote_forwarder: Option<Arc<dyn RemoteAuditForwarder>>,
    ) -> Result<Self, SovereignError> {
        Self::spawn_with_pool(db_path, Arc::new(pepper), remote_forwarder, None).await
    }

    pub async fn spawn_with_pool(
        db_path: &str,
        pepper: Arc<SecretVec<u8>>,
        remote_forwarder: Option<Arc<dyn RemoteAuditForwarder>>,
        read_pool: Option<r2d2::Pool<SqliteConnectionManager>>,
    ) -> Result<Self, SovereignError> {
        let (tx, mut rx) = mpsc::channel(4096);
        let path = db_path.to_string();
        let is_healthy = Arc::new(std::sync::atomic::AtomicBool::new(true));

        let hk = Hkdf::<Sha256>::new(None, pepper.expose_secret());

        let mut hmac_key_bytes = [0u8; 32];
        if let Err(e) = hk.expand(KDF_SALT_INTEGRITY, &mut hmac_key_bytes) {
            hmac_key_bytes.zeroize();
            return Err(SovereignError::InternalError(format!(
                "KDF Expansion Failure: {}",
                e
            )));
        }

        let mut genesis_hash = [0u8; 32];
        if let Err(e) = hk.expand(KDF_SALT_GENESIS, &mut genesis_hash) {
            hmac_key_bytes.zeroize();
            genesis_hash.zeroize();
            return Err(SovereignError::InternalError(format!(
                "KDF Expansion Failure: {}",
                e
            )));
        }

        let mut monitor_genesis = genesis_hash;
        let (init_tx, init_rx) = tokio::sync::oneshot::channel();

        let healthy_thread = is_healthy.clone();
        let path_thread = path.clone();
        let tx_for_thread = tx.clone();
        let rt_handle = tokio::runtime::Handle::current();
        std::thread::spawn(move || {
            info!("Warden Audit Worker (Dedicated Writer Thread) ignited.");

            let conn: Option<Connection>;
            let mut last_hash: Vec<u8> = vec![0u8; 32];
            let mut last_id: i64;

            match Self::init_db(&path_thread, &genesis_hash, &hmac_key_bytes) {
                Ok((c, hash, id)) => {
                    conn = Some(c);
                    last_hash = hash;
                    last_id = id;
                    info!("Audit database anchored and verified at ID {}.", last_id);
                    let _ = init_tx.send(Ok(()));
                }
                Err(e) => {
                    error!("Audit DB anchoring failure: {}. Aborting startup.", e);
                    healthy_thread.store(false, std::sync::atomic::Ordering::SeqCst);
                    hmac_key_bytes.zeroize();
                    genesis_hash.zeroize();
                    let _ = init_tx.send(Err(format!("DB Init Failed: {}", e)));
                    return; // Terminate thread
                }
            }

            while let Some(msg) = rx.blocking_recv() {
                match msg {
                    AuditMessage::LogReport(report, mut raw_input, username, ack_tx) => {
                        let mut result = Err(SovereignError::InternalError(
                            "Auditor not initialized or connection lost".to_string(),
                        ));

                        if !healthy_thread.load(std::sync::atomic::Ordering::SeqCst) {
                            let _ = ack_tx.send(Err(SovereignError::InternalError(
                                "Auditor in Panic State: Health check failed".into(),
                            )));
                            raw_input.zeroize();
                            continue;
                        }

                        if iw_core::audit::is_reserved_gdpr_username(&username) {
                            let _ = ack_tx.send(Err(SovereignError::StorageError(
                                "Reserved GDPR tombstone username cannot be used for live audit logging".into(),
                            )));
                            raw_input.zeroize();
                            continue;
                        }

                        if let Some(ref c) = conn {
                            let timestamp = Utc::now().format("%Y-%m-%d %H:%M:%S").to_string();
                            let redactions_json =
                                serde_json::to_string(&report.redactions).unwrap_or_default();
                            let redactions_bin =
                                bincode::serialize(&report.redactions).unwrap_or_default();

                            // --- SECURITY FIX (Section 3.1 & V-19): Hash-then-Encrypt with Composite AAD Binding ---
                            let mut composite_aad = String::new();
                            composite_aad.push_str(&hex::encode(&last_hash));
                            composite_aad.push_str(&username);

                            // Encrypt using centralized AadCipher (WP-98)
                            let encrypted_data = AadCipher::encrypt(
                                raw_input.as_bytes(),
                                &composite_aad,
                                pepper.expose_secret(),
                                KDF_SALT_ENCRYPTION,
                            );

                            match encrypted_data {
                                Ok(combined) => {
                                    // Extract nonce and ciphertext from combined output
                                    let (nonce_bytes, ciphertext) = combined.split_at(12);

                                    // --- SECURITY FIX (WP 55): Hash-then-Encrypt Binding ---
                                    let mut hasher = Sha256::new();
                                    hasher.update(ciphertext);
                                    hasher.update(nonce_bytes);
                                    let payload_hash = hasher.finalize();

                                    let current_hash = match iw_core::audit::compute_row_hmac(
                                        &hmac_key_bytes,
                                        &last_hash,
                                        &iw_core::audit::AuditRowMac {
                                            ts: &timestamp,
                                            username: &username,
                                            is_blocked: report.is_blocked,
                                            redactions_bin: &redactions_bin,
                                            payload_hash: &payload_hash,
                                        },
                                    ) {
                                        Ok(h) => h.to_vec(),
                                        Err(e) => {
                                            let _ =
                                                ack_tx.send(Err(SovereignError::InternalError(e)));
                                            raw_input.zeroize();
                                            continue;
                                        }
                                    };

                                    let mut write_success = false;
                                    let has_forwarder = remote_forwarder.is_some();
                                    let map_err = |e: rusqlite::Error| {
                                        if matches!(e, rusqlite::Error::SqliteFailure(ref err, _) if err.code == ErrorCode::DatabaseBusy)
                                        {
                                            SovereignError::DatabaseBusy(
                                                "Audit DB busy (timeout)".into(),
                                            )
                                        } else {
                                            SovereignError::StorageError(format!(
                                                "Audit DB Error: {}",
                                                e
                                            ))
                                        }
                                    };

                                    let mut log_id = 0i64;
                                    if let Err(e) = c.execute("BEGIN IMMEDIATE TRANSACTION", []) {
                                        let _ = c.execute("ROLLBACK", []);
                                        result = Err(map_err(e));
                                    } else {
                                        let siem_acked = !has_forwarder;
                                        let res2 = c.execute(
                                            "INSERT INTO audit_reports (timestamp, username, is_blocked, redactions_json, payload_hash, integrity_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                                            (&timestamp, &username, report.is_blocked, &redactions_json, hex::encode(payload_hash), hex::encode(&current_hash)),
                                        );
                                        if let Err(e) = res2 {
                                            let _ = c.execute("ROLLBACK", []);
                                            result = Err(map_err(e));
                                        } else {
                                            log_id = c.last_insert_rowid();
                                            let res = c.execute(
                                                "INSERT INTO ephemeral_raw_logs (id, username, encrypted_data, nonce, siem_acked) VALUES (?1, ?2, ?3, ?4, ?5)",
                                                (&log_id, &username, &ciphertext.to_vec(), &nonce_bytes.to_vec(), &siem_acked),
                                            );
                                            if let Err(e) = res {
                                                let _ = c.execute("ROLLBACK", []);
                                                result = Err(map_err(e));
                                            } else {
                                                let commit_res = c.execute("COMMIT", []);
                                                if let Err(e) = commit_res {
                                                    let _ = c.execute("ROLLBACK", []);
                                                    result = Err(map_err(e));
                                                } else {
                                                    last_hash = current_hash.clone();
                                                    last_id += 1;
                                                    if let Err(e) = Self::update_anchor(
                                                        &path_thread,
                                                        last_id,
                                                        &last_hash,
                                                    ) {
                                                        error!("CRITICAL: Failed to update audit anchor: {}. Halting system.", e);
                                                        healthy_thread.store(
                                                            false,
                                                            std::sync::atomic::Ordering::SeqCst,
                                                        );
                                                        result = Err(e);
                                                    } else {
                                                        result = Ok(());
                                                        write_success = true;
                                                    }
                                                }
                                            }
                                        }
                                    }

                                    if write_success {
                                        if let Some(ref forwarder) = remote_forwarder {
                                            let forward_forwarder = forwarder.clone();
                                            let forward_ciphertext = ciphertext.to_vec();
                                            let forward_nonce = nonce_bytes.to_vec();
                                            let forward_hash = current_hash.clone();
                                            let forward_report = report.clone();
                                            let forward_username = username.clone();
                                            let ack_tx = tx_for_thread.clone();

                                            rt_handle.spawn(async move {
                                                if let Err(e) = forward_forwarder.forward_log(&forward_ciphertext, &forward_nonce, &forward_hash, &forward_report, &forward_username).await {
                                                    error!("Remote Audit Forwarding Failed: {}. Audit remains local-only.", e);
                                                } else {
                                                    info!("Audit record successfully streamed to remote endpoint.");
                                                    let _ = ack_tx.send(AuditMessage::SiemAck(log_id)).await;
                                                }
                                            });
                                        }
                                    }

                                    if !write_success {
                                        error!("Audit log failed to persist: {:?}. Sending fail-closed signal.", result);
                                    }
                                }
                                Err(e) => {
                                    result = Err(e);
                                }
                            }
                        }
                        let _ = ack_tx.send(result);
                        raw_input.zeroize();
                    }
                    AuditMessage::PurgeUser(username, ack_tx) => {
                        if !healthy_thread.load(std::sync::atomic::Ordering::SeqCst) {
                            let _ = ack_tx.send(Err(SovereignError::InternalError(
                                "Auditor in Panic State: Health check failed".into(),
                            )));
                            continue;
                        }
                        if iw_core::audit::is_reserved_gdpr_username(&username) {
                            let _ = ack_tx.send(Err(SovereignError::StorageError(
                                "Cannot purge reserved GDPR tombstone username".into(),
                            )));
                            continue;
                        }
                        let res = if let Some(ref c) = conn {
                            if let Err(e) = c.execute("BEGIN IMMEDIATE TRANSACTION", []) {
                                Err(SovereignError::StorageError(format!(
                                    "Failed to begin purge transaction: {}",
                                    e
                                )))
                            } else {
                                // Cryptographic shredding under GDPR:
                                // 1. Verify Stage-1 HMAC and re-sign rows with keyed GDPR tombstone MAC
                                let update_res = Self::shred_user_audit_rows(
                                    c,
                                    &genesis_hash,
                                    &hmac_key_bytes,
                                    &username,
                                );
                                // 2. Wipe ephemeral raw logs only if verification + signing succeeded
                                let res1 = if update_res.is_ok() {
                                    c.execute(
                                        "DELETE FROM ephemeral_raw_logs WHERE username = ?1",
                                        [&username],
                                    )
                                } else {
                                    Ok(0)
                                };

                                if let Err(e) = update_res {
                                    error!(
                                        "GDPR Purge audit_reports verification/shredding failed: {}",
                                        e
                                    );
                                    healthy_thread
                                        .store(false, std::sync::atomic::Ordering::SeqCst);
                                    let _ = c.execute("ROLLBACK", []);
                                    Err(SovereignError::StorageError(format!(
                                        "Failed to shred audit records for user {}: {}",
                                        username, e
                                    )))
                                } else if let Err(e) = res1 {
                                    error!("GDPR Purge ephemeral_raw_logs delete failed: {}", e);
                                    let _ = c.execute("ROLLBACK", []);
                                    Err(SovereignError::StorageError(format!(
                                        "Failed to delete ephemeral raw logs for user {}: {}",
                                        username, e
                                    )))
                                } else if let Err(e) = c.execute("COMMIT", []) {
                                    let _ = c.execute("ROLLBACK", []);
                                    Err(SovereignError::StorageError(format!(
                                        "Failed to commit purge transaction: {}",
                                        e
                                    )))
                                } else {
                                    info!(
                                        "GDPR Purge: All audit records for user {} have been cryptographically shredded.",
                                        username
                                    );
                                    Ok(())
                                }
                            }
                        } else {
                            Err(SovereignError::InternalError(
                                "Audit DB not connected".into(),
                            ))
                        };
                        let _ = ack_tx.send(res);
                    }
                    AuditMessage::Purge => {
                        if let Some(ref c) = conn {
                            let cutoff_logs = Utc::now() - Duration::days(30);
                            let cutoff_logs_str =
                                cutoff_logs.format("%Y-%m-%d %H:%M:%S").to_string();
                            let _ = c.execute(
                                "DELETE FROM ephemeral_raw_logs WHERE timestamp < ?1 AND siem_acked = TRUE",
                                [&cutoff_logs_str],
                            );

                            let cutoff_sessions = Utc::now() - Duration::hours(24);
                            let cutoff_sessions_str =
                                cutoff_sessions.format("%Y-%m-%d %H:%M:%S").to_string();
                            let _ = c.execute(
                                "DELETE FROM sessions WHERE updated_at < ?1",
                                [&cutoff_sessions_str],
                            );

                            info!("Auditor: Cleanup task completed (Logs > 30d, Sessions > 24h).");
                        }
                    }
                    AuditMessage::SiemAck(id) => {
                        if let Some(ref c) = conn {
                            let _ = c.execute(
                                "UPDATE ephemeral_raw_logs SET siem_acked = TRUE WHERE id = ?1",
                                [id],
                            );
                            info!("Auditor: SIEM ACK received for log {}.", id);
                        }
                    }
                    AuditMessage::Shutdown(ack) => {
                        let _ = ack.send(());
                        break;
                    }
                }
            }
            hmac_key_bytes.zeroize();
            genesis_hash.zeroize();
        });

        tokio::time::timeout(tokio::time::Duration::from_secs(10), init_rx)
            .await
            .map_err(|_| {
                SovereignError::InternalError("Audit worker init timeout (Boot Deadlock)".into())
            })?
            .map_err(|_| {
                SovereignError::InternalError("Audit worker thread died during init".into())
            })?
            .map_err(SovereignError::InternalError)?;

        let tx_clone = tx.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(3600));
            loop {
                interval.tick().await;
                if tx_clone.send(AuditMessage::Purge).await.is_err() {
                    break;
                }
            }
        });

        // --- HARD-STOP BACKGROUND MONITOR (WP #88) ---
        let healthy_monitor = is_healthy.clone();
        let path_monitor = path.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(5));
            // Consume the immediate first tick so the monitor does not race initialization:
            interval.tick().await;
            loop {
                interval.tick().await;

                // --- DISK CAPACITY CHECK ---
                unsafe {
                    let mut stat: libc::statvfs = std::mem::zeroed();
                    let check_path = if std::path::Path::new(&path_monitor).exists() {
                        std::ffi::CString::new(path_monitor.as_str()).unwrap_or_default()
                    } else {
                        let parent = std::path::Path::new(&path_monitor)
                            .parent()
                            .filter(|p| !p.as_os_str().is_empty())
                            .unwrap_or_else(|| std::path::Path::new("."));
                        std::ffi::CString::new(parent.to_string_lossy().as_bytes())
                            .unwrap_or_default()
                    };

                    let res = libc::statvfs(check_path.as_ptr(), &mut stat);
                    let res = if res != 0 {
                        libc::statvfs(c".".as_ptr(), &mut stat)
                    } else {
                        res
                    };

                    if res == 0 {
                        let free_space = (stat.f_bavail as u64) * (stat.f_frsize as u64);
                        if free_space < 50_000_000 {
                            // 50MB threshold
                            error!("HARD-STOP MONITOR: Disk exhaustion imminent (Free < 50MB). Triggering Fail-Closed state.");
                            healthy_monitor.store(false, std::sync::atomic::Ordering::SeqCst);
                            break;
                        }
                    } else {
                        warn!("HARD-STOP MONITOR: Cannot read disk capacity, skipping check cycle");
                    }
                }

                if path_monitor.contains(":memory:") {
                    continue;
                }

                // Capture `.anchor` BEFORE querying SQLite so live commits between the two
                // reads cannot falsely look like DB truncation against a newer anchor ID.
                let anchor_snap = match iw_core::audit::read_anchor_snapshot(&path_monitor) {
                    Ok(Some(iw_core::audit::AnchorSnapshot::Missing)) => {
                        error!("HARD-STOP MONITOR: Audit anchor file missing! Triggering Fail-Closed state.");
                        healthy_monitor.store(false, std::sync::atomic::Ordering::SeqCst);
                        break;
                    }
                    Ok(snap) => snap,
                    Err(e) => {
                        error!(
                            "HARD-STOP MONITOR: Audit anchor violation: {}. Triggering Fail-Closed state.",
                            e
                        );
                        healthy_monitor.store(false, std::sync::atomic::Ordering::SeqCst);
                        break;
                    }
                };

                if let Ok(conn) = Connection::open_with_flags(
                    &path_monitor,
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
                ) {
                    let _ = conn.busy_timeout(std::time::Duration::from_millis(2000));
                    let res: rusqlite::Result<(i64, String)> = conn.query_row(
                        "SELECT id, integrity_hash FROM audit_reports ORDER BY id DESC LIMIT 1",
                        [],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    );

                    match res {
                        Ok((id, hash)) => {
                            let hash_bytes = hex::decode(hash).unwrap_or_default();
                            if let Err(e) = iw_core::audit::verify_anchor_snapshot(
                                anchor_snap.as_ref(),
                                Some(&conn),
                                Some(&monitor_genesis),
                                id,
                                &hash_bytes,
                            ) {
                                error!("HARD-STOP MONITOR: Anchor Violation: {}. Triggering Fail-Closed state.", e);
                                healthy_monitor.store(false, std::sync::atomic::Ordering::SeqCst);
                            }
                        }
                        Err(rusqlite::Error::QueryReturnedNoRows) => {
                            if let Err(e) = iw_core::audit::verify_anchor_snapshot(
                                anchor_snap.as_ref(),
                                Some(&conn),
                                Some(&monitor_genesis),
                                0,
                                &monitor_genesis,
                            ) {
                                error!("HARD-STOP MONITOR: Anchor Mismatch (Empty DB): {}. Triggering Fail-Closed state.", e);
                                healthy_monitor.store(false, std::sync::atomic::Ordering::SeqCst);
                            }
                        }
                        Err(e) => {
                            error!("HARD-STOP MONITOR: DB Access Failure: {}. Triggering Fail-Closed state.", e);
                            healthy_monitor.store(false, std::sync::atomic::Ordering::SeqCst);
                        }
                    }
                } else {
                    error!(
                        "HARD-STOP MONITOR: Cannot open Audit DB. Triggering Fail-Closed state."
                    );
                    healthy_monitor.store(false, std::sync::atomic::Ordering::SeqCst);
                }

                if !healthy_monitor.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
            }
            monitor_genesis.zeroize();
        });

        Ok(Self {
            sender: tx,
            is_healthy,
            db_path: path,
            read_pool,
        })
    }

    pub async fn log_report(
        &self,
        report: ScrubbingReport,
        raw_input: String,
        username: String,
    ) -> Result<(), SovereignError> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.sender
            .send(AuditMessage::LogReport(report, raw_input, username, tx))
            .await
            .map_err(|e| SovereignError::InternalError(format!("Audit channel failure: {}", e)))?;
        rx.await
            .map_err(|e| SovereignError::InternalError(format!("Audit ack failure: {}", e)))?
    }

    pub async fn purge_user(&self, username: &str) -> Result<(), SovereignError> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.sender
            .send(AuditMessage::PurgeUser(username.to_string(), tx))
            .await
            .map_err(|e| SovereignError::InternalError(format!("Audit channel failure: {}", e)))?;
        rx.await
            .map_err(|e| SovereignError::InternalError(format!("Audit ack failure: {}", e)))?
    }

    pub fn get_compliance_stats(
        &self,
    ) -> Result<(u64, u64, String, String, String), SovereignError> {
        if let Some(ref pool) = self.read_pool {
            let conn = pool
                .get()
                .map_err(|e| SovereignError::StorageError(format!("Pool error: {}", e)))?;
            return Self::query_compliance_stats(&conn);
        }
        let conn = Connection::open(&self.db_path)
            .map_err(|e| SovereignError::StorageError(e.to_string()))?;
        let _ = conn.busy_timeout(std::time::Duration::from_millis(2000));
        Self::query_compliance_stats(&conn)
    }

    fn query_compliance_stats(
        conn: &Connection,
    ) -> Result<(u64, u64, String, String, String), SovereignError> {
        let mut stmt = conn.prepare("SELECT COUNT(*), SUM(CASE WHEN is_blocked = 1 THEN 1 ELSE 0 END), MIN(timestamp), MAX(timestamp) FROM audit_reports")
            .map_err(|e| SovereignError::StorageError(e.to_string()))?;
        let stats: (u64, u64, String, String) = stmt
            .query_row([], |row| {
                Ok((
                    row.get(0).unwrap_or(0),
                    row.get::<_, i64>(1).unwrap_or(0) as u64,
                    row.get(2).unwrap_or_else(|_| "N/A".to_string()),
                    row.get(3).unwrap_or_else(|_| "N/A".to_string()),
                ))
            })
            .map_err(|e| SovereignError::StorageError(e.to_string()))?;
        let latest_hash: String = conn
            .query_row(
                "SELECT integrity_hash FROM audit_reports ORDER BY id DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap_or_else(|_| "genesis".to_string());
        Ok((stats.0, stats.1, stats.2, stats.3, latest_hash))
    }

    pub fn check_health(&self) -> Result<(), SovereignError> {
        if self.is_healthy.load(std::sync::atomic::Ordering::SeqCst) {
            Ok(())
        } else {
            Err(SovereignError::InternalError(
                "Auditor Hard-Stop triggered: Audit integrity compromised".into(),
            ))
        }
    }
    #[doc(hidden)]
    pub async fn shutdown(&self) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        if self.sender.send(AuditMessage::Shutdown(tx)).await.is_ok() {
            let _ = rx.await;
        }
    }

    fn shred_user_audit_rows(
        c: &Connection,
        genesis_hash: &[u8; 32],
        hmac_key_bytes: &[u8; 32],
        username: &str,
    ) -> Result<(), String> {
        struct PurgeRow {
            id: i64,
            ts: String,
            is_blocked: bool,
            redactions_json: String,
            payload_hex: String,
            integrity_hex: String,
        }

        let mut stmt = c
            .prepare(
                "SELECT id, timestamp, is_blocked, redactions_json, payload_hash, integrity_hash \
                 FROM audit_reports WHERE username = ?1 ORDER BY id ASC",
            )
            .map_err(|e| e.to_string())?;
        let mapped = stmt
            .query_map([username], |r| {
                Ok(PurgeRow {
                    id: r.get(0)?,
                    ts: r.get(1)?,
                    is_blocked: r.get(2)?,
                    redactions_json: r.get(3)?,
                    payload_hex: r.get(4)?,
                    integrity_hex: r.get(5)?,
                })
            })
            .map_err(|e| e.to_string())?;

        let mut rows = Vec::new();
        for item in mapped {
            rows.push(item.map_err(|e| e.to_string())?);
        }
        drop(stmt);

        for row in rows {
            let prev_bytes = if row.id == 1 {
                genesis_hash.to_vec()
            } else {
                let prev_hex: String = c
                    .query_row(
                        "SELECT integrity_hash FROM audit_reports WHERE id = ?1",
                        [row.id - 1],
                        |r| r.get(0),
                    )
                    .map_err(|e| format!("Missing predecessor row for {}: {}", row.id, e))?;
                let bytes = hex::decode(prev_hex.trim()).map_err(|e| e.to_string())?;
                if bytes.len() != 32 {
                    return Err(format!(
                        "Invalid predecessor integrity_hash length on row {}",
                        row.id - 1
                    ));
                }
                bytes
            };

            let redactions: Vec<Redaction> =
                serde_json::from_str(&row.redactions_json).map_err(|e| e.to_string())?;
            let redactions_bin = bincode::serialize(&redactions).map_err(|e| e.to_string())?;
            let payload_bytes = hex::decode(row.payload_hex.trim()).map_err(|e| e.to_string())?;
            let stored_bytes = hex::decode(row.integrity_hex.trim()).map_err(|e| e.to_string())?;
            if payload_bytes.len() != 32 || stored_bytes.len() != 32 {
                return Err(format!("Invalid hash length on tampered row {}", row.id));
            }
            iw_core::audit::verify_row_hmac(
                hmac_key_bytes,
                &prev_bytes,
                &iw_core::audit::AuditRowMac {
                    ts: &row.ts,
                    username,
                    is_blocked: row.is_blocked,
                    redactions_bin: &redactions_bin,
                    payload_hash: &payload_bytes,
                },
                &stored_bytes,
            )
            .map_err(|e| {
                format!(
                    "Refusing GDPR tombstone signing for tampered record ID {}: {}",
                    row.id, e
                )
            })?;
            let tombstone = iw_core::audit::compute_gdpr_tombstone_mac(
                hmac_key_bytes,
                &prev_bytes,
                row.id,
                &row.ts,
                row.is_blocked,
                &redactions_bin,
                &stored_bytes,
            )?;
            c.execute(
                "UPDATE audit_reports SET username = '[REDACTED]', payload_hash = ?1 WHERE id = ?2",
                (&tombstone, row.id),
            )
            .map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}
