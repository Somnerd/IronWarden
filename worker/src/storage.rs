use crate::audit::AsyncAuditor;
use crate::grounding::GroundingQueue;
use crate::librarian::LocalLibrarian;
use crate::sqlite_pool::create_shared_pool;
use async_trait::async_trait;
use iw_core::{ComplianceReport, ScrubbingReport, SovereignError, StorageProvider};
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::ErrorCode;
use secrecy::SecretVec;
use std::sync::Arc;
use tracing::info;

fn map_pool_err(e: r2d2::Error) -> SovereignError {
    let s = e.to_string().to_lowercase();
    if s.contains("busy") || s.contains("locked") {
        SovereignError::DatabaseBusy("Storage DB busy".into())
    } else {
        SovereignError::StorageError(format!("Pool error: {}", e))
    }
}

fn map_rusqlite_err(e: rusqlite::Error) -> SovereignError {
    if matches!(
        e,
        rusqlite::Error::SqliteFailure(ref err, _) if err.code == ErrorCode::DatabaseBusy
    ) {
        SovereignError::DatabaseBusy("Storage DB busy".into())
    } else {
        SovereignError::StorageError(e.to_string())
    }
}

/// The "Librarian" aggregator that provides the full StorageProvider trait implementation.
pub struct WorkerStorage {
    auditor: AsyncAuditor,
    grounding_queue: Option<GroundingQueue>,
    #[doc(hidden)]
    pub librarian: Arc<LocalLibrarian>,
    #[allow(dead_code)]
    db_path: String,
    #[doc(hidden)]
    pub pool: r2d2::Pool<SqliteConnectionManager>,
}

impl WorkerStorage {
    pub async fn new(
        audit_db_path: &str,
        knowledge_base_path: &str,
        pepper: SecretVec<u8>,
        grounding_queue: Option<GroundingQueue>,
        remote_forwarder: Option<Arc<dyn crate::audit::RemoteAuditForwarder>>,
    ) -> Result<Self, SovereignError> {
        let pool = match &grounding_queue {
            Some(q) => q.pool.clone(),
            None => create_shared_pool(audit_db_path, 15)?,
        };
        Self::with_pool(
            audit_db_path,
            knowledge_base_path,
            Arc::new(pepper),
            pool,
            grounding_queue,
            remote_forwarder,
        )
        .await
    }

    pub async fn with_pool(
        audit_db_path: &str,
        knowledge_base_path: &str,
        pepper: Arc<SecretVec<u8>>,
        pool: r2d2::Pool<SqliteConnectionManager>,
        grounding_queue: Option<GroundingQueue>,
        remote_forwarder: Option<Arc<dyn crate::audit::RemoteAuditForwarder>>,
    ) -> Result<Self, SovereignError> {
        // Await the spawn to ensure DB is writable before boot
        let auditor = AsyncAuditor::spawn_with_pool(
            audit_db_path,
            pepper,
            remote_forwarder,
            Some(pool.clone()),
        )
        .await
        .map_err(|e| {
            SovereignError::StorageError(format!("Failed to initialize Async Auditor: {}", e))
        })?;

        let librarian = LocalLibrarian::new(knowledge_base_path)
            .await
            .map_err(|e| {
                SovereignError::StorageError(format!("Failed to initialize Librarian: {}", e))
            })?;

        let storage = Self {
            auditor,
            grounding_queue: grounding_queue.clone(),
            librarian: Arc::new(librarian),
            db_path: audit_db_path.to_string(),
            pool: pool.clone(),
        };

        if let Some(queue) = grounding_queue {
            queue.spawn_worker(storage.librarian.clone());
            info!("Grounding background worker ignited.");
        }

        let db_path_clone = audit_db_path.to_string();
        let pool_cleanup = pool;
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(60));
            loop {
                interval.tick().await;
                let path_c = std::ffi::CString::new(db_path_clone.clone()).unwrap_or_default();
                if path_c.as_bytes().is_empty() {
                    continue;
                }
                let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
                if unsafe { libc::statvfs(path_c.as_ptr(), &mut stat) } == 0 {
                    let total = (stat.f_blocks as u64).saturating_mul(stat.f_frsize as u64);
                    let avail = (stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64);
                    if total > 0 {
                        let percent_avail = (avail as f64 / total as f64) * 100.0;
                        if percent_avail < 10.0 {
                            tracing::warn!(
                                "WARNING: Disk space below 10% ({:.1}%). Triggering automatic purge of transient ephemeral logs older than 1 hour to prevent DatabaseFull hard-stops.",
                                percent_avail
                            );
                            let pool_inner = pool_cleanup.clone();
                            let _ = tokio::task::spawn_blocking(move || {
                                if let Ok(conn) = pool_inner.get() {
                                    let cutoff = chrono::Utc::now() - chrono::Duration::hours(1);
                                    let cutoff_str = cutoff.format("%Y-%m-%d %H:%M:%S").to_string();
                                    let _ = conn.execute(
                                        "DELETE FROM ephemeral_raw_logs WHERE timestamp < ?1 AND siem_acked = TRUE",
                                        [&cutoff_str],
                                    );
                                }
                            })
                            .await;
                        }
                    }
                }
            }
        });

        Ok(storage)
    }

    pub async fn validate_thread_access(
        &self,
        thread_id: &str,
        username: &str,
    ) -> Result<bool, SovereignError> {
        let thread_id = thread_id.to_string();
        let username = username.to_string();
        let pool = self.pool.clone();
        tokio::task::spawn_blocking(move || {
            let conn = pool.get().map_err(map_pool_err)?;
            let mut stmt = conn
                .prepare("SELECT EXISTS(SELECT 1 FROM threads WHERE id = ?1 AND username = ?2)")
                .map_err(map_rusqlite_err)?;
            let exists: bool = stmt
                .query_row([thread_id, username], |row| row.get(0))
                .map_err(map_rusqlite_err)?;
            Ok(exists)
        })
        .await
        .map_err(|e| SovereignError::InternalError(format!("Blocking task failed: {}", e)))?
    }

    pub async fn enqueue_search(
        &self,
        sanitized_query: String,
        options: std::collections::HashMap<String, serde_json::Value>,
        thread_id: String,
        username: String,
    ) -> Result<String, SovereignError> {
        if !self.validate_thread_access(&thread_id, &username).await? {
            return Err(SovereignError::UnauthorizedAccess(format!(
                "User {} denied access to thread {}",
                username, thread_id
            )));
        }

        let queue = self.grounding_queue.as_ref().ok_or_else(|| {
            SovereignError::StorageError("Grounding Queue not initialized".into())
        })?;

        queue
            .enqueue(sanitized_query, options, thread_id, username)
            .await
    }

    pub async fn shutdown(&self) {
        self.auditor.shutdown().await;
    }
}

#[async_trait]
impl StorageProvider for WorkerStorage {
    async fn fetch_context(
        &self,
        query: &str,
        username: &str,
    ) -> Result<Vec<String>, SovereignError> {
        self.librarian
            .retrieve_policy_context(query, username, 5)
            .await
            .map_err(|e| SovereignError::StorageError(format!("Retrieval Failure: {}", e)))
    }

    async fn log_audit_event(
        &self,
        report: &ScrubbingReport,
        raw_input: &str,
        username: &str,
    ) -> Result<(), SovereignError> {
        self.auditor
            .log_report(report.clone(), raw_input.to_string(), username.to_string())
            .await
    }

    async fn validate_job_access(
        &self,
        job_id: &str,
        username: &str,
    ) -> Result<bool, SovereignError> {
        let job_id = job_id.to_string();
        let username = username.to_string();
        let pool = self.pool.clone();
        tokio::task::spawn_blocking(move || {
            let conn = pool.get().map_err(map_pool_err)?;
            let mut stmt = conn
                .prepare("SELECT EXISTS(SELECT 1 FROM search_jobs WHERE id = ?1 AND username = ?2)")
                .map_err(map_rusqlite_err)?;
            let exists: bool = stmt
                .query_row([job_id, username], |row| row.get(0))
                .map_err(map_rusqlite_err)?;
            Ok(exists)
        })
        .await
        .map_err(|e| SovereignError::InternalError(format!("Blocking task failed: {}", e)))?
    }

    async fn purge_user_data(&self, username: &str) -> Result<(), SovereignError> {
        let username_str = username.to_string();

        // 1. Purge from Audit Ledger (via Auditor)
        self.auditor.purge_user(username).await?;

        // 2. Purge from Vector Store (via Librarian)
        self.librarian
            .delete_user_documents(username)
            .await
            .map_err(|e| SovereignError::StorageError(format!("Librarian purge failed: {}", e)))?;

        // 3. Purge from Main Storage DB (Jobs, Threads, Sessions)
        let pool = self.pool.clone();
        tokio::task::spawn_blocking(move || {
            let conn = pool.get().map_err(map_pool_err)?;
            conn.execute(
                "DELETE FROM search_jobs WHERE username = ?1",
                [&username_str],
            )
            .map_err(map_rusqlite_err)?;
            conn.execute("DELETE FROM threads WHERE username = ?1", [&username_str])
                .map_err(map_rusqlite_err)?;
            conn.execute("DELETE FROM sessions WHERE username = ?1", [&username_str])
                .map_err(map_rusqlite_err)?;
            Ok::<(), SovereignError>(())
        })
        .await
        .map_err(|e| SovereignError::InternalError(format!("Blocking task failed: {}", e)))??;

        Ok(())
    }

    async fn check_health(&self) -> Result<(), SovereignError> {
        self.auditor.check_health()?;

        let pool = self.pool.clone();
        tokio::task::spawn_blocking(move || {
            let conn = pool.get().map_err(map_pool_err)?;
            conn.query_row("SELECT 1", [], |_| Ok(()))
                .map_err(map_rusqlite_err)
        })
        .await
        .map_err(|e| SovereignError::InternalError(format!("Blocking task failed: {}", e)))??;

        self.librarian
            .check_health()
            .await
            .map_err(|e| SovereignError::StorageError(format!("Librarian Unhealthy: {}", e)))?;

        Ok(())
    }

    async fn get_compliance_report(&self) -> Result<ComplianceReport, SovereignError> {
        let stats = self.auditor.get_compliance_stats()?;
        Ok(ComplianceReport {
            timestamp: chrono::Utc::now().to_rfc3339(),
            total_redactions: stats.0,
            total_blocks: stats.1,
            period_start: stats.2,
            period_end: stats.3,
            integrity_hash: stats.4,
        })
    }
}
