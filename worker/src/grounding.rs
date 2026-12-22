use crate::sqlite_pool::create_shared_pool;
use iw_core::{AadCipher, SovereignError};
use moka::sync::Cache;
use r2d2_sqlite::SqliteConnectionManager;
use redis::AsyncCommands;
use rusqlite::ErrorCode;
use secrecy::{ExposeSecret, SecretVec};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tracing::{error, info};
use uuid::Uuid;

const QUEUE_ENCRYPTION_SALT: &[u8] = b"warden-v1-queue-encryption";

/// Represents the job payload for consolidated storage.
#[derive(Serialize, Deserialize, Debug)]
pub struct LocalJob {
    pub id: String,
    pub username: String,
    pub thread_id: String,
    pub query: String,
    pub options: HashMap<String, serde_json::Value>,
    pub created_at: u64,
}

pub enum DbCommand {
    Insert {
        id: String,
        username: String,
        thread_id: String,
        query: Vec<u8>,
    },
    UpdateResult {
        id: String,
        result: Vec<u8>,
    },
}

#[derive(Clone)]
pub struct GroundingQueue {
    #[allow(dead_code)]
    db_path: String,
    pepper: Arc<SecretVec<u8>>,
    #[doc(hidden)]
    pub pool: r2d2::Pool<SqliteConnectionManager>,
    shield: Option<Arc<dyn iw_core::PiiShield + Send + Sync>>,
    #[allow(dead_code)]
    grounding_shield: Option<Arc<dyn iw_core::GroundingShield + Send + Sync>>,
    redis_client: Option<redis::Client>,
    tx: flume::Sender<(String, String, Vec<u8>)>,
    #[doc(hidden)]
    pub rx: flume::Receiver<(String, String, Vec<u8>)>,
    db_tx: flume::Sender<DbCommand>,
    results: Cache<String, (String, Vec<u8>)>,
    worker_handle: Arc<std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>>,
}

pub(crate) async fn get_redis_con(
    client: &redis::Client,
) -> Option<redis::aio::MultiplexedConnection> {
    tokio::time::timeout(
        Duration::from_millis(200),
        client.get_multiplexed_async_connection(),
    )
    .await
    .ok()
    .and_then(|r| r.ok())
}

impl GroundingQueue {
    pub fn new(
        db_path: String,
        pepper: &SecretVec<u8>,
        shield: Option<Arc<dyn iw_core::PiiShield + Send + Sync>>,
        grounding_shield: Option<Arc<dyn iw_core::GroundingShield + Send + Sync>>,
    ) -> Result<Self, SovereignError> {
        let pool = create_shared_pool(&db_path, 15)?;
        let pepper = Arc::new(SecretVec::new(pepper.expose_secret().to_vec()));
        Self::with_pool(db_path, pool, pepper, shield, grounding_shield)
    }

    pub fn with_pool(
        db_path: String,
        pool: r2d2::Pool<SqliteConnectionManager>,
        pepper: Arc<SecretVec<u8>>,
        shield: Option<Arc<dyn iw_core::PiiShield + Send + Sync>>,
        grounding_shield: Option<Arc<dyn iw_core::GroundingShield + Send + Sync>>,
    ) -> Result<Self, SovereignError> {
        let redis_url = std::env::var("REDIS_URL").ok();
        let redis_client = redis_url.and_then(|url| redis::Client::open(url).ok());
        if redis_client.is_some() {
            info!("Redis HA Backend: ENABLED for Grounding Queue.");
        }

        let (tx, rx) = flume::unbounded();
        let (db_tx, db_rx) = flume::unbounded();

        let pool_clone = pool.clone();
        let tx_clone = tx.clone();
        tokio::task::spawn_blocking(move || {
            if let Ok(conn) = pool_clone.get() {
                if let Ok(mut stmt) = conn.prepare("SELECT id, username, query FROM search_jobs WHERE status = 'pending' ORDER BY created_at ASC") {
                    if let Ok(mut rows) = stmt.query([]) {
                        while let Ok(Some(row)) = rows.next() {
                            if let (Ok(id), Ok(username), Ok(query)) = (row.get::<_, String>(0), row.get::<_, String>(1), row.get::<_, Vec<u8>>(2)) {
                                let _ = tx_clone.send((id, username, query));
                            }
                        }
                    }
                }
            }
        });

        // Spawn background SQLite writer task
        let db_rx_clone = db_rx.clone();
        let pool_writer = pool.clone();
        tokio::spawn(async move {
            let mut batch = Vec::new();
            let mut last_flush = std::time::Instant::now();

            loop {
                let item = tokio::select! {
                    res = db_rx_clone.recv_async() => {
                        res.ok()
                    }
                    _ = tokio::time::sleep(Duration::from_millis(50)) => None,
                };

                let is_none = item.is_none();
                if let Some(it) = item {
                    batch.push(it);
                }

                if !batch.is_empty()
                    && (batch.len() >= 50
                        || last_flush.elapsed() >= Duration::from_millis(100)
                        || is_none)
                {
                    let to_write = std::mem::take(&mut batch);
                    let pool_c = pool_writer.clone();
                    let res = tokio::task::spawn_blocking(move || {
                        let mut conn = pool_c.get().map_err(|e| format!("Pool error: {}", e))?;
                        let tx = conn.transaction().map_err(|e| format!("Transaction error: {}", e))?;
                        {
                            let mut stmt_insert = tx.prepare("INSERT INTO search_jobs (id, username, thread_id, query) VALUES (?1, ?2, ?3, ?4)")
                                .map_err(|e| format!("Prepare insert error: {}", e))?;
                            let mut stmt_update = tx.prepare("UPDATE search_jobs SET result = ?1, status = 'complete' WHERE id = ?2")
                                .map_err(|e| format!("Prepare update error: {}", e))?;
                            for cmd in &to_write {
                                match cmd {
                                    DbCommand::Insert { id, username, thread_id, query } => {
                                        stmt_insert
                                            .execute((id, username, thread_id, query))
                                            .map_err(|e| format!("Execute insert error: {}", e))?;
                                    }
                                    DbCommand::UpdateResult { id, result } => {
                                        stmt_update
                                            .execute((result, id))
                                            .map_err(|e| format!("Execute update error: {}", e))?;
                                    }
                                }
                            }
                        }
                        tx.commit().map_err(|e| format!("Commit error: {}", e))?;
                        Ok::<(), String>(())
                    }).await;

                    if let Err(e) = res {
                        error!("Background writer failed to spawn: {:?}", e);
                    } else if let Ok(Err(e)) = res {
                        error!("Background DB write failed: {}", e);
                    }

                    last_flush = std::time::Instant::now();
                }

                if is_none && db_rx_clone.is_disconnected() {
                    break;
                }
            }
        });

        let results = Cache::builder()
            .max_capacity(10_000)
            .time_to_live(Duration::from_secs(3600))
            .build();

        let queue = Self {
            db_path,
            pepper,
            pool,
            shield,
            grounding_shield,
            redis_client,
            tx,
            rx,
            db_tx,
            results,
            worker_handle: Arc::new(std::sync::Mutex::new(None)),
        };

        Ok(queue)
    }

    #[doc(hidden)]
    pub fn invalidate_cached_result(&self, job_id: &str) {
        self.results.invalidate(job_id);
    }

    #[doc(hidden)]
    pub fn cached_result_count(&self) -> u64 {
        self.results.run_pending_tasks();
        self.results.entry_count()
    }

    /// Spawns a background worker to process enqueued search jobs.
    pub fn spawn_worker(&self, librarian: Arc<crate::librarian::LocalLibrarian>) {
        let queue = self.clone();
        let handle = tokio::spawn(async move {
            loop {
                if let Err(e) = queue.process_next_job(librarian.clone()).await {
                    if !matches!(e, SovereignError::DatabaseBusy(_)) {
                        error!("Grounding Worker Error: {}", e);
                    }
                }
            }
        });
        if let Ok(mut guard) = self.worker_handle.lock() {
            if let Some(prev) = guard.replace(handle) {
                prev.abort();
            }
        }
    }

    /// Processes the next job in the queue (exposed for testing and orchestration).
    pub async fn process_next_job(
        &self,
        librarian: Arc<crate::librarian::LocalLibrarian>,
    ) -> Result<(), SovereignError> {
        let mut job: Option<(String, String, Vec<u8>)> = None;

        // --- HA FIX (WP 90): Poll Redis first for distributed jobs ---
        if let Some(ref client) = self.redis_client {
            if let Some(mut con) = get_redis_con(client).await {
                if let Ok(Some(job_id)) = con.rpop::<_, Option<String>>("iw:sb:queue", None).await {
                    let redis_key = format!("iw:sb:job:{}", job_id);
                    if let Ok(data) = con.hgetall::<_, HashMap<String, Vec<u8>>>(&redis_key).await {
                        if !data.is_empty() {
                            let username = String::from_utf8(
                                data.get("username").cloned().unwrap_or_default(),
                            )
                            .unwrap_or_default();
                            let encrypted_sanitized =
                                data.get("query").cloned().unwrap_or_default();
                            job = Some((job_id, username, encrypted_sanitized));
                        }
                    }
                }
            }
        }

        if job.is_none() {
            if self.redis_client.is_some() {
                if let Ok(local_job) =
                    tokio::time::timeout(Duration::from_secs(2), self.rx.recv_async()).await
                {
                    if let Ok(j) = local_job {
                        job = Some(j);
                    } else {
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                }
            } else if let Ok(j) = self.rx.recv_async().await {
                job = Some(j);
            } else {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }

        if let Some((id, username, encrypted_sanitized)) = job {
            // 1. Decrypt query inline using centralized AadCipher (WP-98)
            let decrypted_bytes = AadCipher::decrypt(
                &encrypted_sanitized,
                &username,
                self.pepper.expose_secret(),
                QUEUE_ENCRYPTION_SALT,
            )?;
            let sanitized_query = String::from_utf8(decrypted_bytes)
                .map_err(|_| SovereignError::InternalError("Invalid UTF-8 in job data".into()))?;

            // 2. Perform Search (RAG) using exclusively sanitized query (V-14)
            info!(job_id = %id, user = %username, "Processing Grounding job (Sanitized Grounding)...");
            let results = librarian
                .retrieve_policy_context(&sanitized_query, &username, 3)
                .await
                .map_err(|e| SovereignError::StorageError(e.to_string()))?;

            // --- SECURITY FIX (WP 68): Scrub retrieved context ---
            let mut scrubbed_results = Vec::new();
            if let Some(shield) = &self.shield {
                for res in results {
                    if let Ok(report) = shield.sanitize_prompt(&res, None).await {
                        scrubbed_results.push(report.sanitized_text);
                    } else {
                        scrubbed_results.push("[REDACTION_FAILURE]".to_string());
                    }
                }
            } else {
                scrubbed_results = results;
            }

            let consolidated_result = if scrubbed_results.is_empty() {
                "No relevant local policy context found.".to_string()
            } else {
                scrubbed_results.join("\n---\n")
            };

            // 3. Encrypt result inline using centralized AadCipher (WP-98)
            let encrypted_result = AadCipher::encrypt(
                consolidated_result.as_bytes(),
                &username,
                self.pepper.expose_secret(),
                QUEUE_ENCRYPTION_SALT,
            )?;

            // 4. Update DB (and Redis if HA)
            if let Some(ref client) = self.redis_client {
                if let Some(mut con) = get_redis_con(client).await {
                    let redis_key = format!("iw:sb:job:{}", id);
                    let _: Result<(), _> = con.hset(&redis_key, "result", &encrypted_result).await;
                    let _: Result<(), _> = con.hset(&redis_key, "status", "complete").await;
                    let _: Result<(), _> = con.expire(&redis_key, 3600).await;
                }
            }

            let _ = self.db_tx.send(DbCommand::UpdateResult {
                id: id.clone(),
                result: encrypted_result.clone(),
            });

            self.results
                .insert(id.clone(), (username.clone(), encrypted_result));

            info!(job_id = %id, "Grounding job completed and encrypted.");
        }

        Ok(())
    }

    /// Enqueues a job into the local SQLite-backed queue.
    pub async fn enqueue(
        &self,
        sanitized_query: String,
        _options: HashMap<String, serde_json::Value>,
        thread_id: String,
        username: String,
    ) -> Result<String, SovereignError> {
        let session_id = format!("SB-SESSION:{}:{}", username, thread_id);
        let job_id = format!("{}:{}", session_id, Uuid::new_v4());

        // Encrypt sanitized query inline using centralized AadCipher (WP-98)
        let encrypted_sanitized = AadCipher::encrypt(
            sanitized_query.as_bytes(),
            &username,
            self.pepper.expose_secret(),
            QUEUE_ENCRYPTION_SALT,
        )?;

        // --- HA FIX (WP 90): Push to Redis for distributed processing ---
        if let Some(ref client) = self.redis_client {
            if let Some(mut con) = get_redis_con(client).await {
                let redis_key = format!("iw:sb:job:{}", job_id);
                let fields = vec![
                    ("username", username.as_bytes().to_vec()),
                    ("query", encrypted_sanitized.clone()),
                    ("status", b"pending".to_vec()),
                ];
                let _: Result<(), _> = con.hset_multiple(&redis_key, &fields).await;
                let _: Result<(), _> = con.lpush("iw:sb:queue", &job_id).await;
            }
        }

        // Push to local background DB writer queue
        if let Err(e) = self.db_tx.send(DbCommand::Insert {
            id: job_id.clone(),
            username: username.clone(),
            thread_id: thread_id.clone(),
            query: encrypted_sanitized.clone(),
        }) {
            error!("Failed to push job to background DB queue: {}", e);
        }

        // Push to local lock-free ring buffer
        if let Err(e) = self
            .tx
            .send_async((job_id.clone(), username.clone(), encrypted_sanitized))
            .await
        {
            error!("Failed to push job to local channel: {}", e);
        }

        info!(job_id = %job_id, "Successfully enqueued encrypted Grounding job (Sanitized)");

        Ok(job_id)
    }

    pub async fn shutdown(&self) {
        info!(
            "GroundingQueue: Initiating graceful shutdown, flushing {} remaining jobs to DB...",
            self.db_tx.len()
        );
        while !self.db_tx.is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
        let handle = self.worker_handle.lock().ok().and_then(|mut g| g.take());
        if let Some(h) = handle {
            h.abort();
            let _ = h.await;
        }
        info!("GroundingQueue: Shutdown complete. All jobs successfully persisted.");
    }

    pub async fn get_result(
        &self,
        job_id: &str,
        requester: &str,
        is_admin: bool,
    ) -> Result<Option<String>, SovereignError> {
        let job_id_str = job_id.to_string();

        // --- MEMORY CACHE (Bounded Moka Cache) ---
        let mut redis_data: Option<(String, Vec<u8>)> = self.results.get(job_id);

        // --- HA FIX (WP 90): Check Redis first for result ---
        if redis_data.is_none() {
            if let Some(ref client) = self.redis_client {
                if let Some(mut con) = get_redis_con(client).await {
                    let redis_key = format!("iw:sb:job:{}", job_id);
                    if let Ok(data) = con.hgetall::<_, HashMap<String, Vec<u8>>>(&redis_key).await {
                        if data
                            .get("status")
                            .map(|s| s == b"complete")
                            .unwrap_or(false)
                        {
                            let username = String::from_utf8(
                                data.get("username").cloned().unwrap_or_default(),
                            )
                            .unwrap_or_default();
                            let result_data = data.get("result").cloned().unwrap_or_default();
                            redis_data = Some((username, result_data));
                        }
                    }
                }
            }
        }

        let result_data = if let Some(d) = redis_data {
            Some(d)
        } else {
            let pool = self.pool.clone();
            tokio::task::spawn_blocking(move || {
                let conn = pool.get().map_err(|e| SovereignError::InternalError(format!("Pool error: {}", e)))?;
                let mut stmt = conn.prepare("SELECT username, result FROM search_jobs WHERE id = ?1 AND status = 'complete'").map_err(|e| SovereignError::StorageError(e.to_string()))?;
                let mut rows = stmt.query([job_id_str]).map_err(|e| {
                    if matches!(e, rusqlite::Error::SqliteFailure(ref err, _) if err.code == ErrorCode::DatabaseBusy) {
                        SovereignError::DatabaseBusy("Grounding Query busy".into())
                    } else {
                        SovereignError::StorageError(e.to_string())
                    }
                })?;
                if let Some(row) = rows.next().map_err(|e| SovereignError::StorageError(e.to_string()))? {
                    let username: String = row.get(0).map_err(|e| SovereignError::StorageError(e.to_string()))?;
                    let data: Vec<u8> = row.get(1).map_err(|e| SovereignError::StorageError(e.to_string()))?;
                    Ok::<Option<(String, Vec<u8>)>, SovereignError>(Some((username, data)))
                } else {
                    Ok(None)
                }
            }).await.map_err(|e| SovereignError::InternalError(format!("Blocking task failed: {}", e)))??
        };

        match result_data {
            Some((username, data)) => {
                if !is_admin && username != requester {
                    return Err(SovereignError::UnauthorizedAccess(
                        "You do not have permission to access this job result".into(),
                    ));
                }
                if data.is_empty() {
                    return Ok(None);
                }

                let decrypted_bytes = AadCipher::decrypt(
                    &data,
                    &username,
                    self.pepper.expose_secret(),
                    QUEUE_ENCRYPTION_SALT,
                )?;
                let decrypted_string = String::from_utf8(decrypted_bytes)
                    .map_err(|e| SovereignError::InternalError(e.to_string()))?;

                Ok(Some(decrypted_string))
            }
            None => Ok(None),
        }
    }
}

pub use crate::session::{LocalSessionManager, SESSION_IDLE_TIMEOUT};
