use iw_core::SovereignError;
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use std::time::Duration;

/// Creates a shared `r2d2` SQLite connection pool with standardized WAL, sync,
/// busy-timeout, and `secure_delete` pragmas, and ensures base tables exist.
pub fn create_shared_pool(
    db_path: &str,
    max_size: u32,
) -> Result<Pool<SqliteConnectionManager>, SovereignError> {
    let manager = SqliteConnectionManager::file(db_path).with_init(|c| {
        c.busy_timeout(Duration::from_millis(10_000))?;
        c.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA secure_delete = ON;
            ",
        )?;
        Ok(())
    });

    let pool = Pool::builder()
        .max_size(max_size)
        .build(manager)
        .map_err(|e| {
            SovereignError::StorageError(format!("Failed to create connection pool: {}", e))
        })?;

    let conn = pool.get().map_err(|e| {
        SovereignError::StorageError(format!("Failed to get connection from pool: {}", e))
    })?;
    init_base_tables(&conn)?;

    Ok(pool)
}

/// Idempotently initializes the core `search_jobs` and `sessions` tables on a
/// connection from the shared SQLite pool.
pub fn init_base_tables(conn: &rusqlite::Connection) -> Result<(), SovereignError> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS search_jobs (
            id TEXT PRIMARY KEY,
            username TEXT,
            thread_id TEXT,
            query BLOB,
            sealed_query BLOB, -- DEPRECATED (V-14 Fix): Column remains for schema compatibility but is no longer used.
            result BLOB,
            status TEXT DEFAULT 'pending',
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS sessions (
            username TEXT PRIMARY KEY,
            session_data TEXT,
            updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        ",
    )
    .map_err(|e| SovereignError::StorageError(format!("Failed to initialize SQLite tables: {}", e)))
}
