//! Single SQLite write coordinator (`#2180` `BR-01` / `NT-06`).
//!
//! One successful `SqliteUnitOfWork::begin` creates exactly one
//! `BEGIN IMMEDIATE` transaction on the caller's connection.
//!
//! Lock contention is handled using bounded application-level retries.
//! Only SQLITE_BUSY and SQLITE_LOCKED are retryable. Other SQLite errors
//! fail immediately.
//!
//! The connection's original busy timeout is restored before returning,
//! whether transaction acquisition succeeds or fails.
//!
//! Adapters receive `&mut ActiveWriteTx` and must never start a nested
//! transaction, open a second connection, or commit on their own:
//! only the owner of the `ActiveWriteTx` may commit.

use crate::SqliteMemoryStorage;
use memory_domain::{ContentTrustState, Memory, ScopeRef};
use memory_storage::{CommitReceipt, CommitRequest, StorageError};
use rusqlite::{params, Connection, Error as SqliteError, ErrorCode, Params, Row};
use std::fmt;
use std::thread;
use std::time::Duration;

/// Default maximum number of BEGIN IMMEDIATE attempts.
///
pub const DEFAULT_UOW_MAX_ATTEMPTS: u32 = 3;

/// Default SQLite busy timeout for each individual attempt.
///
/// This is deliberately smaller than SqliteMemoryStorage's normal
/// five-second connection timeout.
///
pub const DEFAULT_UOW_BUSY_TIMEOUT: Duration = Duration::from_millis(500);

/// Default delay between retryable attempts.
///
pub const DEFAULT_UOW_RETRY_BACKOFF: Duration = Duration::from_millis(10);

// Calibration evidence:
// - concurrent_identical_idempotency_requests_replay_one_durable_receipt:
//   the previous 50ms total budget caused legitimate concurrent idempotent
//   writers to exhaust retries. A 500ms per-attempt timeout provides
//   sufficient contention tolerance for millisecond-scale serialized writes.
// - file_db_busy_timeout_bounds_wait_for_long_immediate_transaction:
//   external long-held write locks must still exhaust the bounded retry
//   budget and return WriteLockBusy within the 2-second upper bound.
//
// Total retry budget:
//   3 * 500ms + 2 * 10ms = 1520ms.

/// Bounded retry policy for acquiring a SQLite write transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UowRetryConfig {
    /// Maximum total attempts, including the first attempt.
    pub max_attempts: u32,

    /// SQLite's busy-handler timeout for each individual attempt.
    pub per_attempt_busy_timeout: Duration,

    /// Delay between retryable attempts.
    pub retry_backoff: Duration,
}

impl Default for UowRetryConfig {
    fn default() -> Self {
        Self {
            max_attempts: DEFAULT_UOW_MAX_ATTEMPTS,
            per_attempt_busy_timeout: DEFAULT_UOW_BUSY_TIMEOUT,
            retry_backoff: DEFAULT_UOW_RETRY_BACKOFF,
        }
    }
}

impl UowRetryConfig {
    /// Calculates the maximum configured lock-wait budget.
    ///
    /// The budget includes each attempt's SQLite busy timeout and the
    /// backoff intervals between attempts.
    fn timeout_ms(self, attempts: u32) -> u64 {
        let attempt_wait = self.per_attempt_busy_timeout.saturating_mul(attempts);

        let backoff_wait = self
            .retry_backoff
            .saturating_mul(attempts.saturating_sub(1));

        attempt_wait
            .saturating_add(backoff_wait)
            .as_millis()
            .min(u128::from(u64::MAX)) as u64
    }
}

/// Namespace for opening the single write transaction of a unit of work.
pub struct SqliteUnitOfWork;

impl SqliteUnitOfWork {
    /// Opens BEGIN IMMEDIATE using the caller's configured busy timeout.
    ///
    /// The connection's own timeout is authoritative. A single attempt
    /// avoids multiplying the caller's configured lock-wait budget.
    pub fn begin(connection: &mut Connection) -> Result<ActiveWriteTx<'_>, StorageError> {
        let config = Self::config_from_connection(connection)?;
        Self::begin_with_config(connection, config)
    }

    /// Derives a single-attempt retry policy from the connection's
    /// currently configured SQLite busy timeout.
    fn config_from_connection(connection: &Connection) -> Result<UowRetryConfig, StorageError> {
        let timeout_ms: i64 = connection
            .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
            .map_err(|_| StorageError::TransactionUnavailable)?;

        let timeout_ms =
            u64::try_from(timeout_ms).map_err(|_| StorageError::TransactionUnavailable)?;

        Ok(UowRetryConfig {
            max_attempts: 1,
            per_attempt_busy_timeout: Duration::from_millis(timeout_ms),
            retry_backoff: Duration::ZERO,
        })
    }

    /// Opens the one and only BEGIN IMMEDIATE using an explicit retry policy.
    ///
    /// Only SQLITE_BUSY and SQLITE_LOCKED trigger another attempt.
    ///
    /// The connection's existing busy timeout is restored before returning.
    pub fn begin_with_config(
        connection: &mut Connection,
        config: UowRetryConfig,
    ) -> Result<ActiveWriteTx<'_>, StorageError> {
        let max_attempts = config.max_attempts.max(1);

        // rusqlite does not implement FromSql for u64.
        let original_busy_timeout_ms: u64 = connection
            .query_row("PRAGMA busy_timeout", [], |row| row.get::<_, i64>(0))
            .ok()
            .and_then(|ms| u64::try_from(ms).ok())
            .ok_or(StorageError::TransactionUnavailable)?;

        // Temporarily install the smaller per-attempt timeout.
        if connection
            .busy_timeout(config.per_attempt_busy_timeout)
            .is_err()
        {
            let _ = restore_busy_timeout(connection, original_busy_timeout_ms);
            return Err(StorageError::TransactionUnavailable);
        }

        for attempt in 1..=max_attempts {
            // execute_batch returns Result<(), SqliteError>, so no
            // Transaction<'_> borrow survives across the loop iteration.
            match connection.execute_batch("BEGIN IMMEDIATE") {
                Ok(()) => {
                    // Restore the caller's timeout while the transaction
                    // is active. busy_timeout is connection-scoped.
                    if connection
                        .busy_timeout(Duration::from_millis(original_busy_timeout_ms))
                        .is_err()
                    {
                        // No guard has been returned yet; explicitly roll
                        // back before returning the error.
                        let _ = connection.execute_batch("ROLLBACK");
                        let _ = restore_busy_timeout(connection, original_busy_timeout_ms);

                        return Err(StorageError::TransactionUnavailable);
                    }

                    return Ok(ActiveWriteTx {
                        connection,
                        committed: false,
                    });
                }

                Err(error) if is_retryable_lock_error(&error) => {
                    if attempt == max_attempts {
                        restore_busy_timeout(connection, original_busy_timeout_ms)?;

                        return Err(StorageError::WriteLockBusy {
                            attempts: attempt,
                            timeout_ms: config.timeout_ms(max_attempts),
                        });
                    }

                    thread::sleep(config.retry_backoff);
                }

                Err(_) => {
                    restore_busy_timeout(connection, original_busy_timeout_ms)?;

                    return Err(StorageError::WriteTransactionFailed { attempts: attempt });
                }
            }
        }

        unreachable!("max_attempts is normalized to at least one")
    }
}

/// Returns whether an SQLite error represents retryable lock contention.
fn is_retryable_lock_error(error: &SqliteError) -> bool {
    matches!(
        error,
        SqliteError::SqliteFailure(code, _)
            if matches!(
                code.code,
                ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked
            )
    )
}

/// Restores the connection's original busy timeout.
fn restore_busy_timeout(connection: &Connection, timeout_ms: u64) -> Result<(), StorageError> {
    connection
        .busy_timeout(Duration::from_millis(timeout_ms))
        .map_err(|_| StorageError::TransactionUnavailable)
}

impl SqliteMemoryStorage {
    /// Opens the single write transaction for this storage handle.
    pub fn begin_write(&mut self) -> Result<ActiveWriteTx<'_>, StorageError> {
        SqliteUnitOfWork::begin(&mut self.connection)
    }
}

/// Exclusive write handle produced by the single BEGIN IMMEDIATE.
///
/// The guard owns no SQLite connection. It borrows the connection whose
/// transaction it manages. Dropping an uncommitted guard rolls back.
///
/// The connection accessor is crate-private: external consumers cannot reach
/// the underlying connection through this guard.
///
/// ```compile_fail,E0624
/// use memory_storage_sqlite::uow::ActiveWriteTx;
///
/// fn external_access_is_rejected(tx: &ActiveWriteTx<'_>) {
///     let _ = tx.connection().unchecked_transaction();
/// }
/// ```
pub struct ActiveWriteTx<'conn> {
    connection: &'conn Connection,
    committed: bool,
}

fn skip_sql_whitespace_and_comments(sql: &[u8], mut index: usize) -> usize {
    loop {
        while index < sql.len() && sql[index].is_ascii_whitespace() {
            index += 1;
        }
        if sql.get(index..index + 2) == Some(b"--") {
            index += 2;
            while index < sql.len() && sql[index] != b'\n' {
                index += 1;
            }
        } else if sql.get(index..index + 2) == Some(b"/*") {
            index += 2;
            while index + 1 < sql.len() && &sql[index..index + 2] != b"*/" {
                index += 1;
            }
            index = (index + 2).min(sql.len());
        } else {
            return index;
        }
    }
}

fn validate_participant_dml_sql(sql: &str) -> rusqlite::Result<()> {
    let bytes = sql.as_bytes();
    let start = skip_sql_whitespace_and_comments(bytes, 0);
    let end = bytes[start..]
        .iter()
        .position(|byte| !byte.is_ascii_alphabetic())
        .map_or(bytes.len(), |offset| start + offset);
    let keyword = &bytes[start..end];

    const FORBIDDEN: &[&[u8]] = &[
        b"BEGIN",
        b"COMMIT",
        b"END",
        b"ROLLBACK",
        b"SAVEPOINT",
        b"RELEASE",
        b"ATTACH",
        b"DETACH",
        b"VACUUM",
        b"PRAGMA",
    ];
    if FORBIDDEN
        .iter()
        .any(|forbidden| keyword.eq_ignore_ascii_case(forbidden))
    {
        return Err(rusqlite::Error::InvalidQuery);
    }

    let mut index = 0;
    while index < bytes.len() {
        if bytes.get(index..index + 2) == Some(b"--") || bytes.get(index..index + 2) == Some(b"/*")
        {
            index = skip_sql_whitespace_and_comments(bytes, index);
            continue;
        }

        let quote_end = match bytes[index] {
            b'\'' | b'"' | b'`' => Some(bytes[index]),
            b'[' => Some(b']'),
            _ => None,
        };
        if let Some(close) = quote_end {
            index += 1;
            while index < bytes.len() {
                if bytes[index] == close {
                    if bytes.get(index + 1) == Some(&close) && close != b']' {
                        index += 2;
                        continue;
                    }
                    index += 1;
                    break;
                }
                index += 1;
            }
            continue;
        }

        if bytes[index] == b';' && skip_sql_whitespace_and_comments(bytes, index + 1) < bytes.len()
        {
            return Err(rusqlite::Error::InvalidQuery);
        }
        index += 1;
    }

    Ok(())
}

/// Authoritative values a caller observed before mutating, re-read inside the
/// transaction at the single commit point (`#2185`).
///
/// Each dimension is compared on its own so a refused commit can name the
/// authority that moved.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommitBoundary {
    /// `canonical_authority_watermarks.max_i_permission_epoch`.
    pub permission_epoch: u64,
    /// `canonical_authority_watermarks.max_d_fence_generation`.
    pub forget_fence: u64,
    /// CAS revision: `MAX(versions.version_number)` for `memory_id`.
    pub revision: u64,
    /// The memory whose revision watermark is compared.
    pub memory_id: String,
}

/// Why a verified commit was refused.
///
/// One variant per boundary dimension, plus the transport failure when
/// `COMMIT` itself fails.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CommitBoundaryError {
    PermissionEpochMismatch { expected: u64, actual: u64 },
    ForgetFenceMismatch { expected: u64, actual: u64 },
    RevisionMismatch { expected: u64, actual: u64 },
    Storage(StorageError),
}

impl fmt::Display for CommitBoundaryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PermissionEpochMismatch { expected, actual } => write!(
                f,
                "permission epoch advanced from {expected} to {actual} before commit"
            ),
            Self::ForgetFenceMismatch { expected, actual } => write!(
                f,
                "forget fence advanced from {expected} to {actual} before commit"
            ),
            Self::RevisionMismatch { expected, actual } => write!(
                f,
                "revision advanced from {expected} to {actual} before commit"
            ),
            Self::Storage(error) => write!(f, "commit failed: {error:?}"),
        }
    }
}

impl std::error::Error for CommitBoundaryError {}

impl From<StorageError> for CommitBoundaryError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

impl ActiveWriteTx<'_> {
    /// The connection bound to this transaction. Statements executed here
    /// run inside it; there is no second connection to reach.
    ///
    /// Crate-private on purpose: a `&Connection` still admits
    /// `unchecked_transaction()` and `execute_batch("BEGIN ...")`, so handing
    /// it to another crate would let callers bypass the single coordinator.
    pub(crate) fn connection(&self) -> &Connection {
        self.connection
    }

    /// Execute a SQL statement inside the active write transaction.
    pub fn execute<P: Params>(&self, sql: &str, params: P) -> rusqlite::Result<usize> {
        validate_participant_dml_sql(sql)?;
        self.connection.execute(sql, params)
    }

    /// Query one row inside the active write transaction.
    pub fn query_row<T, P, F>(&self, sql: &str, params: P, f: F) -> rusqlite::Result<T>
    where
        P: Params,
        F: FnOnce(&Row<'_>) -> rusqlite::Result<T>,
    {
        validate_participant_dml_sql(sql)?;
        self.connection.query_row(sql, params, f)
    }

    /// Collect rows from a query executed inside the active write transaction.
    ///
    /// The statement is prepared on the connection borrowed by this UoW.
    /// It cannot open another connection or transaction.
    pub fn query_collect<T, P, F>(
        &self,
        sql: &str,
        params: P,
        mut map: F,
    ) -> rusqlite::Result<Vec<T>>
    where
        P: Params,
        F: FnMut(&Row<'_>) -> rusqlite::Result<T>,
    {
        validate_participant_dml_sql(sql)?;

        let mut statement = self.connection.prepare(sql)?;
        let rows = statement.query_map(params, |row| map(row))?;
        rows.collect()
    }

    /// Return the row ID generated by the most recent INSERT.
    pub fn last_insert_rowid(&self) -> i64 {
        self.connection.last_insert_rowid()
    }

    /// Storage participant write: create a `Memory` inside this active UoW
    /// transaction without exposing the underlying SQLite connection.
    pub fn create_memory(
        &mut self,
        memory: Memory,
        scope: &[ScopeRef],
    ) -> Result<(), StorageError> {
        SqliteMemoryStorage::create_memory_in_tx(self, memory, scope)
    }

    /// Storage participant write: commit a `MemoryVersion` inside this active
    /// UoW transaction without exposing the underlying SQLite connection.
    pub fn commit_version(
        &mut self,
        request: CommitRequest,
        scope: &[ScopeRef],
    ) -> Result<CommitReceipt, StorageError> {
        SqliteMemoryStorage::commit_version_in_tx(self, request, scope)
    }

    /// Storage participant write: commit a `MemoryVersion` with explicit
    /// `ContentTrustState` inside this active UoW transaction without exposing
    /// the underlying SQLite connection.
    pub fn commit_version_with_trust(
        &mut self,
        request: CommitRequest,
        trust: ContentTrustState,
        scope: &[ScopeRef],
    ) -> Result<CommitReceipt, StorageError> {
        SqliteMemoryStorage::commit_version_with_trust_in_tx(self, request, trust, scope)
    }

    /// Storage participant write: upsert an FTS5 entry inside this active UoW
    /// transaction without exposing the underlying SQLite connection.
    pub fn upsert_fts5_entry(
        &mut self,
        memory_id: &str,
        version_id: &str,
        content: &str,
        scope: &[ScopeRef],
    ) -> Result<(), StorageError> {
        crate::fts5::upsert_fts5_entry_in_tx(
            self,
            &crate::authority::SqliteDAuthority,
            memory_id,
            version_id,
            content,
            scope,
        )
    }

    /// The single commit point of the unit of work.
    pub fn commit(mut self) -> Result<(), StorageError> {
        self.connection
            .execute_batch("COMMIT")
            .map_err(|_| StorageError::TransactionUnavailable)?;

        self.committed = true;
        Ok(())
    }

    /// The single commit point, guarded by the `#2185` boundary re-check.
    ///
    /// The authoritative permission epoch, forget-fence generation and CAS
    /// revision are re-read inside this transaction. Any difference from
    /// `expected` rolls the transaction back and returns the dimension that
    /// moved, so the caller never commits against stale authority.
    pub fn commit_verified(mut self, expected: CommitBoundary) -> Result<(), CommitBoundaryError> {
        if let Err(refusal) = self.verify_commit_boundary(&expected) {
            return self.rollback_refused_commit(refusal, |connection| {
                connection.execute_batch("ROLLBACK")
            });
        }

        self.connection
            .execute_batch("COMMIT")
            .map_err(|_| StorageError::TransactionUnavailable)?;

        self.committed = true;
        Ok(())
    }

    fn rollback_refused_commit<F>(
        &mut self,
        refusal: CommitBoundaryError,
        rollback: F,
    ) -> Result<(), CommitBoundaryError>
    where
        F: FnOnce(&Connection) -> rusqlite::Result<()>,
    {
        rollback(self.connection)
            .map_err(|_| CommitBoundaryError::Storage(StorageError::TransactionUnavailable))?;
        self.committed = true;
        Err(refusal)
    }

    /// Reads the three boundary dimensions inside the active transaction and
    /// compares them one dimension at a time.
    fn verify_commit_boundary(&self, expected: &CommitBoundary) -> Result<(), CommitBoundaryError> {
        let watermarks = crate::SqliteMemoryStorage::read_watermarks(self.connection)?;

        if watermarks.max_i_permission_epoch != expected.permission_epoch {
            return Err(CommitBoundaryError::PermissionEpochMismatch {
                expected: expected.permission_epoch,
                actual: watermarks.max_i_permission_epoch,
            });
        }

        if watermarks.max_d_fence_generation != expected.forget_fence {
            return Err(CommitBoundaryError::ForgetFenceMismatch {
                expected: expected.forget_fence,
                actual: watermarks.max_d_fence_generation,
            });
        }

        let actual_revision = self.current_revision(&expected.memory_id)?;
        if actual_revision != expected.revision {
            return Err(CommitBoundaryError::RevisionMismatch {
                expected: expected.revision,
                actual: actual_revision,
            });
        }

        Ok(())
    }

    fn current_revision(&self, memory_id: &str) -> Result<u64, CommitBoundaryError> {
        let revision: i64 = self
            .connection
            .query_row(
                "SELECT COALESCE(MAX(version_number), 0) FROM versions WHERE memory_id = ?1",
                params![memory_id],
                |row| row.get(0),
            )
            .map_err(|_| CommitBoundaryError::Storage(StorageError::TransactionUnavailable))?;

        u64::try_from(revision)
            .map_err(|_| CommitBoundaryError::Storage(StorageError::InvalidSchema))
    }
}

impl Drop for ActiveWriteTx<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.connection.execute_batch("ROLLBACK");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SqliteUnitOfWork;
    use rusqlite::Connection;

    #[test]
    fn dropping_uncommitted_write_tx_rolls_back_insert() {
        let mut connection = Connection::open_in_memory().unwrap();

        connection
            .execute_batch(
                "CREATE TABLE uow_rollback_test (
                    id INTEGER PRIMARY KEY
                )",
            )
            .unwrap();

        {
            let tx = SqliteUnitOfWork::begin(&mut connection).unwrap();

            tx.connection()
                .execute("INSERT INTO uow_rollback_test (id) VALUES (1)", [])
                .unwrap();

            let count_inside: i64 = tx
                .connection()
                .query_row("SELECT COUNT(*) FROM uow_rollback_test", [], |row| {
                    row.get(0)
                })
                .unwrap();

            assert_eq!(
                count_inside, 1,
                "the uncommitted insert must be visible inside its transaction"
            );
        }

        let count_after_drop: i64 = connection
            .query_row("SELECT COUNT(*) FROM uow_rollback_test", [], |row| {
                row.get(0)
            })
            .unwrap();

        assert_eq!(
            count_after_drop, 0,
            "dropping an uncommitted ActiveWriteTx must roll back its insert"
        );
    }

    #[test]
    fn begin_with_config_restores_original_busy_timeout_while_transaction_is_active() {
        use super::UowRetryConfig;
        use std::time::Duration;

        let mut connection = Connection::open_in_memory().unwrap();
        let original_timeout = Duration::from_secs(5);

        connection.busy_timeout(original_timeout).unwrap();

        let config = UowRetryConfig {
            max_attempts: 3,
            per_attempt_busy_timeout: Duration::from_millis(10),
            retry_backoff: Duration::from_millis(100),
        };

        let tx = SqliteUnitOfWork::begin_with_config(&mut connection, config).unwrap();

        let actual_timeout_ms: i64 = tx
            .connection()
            .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
            .unwrap();

        assert_eq!(
            actual_timeout_ms, 5_000,
            "successful begin must restore the caller's original busy timeout while the transaction is active"
        );

        tx.commit().unwrap();
    }
}

#[cfg(test)]
mod active_write_tx_guard_tests {
    use super::*;

    #[test]
    fn participant_cannot_control_or_end_the_active_transaction() {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        connection.execute_batch("BEGIN IMMEDIATE").unwrap();
        let tx = ActiveWriteTx {
            connection: &connection,
            committed: false,
        };

        for sql in [
            "COMMIT",
            "ROLLBACK",
            "/* bypass */ COMMIT",
            "-- comment\nROLLBACK",
            "BEGIN IMMEDIATE",
            "SAVEPOINT s1",
            "RELEASE s1",
            "PRAGMA user_version = 1",
            "ATTACH DATABASE ':memory:' AS extra",
            "SELECT 1; COMMIT",
        ] {
            assert!(matches!(
                tx.execute(sql, []),
                Err(rusqlite::Error::InvalidQuery)
            ));
            assert!(!connection.is_autocommit());
            assert_eq!(
                tx.query_row("SELECT 1", [], |row| row.get::<_, i64>(0))
                    .unwrap(),
                1
            );
        }

        for sql in ["COMMIT", "SELECT 1; ROLLBACK"] {
            assert!(matches!(
                tx.query_row(sql, [], |row| row.get::<_, i64>(0)),
                Err(rusqlite::Error::InvalidQuery)
            ));
            assert!(!connection.is_autocommit());
        }

        assert_eq!(
            tx.query_row("SELECT 'COMMIT; ROLLBACK'", [], |row| {
                row.get::<_, String>(0)
            })
            .unwrap(),
            "COMMIT; ROLLBACK"
        );
        assert!(!connection.is_autocommit());

        drop(tx);
        assert!(connection.is_autocommit());
    }
}
#[cfg(test)]
mod commit_boundary_tests {
    use super::{CommitBoundary, CommitBoundaryError};
    use crate::SqliteMemoryStorage;

    fn storage_with_memory(memory_id: &str) -> SqliteMemoryStorage {
        let store = SqliteMemoryStorage::in_memory().expect("in-memory storage");
        store
            .connection
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS commit_boundary_probe (id INTEGER PRIMARY KEY)",
            )
            .unwrap();
        store
            .connection
            .execute(
                "INSERT INTO memories(memory_id, scope_json, memory_json) VALUES (?1, '[]', '{}')",
                [memory_id],
            )
            .unwrap();
        store
    }

    fn boundary(epoch: u64, fence: u64, revision: u64, memory_id: &str) -> CommitBoundary {
        CommitBoundary {
            permission_epoch: epoch,
            forget_fence: fence,
            revision,
            memory_id: memory_id.to_string(),
        }
    }

    fn probe_count(store: &SqliteMemoryStorage) -> i64 {
        store
            .connection
            .query_row("SELECT COUNT(*) FROM commit_boundary_probe", [], |row| {
                row.get(0)
            })
            .unwrap()
    }

    #[test]
    fn permission_epoch_advance_inside_the_transaction_refuses_commit() {
        let mut store = storage_with_memory("m-epoch");
        let tx = store.begin_write().unwrap();

        tx.execute("INSERT INTO commit_boundary_probe (id) VALUES (1)", [])
            .unwrap();
        tx.connection()
            .execute(
                "UPDATE canonical_authority_watermarks
                 SET max_i_permission_epoch = 1 WHERE singleton = 1",
                [],
            )
            .unwrap();

        let outcome = tx.commit_verified(boundary(0, 0, 0, "m-epoch"));
        let visible = probe_count(&store);

        match outcome {
            Err(CommitBoundaryError::PermissionEpochMismatch { expected, actual }) => {
                assert_eq!((expected, actual), (0, 1));
            }
            other => panic!(
                "commit must be refused once PermissionEpoch advanced inside the transaction, \
                 got {other:?}, probe rows visible after the call: {visible}"
            ),
        }

        assert_eq!(
            probe_count(&store),
            0,
            "a refused epoch mismatch must leave the transaction's writes invisible"
        );
    }

    #[test]
    fn forget_fence_advance_inside_the_transaction_refuses_commit() {
        let mut store = storage_with_memory("m-fence");
        let tx = store.begin_write().unwrap();

        tx.execute("INSERT INTO commit_boundary_probe (id) VALUES (1)", [])
            .unwrap();
        tx.connection()
            .execute(
                "UPDATE canonical_authority_watermarks
                 SET max_d_fence_generation = 4 WHERE singleton = 1",
                [],
            )
            .unwrap();

        let outcome = tx.commit_verified(boundary(0, 0, 0, "m-fence"));
        let visible = probe_count(&store);

        match outcome {
            Err(CommitBoundaryError::ForgetFenceMismatch { expected, actual }) => {
                assert_eq!((expected, actual), (0, 4));
            }
            other => panic!(
                "commit must be refused once the ForgetFence watermark advanced inside the \
                 transaction, got {other:?}, probe rows visible after the call: {visible}"
            ),
        }

        assert_eq!(
            probe_count(&store),
            0,
            "a refused fence mismatch must leave the transaction's writes invisible"
        );
    }

    #[test]
    fn revision_mismatch_inside_the_transaction_refuses_commit() {
        let mut store = storage_with_memory("m-rev");
        let tx = store.begin_write().unwrap();

        tx.execute("INSERT INTO commit_boundary_probe (id) VALUES (1)", [])
            .unwrap();
        tx.execute(
            "INSERT INTO versions(version_id, memory_id, version_number, parent_version_id,
                                  scope_json, version_json, commit_sequence)
             VALUES ('v-m-rev-1', 'm-rev', 1, NULL, '[]', '{}', 1)",
            [],
        )
        .unwrap();

        let outcome = tx.commit_verified(boundary(0, 0, 0, "m-rev"));
        let visible = probe_count(&store);

        match outcome {
            Err(CommitBoundaryError::RevisionMismatch { expected, actual }) => {
                assert_eq!((expected, actual), (0, 1));
            }
            other => panic!(
                "commit must be refused once the CAS revision moved away from the expected \
                 revision, got {other:?}, probe rows visible after the call: {visible}"
            ),
        }

        assert_eq!(
            probe_count(&store),
            0,
            "a refused revision mismatch must leave the transaction's writes invisible"
        );
    }

    #[test]
    fn matching_authority_expectations_allow_commit_and_preserve_data() {
        let mut store = storage_with_memory("m-match");
        let tx = store.begin_write().unwrap();

        tx.execute("INSERT INTO commit_boundary_probe (id) VALUES (7)", [])
            .unwrap();
        tx.commit_verified(boundary(0, 0, 0, "m-match")).unwrap();

        let committed_id: i64 = store
            .connection
            .query_row("SELECT id FROM commit_boundary_probe", [], |row| row.get(0))
            .unwrap();
        assert_eq!(committed_id, 7);

        let watermarks = store.canonical_authority_watermarks().unwrap();
        assert_eq!(watermarks.max_i_permission_epoch, 0);
        assert_eq!(watermarks.max_d_fence_generation, 0);
    }

    #[test]
    fn rollback_failure_is_propagated_and_drop_retries_rollback() {
        let mut store = storage_with_memory("m-rollback");
        let mut tx = store.begin_write().unwrap();
        tx.execute("INSERT INTO commit_boundary_probe (id) VALUES (9)", [])
            .unwrap();

        let result = tx.rollback_refused_commit(
            CommitBoundaryError::PermissionEpochMismatch {
                expected: 0,
                actual: 1,
            },
            |_| Err(rusqlite::Error::InvalidQuery),
        );

        assert!(matches!(result, Err(CommitBoundaryError::Storage(_))));
        assert!(
            !tx.committed,
            "failed explicit rollback must leave Drop retry enabled"
        );

        drop(tx);
        assert!(store.connection.is_autocommit());
        assert_eq!(probe_count(&store), 0);
    }

    #[test]
    fn concurrent_mismatches_are_reported_one_dimension_at_a_time() {
        let mut store = storage_with_memory("m-triple");
        let tx = store.begin_write().unwrap();

        tx.connection()
            .execute(
                "UPDATE canonical_authority_watermarks
                 SET max_i_permission_epoch = 1, max_d_fence_generation = 4
                 WHERE singleton = 1",
                [],
            )
            .unwrap();
        tx.execute(
            "INSERT INTO versions(version_id, memory_id, version_number, parent_version_id,
                                  scope_json, version_json, commit_sequence)
             VALUES ('v-m-triple-1', 'm-triple', 1, NULL, '[]', '{}', 2)",
            [],
        )
        .unwrap();

        // All three dimensions moved; the epoch is reported first.
        let outcome = tx.commit_verified(boundary(0, 0, 0, "m-triple"));
        match outcome {
            Err(CommitBoundaryError::PermissionEpochMismatch { expected, actual }) => {
                assert_eq!((expected, actual), (0, 1));
            }
            other => panic!("triple mismatch must report the epoch first, got {other:?}"),
        }

        // Epoch satisfied: the fence is reported next, so the dimensions stay
        // distinguishable instead of collapsing into one generic error.
        let mut store = storage_with_memory("m-triple");
        let tx = store.begin_write().unwrap();
        tx.connection()
            .execute(
                "UPDATE canonical_authority_watermarks
                 SET max_i_permission_epoch = 1, max_d_fence_generation = 4
                 WHERE singleton = 1",
                [],
            )
            .unwrap();
        tx.execute(
            "INSERT INTO versions(version_id, memory_id, version_number, parent_version_id,
                                  scope_json, version_json, commit_sequence)
             VALUES ('v-m-triple-1', 'm-triple', 1, NULL, '[]', '{}', 2)",
            [],
        )
        .unwrap();
        match tx.commit_verified(boundary(1, 0, 0, "m-triple")) {
            Err(CommitBoundaryError::ForgetFenceMismatch { expected, actual }) => {
                assert_eq!((expected, actual), (0, 4));
            }
            other => panic!("mismatch must report the fence once the epoch matches, got {other:?}"),
        }
    }
}
