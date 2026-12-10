//! `RT-01` / `RT-02` evidence: FTS writes run inside the caller's single
//! `ActiveWriteTx` and are gated by `DAuthorityPort`, not by the local Storage
//! Fence projection.

use std::path::Path;
use std::time::Duration;

use memory_domain::{
    CanonicalCommitCursor, ForgetFenceCursor, LifecycleEventCursor, Memory, MemoryLifecycle,
    OpaqueId, PermissionEpoch, ScopeKind, ScopeRef,
};
use memory_storage::{IndexAuthoritySnapshot, MemoryStorage, StorageError};
use memory_storage_sqlite::authority::{DAuthorityPort, SqliteDAuthority};
use memory_storage_sqlite::fts5::{
    advance_fts5_watermark_in_tx, advance_fts5_watermark_with_authority_in_tx,
    erase_and_reindex_in_tx, rebuild_fts5_index_in_tx, upsert_fts5_entry_in_tx,
    Fts5ConsistencyMode, Fts5SearchCompleteness, Fts5SearchRequest, IndexPartitionKind,
    IndexWatermark,
};
use memory_storage_sqlite::uow::{ActiveWriteTx, SqliteUnitOfWork, UowRetryConfig};
use memory_storage_sqlite::{
    AuthoritativeCanonicalFence, CanonicalFenceTargetKind, SqliteMemoryStorage,
};
use rusqlite::Connection;

type UpsertFts5InTx = fn(
    &mut ActiveWriteTx<'_>,
    &dyn DAuthorityPort,
    &str,
    &str,
    &str,
    &[ScopeRef],
) -> Result<(), StorageError>;

type AdvanceWatermarkInTx = fn(&mut ActiveWriteTx<'_>, &IndexWatermark) -> Result<(), StorageError>;

type RebuildFts5InTx =
    fn(&mut ActiveWriteTx<'_>, &dyn DAuthorityPort, &str, i64, i64) -> Result<(), StorageError>;

type EraseAndReindexInTx =
    fn(&mut ActiveWriteTx<'_>, &dyn DAuthorityPort, &[OpaqueId]) -> Result<usize, StorageError>;

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).expect("valid id")
}

fn scope() -> ScopeRef {
    ScopeRef {
        scope_id: id("rt02-scope"),
        scope_kind: ScopeKind::Project,
        namespace_key: "ns-rt02".into(),
    }
}

fn memory(memory_id: &str, scope: &ScopeRef) -> Memory {
    Memory::from_parts_unchecked(
        id(memory_id),
        "note".into(),
        vec![scope.clone()],
        None,
        MemoryLifecycle::Active,
        "standard".into(),
        "normal".into(),
        "2026-12-02T00:00:00Z".into(),
        "2026-12-02T00:00:00Z".into(),
    )
}

fn fence(memory_id: &str) -> AuthoritativeCanonicalFence {
    fence_at(memory_id, 1, 10)
}

fn fence_at(memory_id: &str, generation: u64, cursor: u64) -> AuthoritativeCanonicalFence {
    AuthoritativeCanonicalFence {
        target_kind: CanonicalFenceTargetKind::Memory,
        target_id: id(memory_id),
        memory_id: id(memory_id),
        d_fence_generation: generation,
        d_commit_cursor: cursor,
        i_permission_epoch: 1,
        reason_digest: "rt02-reason-digest".into(),
    }
}

fn temp_db_path(label: &str) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    let unique_id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "uow-atomicity-{label}-{}-{unique_id}.sqlite",
        std::process::id(),
    ));

    remove_db_files(&path);
    path
}

fn remove_db_files(path: &Path) {
    let _ = std::fs::remove_file(path);

    let mut wal_path = path.as_os_str().to_os_string();
    wal_path.push("-wal");
    let _ = std::fs::remove_file(std::path::PathBuf::from(wal_path));

    let mut shm_path = path.as_os_str().to_os_string();
    shm_path.push("-shm");
    let _ = std::fs::remove_file(std::path::PathBuf::from(shm_path));
}

fn count_rows(connection: &Connection, table: &str) -> i64 {
    let sql = format!("SELECT COUNT(*) FROM {table}");
    connection
        .query_row(&sql, [], |row| row.get(0))
        .expect("count rows")
}

fn search_request(query: &str, consistency: Fts5ConsistencyMode) -> Fts5SearchRequest {
    Fts5SearchRequest {
        partition_id: "p".into(),
        query: query.into(),
        limit: 20,
        consistency,
    }
}

#[test]
fn uow_atomicity_rolls_back_fence_and_index_together() {
    let path = temp_db_path("atomicity");
    let scope = scope();
    let mut store = SqliteMemoryStorage::open(&path).expect("open file storage");

    store
        .create_memory(memory("m1", &scope), std::slice::from_ref(&scope))
        .expect("seed m1");
    store
        .create_memory(memory("m2", &scope), std::slice::from_ref(&scope))
        .expect("seed m2");

    let authority = SqliteDAuthority;

    // Inject a failure after both the authoritative fence and a different
    // memory's FTS document have been written in the same transaction.
    {
        let mut tx = store.begin_write().expect("begin rollback transaction");

        authority
            .advance_fence(&mut tx, &fence("m1"))
            .expect("advance D fence");

        upsert_fts5_entry_in_tx(
            &mut tx,
            &authority,
            "m2",
            "v-m2",
            "indexed text",
            std::slice::from_ref(&scope),
        )
        .expect("write m2 FTS document");

        // Transaction-local visibility and drop rollback are asserted inside
        // the crate (`uow.rs` unit test); the rollback itself is verified
        // through an independent connection below.

        assert_eq!(
            upsert_fts5_entry_in_tx(
                &mut tx,
                &authority,
                "m1",
                "v-m1",
                "late",
                std::slice::from_ref(&scope),
            ),
            Err(StorageError::Forgotten)
        );

        // Deliberately do not commit: dropping the active UoW must roll back
        // both the fence and the successful FTS write.
        drop(tx);
    }

    {
        let connection = Connection::open(&path).expect("open read-only verification connection");

        assert_eq!(count_rows(&connection, "authoritative_canonical_fences"), 0);
        assert_eq!(count_rows(&connection, "fts5_documents"), 0);
        assert_eq!(count_rows(&connection, "memories_fts"), 0);
    }

    let response = store
        .search_fts5(
            &search_request("indexed", Fts5ConsistencyMode::NonStrict),
            std::slice::from_ref(&scope),
        )
        .unwrap_or_else(|error| panic!("search after rollback must not fail: {error:?}"));

    assert!(
        response.hits.is_empty(),
        "rolled-back FTS document must not be searchable"
    );

    // Commit control: the same fence and FTS writes must persist when the
    // caller commits the shared transaction.
    {
        let mut tx = store.begin_write().expect("begin commit transaction");

        authority
            .advance_fence(&mut tx, &fence("m1"))
            .expect("advance D fence in commit control");

        upsert_fts5_entry_in_tx(
            &mut tx,
            &authority,
            "m2",
            "v-m2",
            "indexed text",
            std::slice::from_ref(&scope),
        )
        .expect("write m2 FTS document in commit control");

        tx.commit().expect("commit control transaction");
    }

    {
        let connection = Connection::open(&path).expect("open committed verification connection");

        assert_eq!(count_rows(&connection, "authoritative_canonical_fences"), 1);
        assert_eq!(count_rows(&connection, "fts5_documents"), 1);
        assert_eq!(count_rows(&connection, "memories_fts"), 1);
    }

    drop(store);
    remove_db_files(&path);
}

#[test]
fn uow_fts_write_path_requires_active_write_tx() {
    let _: UpsertFts5InTx = upsert_fts5_entry_in_tx;
    let _: AdvanceWatermarkInTx = advance_fts5_watermark_in_tx;
    let _: RebuildFts5InTx = rebuild_fts5_index_in_tx;
    let _: EraseAndReindexInTx = erase_and_reindex_in_tx;

    let path = temp_db_path("visibility");
    let scope = scope();
    let mut store = SqliteMemoryStorage::open(&path).expect("open file storage");

    store
        .create_memory(memory("m1", &scope), std::slice::from_ref(&scope))
        .expect("seed m1");

    let authority = SqliteDAuthority;
    let mut tx = store.begin_write().expect("begin unit of work");

    upsert_fts5_entry_in_tx(
        &mut tx,
        &authority,
        "m1",
        "v-m1",
        "transactional text",
        std::slice::from_ref(&scope),
    )
    .expect("write FTS document in active transaction");

    {
        let connection = Connection::open(&path).expect("open pre-commit reader");
        assert_eq!(
            count_rows(&connection, "fts5_documents"),
            0,
            "uncommitted FTS writes must not be visible to another connection"
        );
    }

    tx.commit().expect("commit unit of work");

    {
        let connection = Connection::open(&path).expect("open post-commit reader");
        assert_eq!(
            count_rows(&connection, "fts5_documents"),
            1,
            "committed FTS write must be visible to another connection"
        );
    }

    drop(store);
    remove_db_files(&path);
}

fn test_uow_retry_config(backoff: Duration) -> UowRetryConfig {
    UowRetryConfig {
        max_attempts: 3,
        per_attempt_busy_timeout: Duration::from_millis(1),
        retry_backoff: backoff,
    }
}

fn read_busy_timeout_ms(connection: &Connection) -> i64 {
    connection
        .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
        .expect("read busy timeout")
}

/// Drops any produced guard so the connection borrow ends before the test
/// inspects the connection again; only the error kind is observed.
fn begin_attempt(connection: &mut Connection, config: UowRetryConfig) -> Result<(), StorageError> {
    SqliteUnitOfWork::begin_with_config(connection, config).map(|_| ())
}

/// A writer initially encounters SQLITE_BUSY. The lock holder releases
/// its transaction while the writer is waiting between attempts.
#[test]
fn uow_begin_retries_and_succeeds_after_lock_release() {
    use std::sync::mpsc;
    use std::thread;

    let path = temp_db_path("retry-success");

    let blocker = Connection::open(&path).expect("open lock holder");
    blocker
        .execute_batch("BEGIN IMMEDIATE;")
        .expect("acquire write lock");

    let (started_tx, started_rx) = mpsc::channel();

    let release_thread = thread::spawn(move || {
        started_rx.recv().expect("writer started");

        // The writer's first attempt uses a 1ms busy timeout and then
        // waits for its configured 100ms retry backoff.
        thread::sleep(Duration::from_millis(10));

        blocker
            .execute_batch("ROLLBACK;")
            .expect("release write lock");
    });

    let worker_path = path.clone();

    let writer_thread = thread::spawn(move || {
        let mut connection = Connection::open(&worker_path).expect("open writer connection");

        // Verify that begin restores the caller's original timeout.
        connection
            .busy_timeout(Duration::from_secs(5))
            .expect("configure original timeout");

        started_tx.send(()).expect("notify writer started");

        let tx = SqliteUnitOfWork::begin_with_config(
            &mut connection,
            test_uow_retry_config(Duration::from_millis(100)),
        )
        .expect("begin succeeds after lock release");

        tx.commit().expect("commit retried transaction");

        assert_eq!(
            read_busy_timeout_ms(&connection),
            5_000,
            "commit must leave the original busy timeout intact"
        );
    });

    writer_thread.join().expect("writer thread succeeds");
    release_thread.join().expect("lock release thread succeeds");

    remove_db_files(&path);
}

/// A continuously held write lock exhausts the configured retry budget.
/// The same connection must remain usable after the lock is released.
#[test]
fn uow_begin_returns_lock_busy_after_retry_exhaustion() {
    let path = temp_db_path("retry-exhausted");

    let blocker = Connection::open(&path).expect("open lock holder");
    blocker
        .execute_batch("BEGIN IMMEDIATE;")
        .expect("acquire write lock");

    let mut connection = Connection::open(&path).expect("open writer");
    connection
        .busy_timeout(Duration::from_secs(5))
        .expect("configure original timeout");

    let result = begin_attempt(
        &mut connection,
        test_uow_retry_config(Duration::from_millis(1)),
    );

    match result {
        Err(StorageError::WriteLockBusy {
            attempts,
            timeout_ms,
        }) => {
            assert_eq!(
                attempts, 3,
                "attempt count must equal the configured upper limit"
            );
            assert_eq!(
                timeout_ms, 5,
                "timeout must include three attempts and two backoffs"
            );
        }
        other => panic!("expected WriteLockBusy, got {other:?}"),
    }

    assert_eq!(
        read_busy_timeout_ms(&connection),
        5_000,
        "failed begin must restore the original busy timeout"
    );

    blocker
        .execute_batch("ROLLBACK;")
        .expect("release write lock");

    // A failed begin must not poison the connection.
    let tx = SqliteUnitOfWork::begin(&mut connection)
        .expect("same connection must begin successfully after lock release");

    tx.commit().expect("commit after retry exhaustion");

    assert_eq!(read_busy_timeout_ms(&connection), 5_000);

    drop(connection);
    drop(blocker);
    remove_db_files(&path);
}

/// SQLITE_ERROR caused by an already-open transaction is not a lock
/// contention error and must fail immediately without retrying.
#[test]
fn uow_begin_does_not_retry_non_busy_sqlite_errors() {
    let path = temp_db_path("retry-non-busy");

    let mut connection = Connection::open(&path).expect("open connection");

    connection
        .busy_timeout(Duration::from_secs(5))
        .expect("configure original timeout");

    connection
        .execute_batch("BEGIN;")
        .expect("open an existing transaction");

    let result = begin_attempt(
        &mut connection,
        test_uow_retry_config(Duration::from_millis(100)),
    );

    assert!(matches!(
        result,
        Err(StorageError::WriteTransactionFailed { attempts: 1 })
    ));

    assert_eq!(
        read_busy_timeout_ms(&connection),
        5_000,
        "non-busy failure must also restore the original busy timeout"
    );

    connection
        .execute_batch("ROLLBACK;")
        .expect("rollback original transaction");

    // The failed nested BEGIN must not poison the connection.
    let tx = SqliteUnitOfWork::begin(&mut connection).expect("connection must remain usable");

    tx.commit().expect("commit subsequent transaction");

    drop(connection);
    remove_db_files(&path);
}

#[test]
fn rt02_stale_when_cursor_advances_without_generation_change() {
    let path = temp_db_path("rt02");
    let scope = scope();
    let mut store = SqliteMemoryStorage::open(&path).expect("open file storage");

    store
        .create_memory(memory("m1", &scope), std::slice::from_ref(&scope))
        .expect("seed m1");

    let initial_watermark = IndexWatermark {
        partition_id: "p".into(),
        partition_kind: IndexPartitionKind::Fts5,
        applied_through: CanonicalCommitCursor::new(1),
        applied_fence_cursor: None,
        permission_epoch: None,
        applied_lifecycle_cursor: Some(LifecycleEventCursor::new(0)),
        index_generation: 7,
        schema_version: Some("2".into()),
        has_gap: false,
    };

    {
        let mut tx = store
            .begin_write()
            .expect("begin initial watermark transaction");
        advance_fts5_watermark_in_tx(&mut tx, &initial_watermark)
            .expect("write initial FTS watermark");
        tx.commit().expect("commit initial watermark");
    }

    {
        let mut tx = store.begin_write().expect("begin D fence transaction");
        SqliteDAuthority
            .advance_fence(&mut tx, &fence_at("m1", 3, 5))
            .expect("advance D fence with cursor 5 and generation 3");
        tx.commit().expect("commit D fence");
    }

    let generation_before: i64 = {
        let connection = Connection::open(&path).expect("open watermark reader");
        connection
            .query_row(
                "SELECT generation FROM fts5_index_watermarks WHERE partition_id = ?1",
                ["p"],
                |row| row.get(0),
            )
            .expect("read watermark generation before cursor catch-up")
    };
    assert_eq!(generation_before, 7);

    assert_eq!(
        store
            .search_fts5(
                &search_request("anything", Fts5ConsistencyMode::Strict),
                std::slice::from_ref(&scope),
            )
            .err(),
        Some(StorageError::StaleVersion),
        "the authoritative cursor advancing from 1 to 5 must make the index stale"
    );

    let generation_after_stale: i64 = {
        let connection = Connection::open(&path).expect("open watermark reader");
        connection
            .query_row(
                "SELECT generation FROM fts5_index_watermarks WHERE partition_id = ?1",
                ["p"],
                |row| row.get(0),
            )
            .expect("read watermark generation after stale search")
    };
    assert_eq!(generation_after_stale, 7);

    let caught_up_watermark = IndexWatermark {
        partition_id: "p".into(),
        partition_kind: IndexPartitionKind::Fts5,
        applied_through: CanonicalCommitCursor::new(5),
        applied_fence_cursor: None,
        permission_epoch: None,
        applied_lifecycle_cursor: Some(LifecycleEventCursor::new(0)),
        index_generation: 7,
        schema_version: Some("2".into()),
        has_gap: false,
    };

    {
        let mut tx = store
            .begin_write()
            .expect("begin watermark catch-up transaction");
        advance_fts5_watermark_with_authority_in_tx(
            &mut tx,
            &caught_up_watermark,
            Some(&IndexAuthoritySnapshot {
                applied_fence_cursor: ForgetFenceCursor::new(3),
                permission_epoch: PermissionEpoch::new(1),
                verified_generation: 7,
                has_gap: false,
            }),
        )
        .expect("advance applied canonical cursor without changing generation");
        tx.commit().expect("commit watermark catch-up");
    }

    let generation_after_catch_up: i64 = {
        let connection = Connection::open(&path).expect("open watermark reader");
        connection
            .query_row(
                "SELECT generation FROM fts5_index_watermarks WHERE partition_id = ?1",
                ["p"],
                |row| row.get(0),
            )
            .expect("read watermark generation after cursor catch-up")
    };
    assert_eq!(generation_after_catch_up, 7);

    let response = store
        .search_fts5(
            &search_request("anything", Fts5ConsistencyMode::Strict),
            std::slice::from_ref(&scope),
        )
        .unwrap_or_else(|error| panic!("caught-up strict search must succeed: {error:?}"));

    assert_eq!(response.completeness, Fts5SearchCompleteness::Complete);

    drop(store);
    remove_db_files(&path);
}
