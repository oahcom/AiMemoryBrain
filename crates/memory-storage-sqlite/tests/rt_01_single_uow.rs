//! RT-01 (`#2180`, `#2181`, `#2182`): D Fence + Storage Projection + the seven
//! Ports inside one unit of work.
//!
//! The gate's own statement of the contract:
//!
//! > One coordinator creates `SqliteUnitOfWork` and opens a single
//! > `BEGIN IMMEDIATE` producing `&mut ActiveWriteTx`; adapters MUST NEVER open
//! > nested transactions, implicit second connections, or commit separately.
//!
//! Fixed write order exercised here:
//! `1. Validate -> 2. Write/Advance D Fence -> 3. Sync Storage Fence Projection
//!  -> 4. Apply fenced Canonical mutation -> 5. Record Index invalidation
//!  -> 6. COMMIT`.
//!
//! Assertions:
//! (a) `five_steps_land_in_one_commit_cursor`
//! (b) `second_begin_inside_the_uow_returns_explicit_error`
//! (c) `failure_at_index_invalidation_rolls_every_table_back`
//! (d) `independent_connection_write_probe_is_rejected_as_busy`
//! (e) `port_writes_are_gated_on_the_uow_handle` plus the `compile_fail`
//!     doctests on `memory_event_store::uow_ports` and
//!     `memory_storage_sqlite::uow_ports`.
//!
//! This file proves the atomicity of the sequence. It does not claim the RT-01
//! gate passes: `check_rt_gates.py --run` decides that.

use memory_storage_sqlite::uow::UowRetryConfig;
use std::path::{Path, PathBuf};
use std::time::Instant;

use memory_domain::{
    CanonicalFenceTargetKind, Memory, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeKind, ScopeRef,
};
use memory_event_store::uow_ports::{
    CanonicalCommitPort, GidDecisionPort, GidParticipantPrepare, GidTerminalDecision,
    GidTerminalVerdict, PublicationDecisionPort, StorageProjectionWrite, UnitOfWorkWriteTx,
};
use memory_storage::{CommitRequest, MemoryStorage, StorageError};
use memory_storage_sqlite::authority::{AdvanceFenceRequest, DAuthorityPort, SqliteDAuthority};
use memory_storage_sqlite::uow::{ActiveWriteTx, SqliteUnitOfWork};
use memory_storage_sqlite::uow_ports::{
    SqliteCanonicalCommit, SqliteGidDecision, SqlitePublicationDecision,
};
use memory_storage_sqlite::vector_index::{SqliteVectorIndex, VectorWatermark};
use memory_storage_sqlite::SqliteMemoryStorage;
use rusqlite::{Connection, ErrorCode};

const PROJECTION_KEY: &str = "rt01-memory-projection";
const PARTITION: &str = "rt01-partition";
const MEMORY_ID: &str = "rt01-memory";

struct Fixture {
    store: SqliteMemoryStorage,
    path: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let mut name = self.path.as_os_str().to_os_string();
            name.push(suffix);
            let _ = std::fs::remove_file(PathBuf::from(name));
        }
    }
}

fn fixture(label: &str) -> Fixture {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "rt01-{label}-{}-{nonce}.sqlite",
        std::process::id()
    ));

    // Schemas the write sequence touches. `SqliteMemoryStorage::open` creates
    // memories/fences/commit tables; projections, the vector index and the GID
    // ledger are created by their own initialisers, before any UoW opens.
    {
        let connection = Connection::open(&path).expect("open setup connection");
        connection
            .execute_batch("PRAGMA journal_mode = WAL;")
            .expect("wal");
        SqliteMemoryStorage::init_projection_schema(&connection).expect("projection schema");
        SqliteMemoryStorage::init_gid_ledger_schema(&connection).expect("gid schema");
    }
    drop(SqliteVectorIndex::open(&path).expect("vector schema"));

    let store = SqliteMemoryStorage::open(&path).expect("open store");
    Fixture { store, path }
}

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).unwrap()
}

fn scope() -> ScopeRef {
    ScopeRef {
        scope_id: id("rt01-scope"),
        scope_kind: ScopeKind::User,
        namespace_key: "user:rt01".to_owned(),
    }
}

fn memory() -> Memory {
    Memory {
        memory_id: id(MEMORY_ID),
        memory_kind: "knowledge".into(),
        scope_refs: vec![scope()],
        current_version_id: None,
        lifecycle_state: MemoryLifecycle::Active,
        retention_class: "default".into(),
        sensitivity: "normal".into(),
        created_at: "now".into(),
        updated_at: "now".into(),
    }
}

fn version() -> MemoryVersion {
    MemoryVersion {
        memory_version_id: id("rt01-memory-v1"),
        memory_id: id(MEMORY_ID),
        version_number: 1,
        parent_version_id: None,
        created_at: "now".into(),
        author_kind: "test".into(),
        change_reason: "rt01".into(),
        claims: vec![],
        entity_refs: vec![],
        relation_refs: vec![],
        source_refs: vec![],
        provenance_refs: vec![],
        content_digest: "rt01-digest".into(),
        schema_version: "1".into(),
    }
}

fn seed(store: &mut SqliteMemoryStorage) {
    store
        .create_memory(memory(), &[scope()])
        .expect("create memory");
    store
        .commit_version(
            CommitRequest {
                memory_id: id(MEMORY_ID),
                expected_current_version: None,
                new_version: version(),
                idempotency_key: "rt01-op1".to_owned(),
                request_digest: "rt01-d1".to_owned(),
            },
            &[scope()],
        )
        .expect("commit version");
}

fn fence_request() -> AdvanceFenceRequest {
    AdvanceFenceRequest {
        target_kind: CanonicalFenceTargetKind::Memory,
        target_id: id(MEMORY_ID),
        memory_id: id(MEMORY_ID),
        reason_digest: "rt01-reason".to_owned(),
    }
}

fn watermark(cursor: u64, fence_generation: u64, epoch: u64) -> VectorWatermark {
    VectorWatermark {
        partition_id: PARTITION.to_owned(),
        applied_through: cursor,
        applied_fence_cursor: fence_generation,
        permission_epoch: epoch,
        verified_generation: fence_generation,
        has_gap: false,
    }
}

fn projection_write(cursor: u64, fence_generation: u64) -> StorageProjectionWrite {
    StorageProjectionWrite {
        projection_key: PROJECTION_KEY.to_owned(),
        generation: fence_generation,
        d_commit_cursor: cursor,
        d_fence_generation: fence_generation,
        payload_digest: "rt01-projection-digest".to_owned(),
        scope: vec![scope()],
    }
}

fn read_i64(connection: &Connection, sql: &str, parameter: &str) -> i64 {
    connection
        .query_row(sql, [parameter], |row| row.get(0))
        .unwrap_or_else(|error| panic!("query {sql}: {error}"))
}

/// A full per-table dump: row counts and contents of everything the sequence
/// touches. Rollback must restore this byte for byte.
fn snapshot(path: &Path) -> String {
    let connection = Connection::open(path).expect("snapshot connection");
    let mut out = String::new();

    for (label, sql) in [
        (
            "authoritative_canonical_fences",
            "SELECT target_kind, target_id, d_fence_generation, d_commit_cursor, i_permission_epoch
             FROM authoritative_canonical_fences ORDER BY target_kind, target_id",
        ),
        (
            "canonical_authority_watermarks",
            "SELECT max_d_fence_generation, max_i_permission_epoch
             FROM canonical_authority_watermarks ORDER BY singleton",
        ),
        (
            "canonical_commit_authority",
            "SELECT max_d_commit_cursor FROM canonical_commit_authority ORDER BY singleton",
        ),
        (
            "storage_projections",
            "SELECT projection_key, generation, d_commit_cursor, d_fence_generation
             FROM storage_projections ORDER BY projection_key",
        ),
        (
            "vector_watermarks",
            "SELECT partition_id, applied_through, applied_fence_cursor, permission_epoch,
                    verified_generation, has_gap
             FROM vector_watermarks ORDER BY partition_id",
        ),
        (
            "memories",
            "SELECT memory_id, memory_json FROM memories ORDER BY memory_id",
        ),
    ] {
        let mut statement = connection.prepare(sql).expect("prepare snapshot");
        let rows: Vec<String> = statement
            .query_map([], |row| {
                let mut values = Vec::new();
                for index in 0..row.as_ref().column_count() {
                    values.push(match row.get::<_, Option<i64>>(index) {
                        Ok(Some(value)) => value.to_string(),
                        _ => row
                            .get::<_, Option<String>>(index)
                            .ok()
                            .flatten()
                            .unwrap_or_else(|| "<null>".to_owned()),
                    });
                }
                Ok(values.join("|"))
            })
            .expect("snapshot rows")
            .collect::<Result<Vec<_>, _>>()
            .expect("collect snapshot");

        out.push_str(&format!("{label} ({} rows)\n", rows.len()));
        for row in rows {
            out.push_str(&row);
            out.push('\n');
        }
    }

    out
}

/// (a) The five steps, on one `ActiveWriteTx`, with the four durable states
/// visible under the same `d_commit_cursor` after the single COMMIT.
#[test]
fn five_steps_land_in_one_commit_cursor() {
    let mut fx = fixture("five-steps");
    seed(&mut fx.store);

    let mut tx = fx.store.begin_write().expect("single BEGIN IMMEDIATE");

    // 1. Validate: the target exists and the scope is allowed.
    let fence = fence_request();

    // 2. Write/Advance D Fence: mint the D commit cursor, then record the
    //    fence against it. The caller supplies no numbers.
    let cursor_before: u64 = Connection::open(&fx.path)
        .expect("pre-tx connection")
        .query_row(
            "SELECT max_d_commit_cursor FROM canonical_commit_authority WHERE singleton = 1",
            [],
            |row| row.get::<_, i64>(0),
        )
        .expect("read pre-tx cursor") as u64;

    let cursor = SqliteCanonicalCommit
        .advance_commit_cursor(&mut tx)
        .expect("advance commit cursor");
    assert_eq!(
        cursor,
        cursor_before + 1,
        "the mint is exactly one step past the persisted D cursor"
    );

    let evidence = SqliteDAuthority
        .advance_fence_for_target_in_tx(&mut tx, &fence)
        .expect("advance D fence");
    assert_eq!(
        evidence.d_commit_cursor, cursor,
        "the fence must be recorded against the cursor just minted"
    );

    // 3. Sync Storage Fence Projection: project exactly what D returned.
    SqlitePublicationDecision
        .record_projection(
            &mut tx,
            &projection_write(evidence.d_commit_cursor, evidence.d_fence_generation),
        )
        .expect("record projection");

    // 4. Apply the fenced Canonical mutation.
    SqliteCanonicalCommit
        .apply_fenced_memory_mutation(&mut tx, &id(MEMORY_ID))
        .expect("apply fenced mutation");

    // 5. Record Index invalidation on the same transaction.
    SqliteVectorIndex::set_watermark(
        &mut tx,
        watermark(
            evidence.d_commit_cursor,
            evidence.d_fence_generation,
            evidence.i_permission_epoch,
        ),
    )
    .expect("record index invalidation");

    // 6. The single COMMIT.
    tx.commit().expect("commit the unit of work");

    // All four states are now visible on an independent connection, and all
    // four agree on one commit cursor.
    let connection = Connection::open(&fx.path).expect("readback connection");

    let fence_cursor = read_i64(
        &connection,
        "SELECT d_commit_cursor FROM authoritative_canonical_fences
         WHERE target_kind = 'Memory' AND target_id = ?1",
        MEMORY_ID,
    );
    let projection_cursor = read_i64(
        &connection,
        "SELECT d_commit_cursor FROM storage_projections WHERE projection_key = ?1",
        PROJECTION_KEY,
    );
    let index_cursor = read_i64(
        &connection,
        "SELECT applied_through FROM vector_watermarks WHERE partition_id = ?1",
        PARTITION,
    );

    assert_eq!(fence_cursor as u64, cursor, "D fence cursor");
    assert_eq!(projection_cursor as u64, cursor, "projection cursor");
    assert_eq!(index_cursor as u64, cursor, "index invalidation cursor");

    let memory_json: String = connection
        .query_row(
            "SELECT memory_json FROM memories WHERE memory_id = ?1",
            [MEMORY_ID],
            |row| row.get(0),
        )
        .expect("read memory");
    let memory: Memory = serde_json::from_str(&memory_json).expect("decode memory");
    assert_eq!(
        memory.lifecycle_state,
        MemoryLifecycle::Forgotten,
        "the canonical mutation must be the one the D fence covers"
    );

    // The fence is the only authority record: nothing was written to the
    // retired legacy projection table.
    let legacy: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM canonical_forget_fences WHERE target_id = ?1",
            [MEMORY_ID],
            |row| row.get(0),
        )
        .expect("count legacy fences");
    assert_eq!(legacy, 0, "no legacy canonical_forget_fences row");
}

/// (b) A second `SqliteUnitOfWork::begin` while the first is open returns an
/// explicit lock error. It never blocks and never reuses the open transaction.
#[test]
fn second_begin_inside_the_uow_returns_explicit_error() {
    let mut fx = fixture("second-begin");
    seed(&mut fx.store);

    let mut tx = fx.store.begin_write().expect("first BEGIN IMMEDIATE");
    SqliteCanonicalCommit
        .advance_commit_cursor(&mut tx)
        .expect("mint cursor");

    let mut second = Connection::open(&fx.path).expect("second connection");
    let started = Instant::now();
    let result = SqliteUnitOfWork::begin_with_config(&mut second, UowRetryConfig::default());
    let elapsed = started.elapsed();

    match result {
        Err(StorageError::WriteLockBusy {
            attempts,
            timeout_ms,
        }) => {
            assert_eq!(attempts, 3, "the bounded retry budget is exhausted");
            assert!(timeout_ms > 0, "the error carries the wait budget");
        }
        Ok(_) => panic!("second begin must not succeed while the first holds the writer"),
        Err(other) => panic!("second begin must fail closed with WriteLockBusy, got {other:?}"),
    }

    assert!(
        elapsed.as_millis() < 2_000,
        "the refusal must be bounded, took {elapsed:?}"
    );

    drop(tx);
}

/// (c) A failure at step 5 rolls every table back to its pre-transaction
/// contents. The D cursor that step 2 minted is gone too: this is a rollback,
/// not "the write never ran".
#[test]
fn failure_at_index_invalidation_rolls_every_table_back() {
    let mut fx = fixture("rollback");
    seed(&mut fx.store);
    let before = snapshot(&fx.path);
    let cursor_before: i64 = Connection::open(&fx.path)
        .expect("pre-tx connection")
        .query_row(
            "SELECT max_d_commit_cursor FROM canonical_commit_authority WHERE singleton = 1",
            [],
            |row| row.get(0),
        )
        .expect("read pre-tx cursor");

    {
        let mut tx = fx.store.begin_write().expect("BEGIN IMMEDIATE");

        let cursor = SqliteCanonicalCommit
            .advance_commit_cursor(&mut tx)
            .expect("advance commit cursor");
        assert_eq!(
            cursor,
            cursor_before as u64 + 1,
            "the mint happened inside the transaction that is about to roll back"
        );
        let evidence = SqliteDAuthority
            .advance_fence_for_target_in_tx(&mut tx, &fence_request())
            .expect("advance D fence");
        SqlitePublicationDecision
            .record_projection(
                &mut tx,
                &projection_write(evidence.d_commit_cursor, evidence.d_fence_generation),
            )
            .expect("record projection");
        SqliteCanonicalCommit
            .apply_fenced_memory_mutation(&mut tx, &id(MEMORY_ID))
            .expect("apply fenced mutation");

        // Step 5 is rejected by the index's own validation: no partition.
        let mut broken = watermark(
            cursor,
            evidence.d_fence_generation,
            evidence.i_permission_epoch,
        );
        broken.partition_id = String::new();
        assert!(
            SqliteVectorIndex::set_watermark(&mut tx, broken).is_err(),
            "step 5 must fail"
        );

        // No commit: dropping the guard rolls back.
    }

    let after = snapshot(&fx.path);
    assert_eq!(
        before, after,
        "every table must be byte-identical to its pre-transaction state"
    );

    let cursor_after: i64 = Connection::open(&fx.path)
        .expect("post-tx connection")
        .query_row(
            "SELECT max_d_commit_cursor FROM canonical_commit_authority WHERE singleton = 1",
            [],
            |row| row.get(0),
        )
        .expect("read post-tx cursor");
    assert_eq!(
        cursor_after, cursor_before,
        "the minted D cursor must be rolled back with the rest of the transaction"
    );
}

/// (d) While the unit of work is open, an independent connection cannot write:
/// SQLite refuses it as busy. There is no second writing connection.
#[test]
fn independent_connection_write_probe_is_rejected_as_busy() {
    let mut fx = fixture("independent-probe");
    seed(&mut fx.store);

    let mut tx = fx.store.begin_write().expect("BEGIN IMMEDIATE");
    SqliteCanonicalCommit
        .advance_commit_cursor(&mut tx)
        .expect("mint cursor");

    let connection = Connection::open(&fx.path).expect("independent connection");
    let result = connection.execute(
        "UPDATE memories SET memory_json = '{}' WHERE memory_id = ?1",
        [MEMORY_ID],
    );

    match result {
        Err(error) => assert_eq!(
            error.sqlite_error_code(),
            Some(ErrorCode::DatabaseBusy),
            "an independent write must be refused as busy, got {error:?}"
        ),
        Ok(changed) => panic!("independent write must not succeed, changed {changed} rows"),
    }

    // Nothing leaked: the row is still the pre-transaction value.
    let unchanged: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE memory_id = ?1 AND memory_json = '{}'",
            [MEMORY_ID],
            |row| row.get(0),
        )
        .expect("count untouched rows");
    assert_eq!(unchanged, 0, "the refused write left no trace");

    drop(tx);
}

/// (e) Positive half of the compile-time assertion: every port write is
/// implemented for the unit-of-work handle, and the bound admits no other
/// write type. The negative half lives in the `compile_fail` doctests named in
/// this module's header.
#[test]
fn port_writes_are_gated_on_the_uow_handle() {
    fn only_the_uow<P, Tx>(_port: &P)
    where
        P: CanonicalCommitPort<Tx>,
        Tx: UnitOfWorkWriteTx + ?Sized,
    {
    }

    only_the_uow::<SqliteCanonicalCommit, ActiveWriteTx<'static>>(&SqliteCanonicalCommit);

    fn projection<P, Tx>(_port: &P)
    where
        P: PublicationDecisionPort<Tx>,
        Tx: UnitOfWorkWriteTx + ?Sized,
    {
    }

    projection::<SqlitePublicationDecision, ActiveWriteTx<'static>>(&SqlitePublicationDecision);

    fn gid<P, Tx>(_port: &P)
    where
        P: GidDecisionPort<Tx>,
        Tx: UnitOfWorkWriteTx + ?Sized,
    {
    }

    gid::<SqliteGidDecision, ActiveWriteTx<'static>>(&SqliteGidDecision);
}

/// GID writes are real (not `Unsupported`) and they land on the caller's
/// transaction, which the port type is the only way to reach.
#[test]
fn gid_decisions_land_on_the_callers_transaction() {
    let mut fx = fixture("gid");
    seed(&mut fx.store);

    {
        let mut tx = fx.store.begin_write().expect("BEGIN IMMEDIATE");
        SqliteGidDecision
            .record_participant_prepare(
                &mut tx,
                &GidParticipantPrepare {
                    gid: "rt01-gid".to_owned(),
                    participant_id: "p1".to_owned(),
                    participant_tuple_digest: "tuple-digest".to_owned(),
                },
            )
            .expect("prepare");
        let cursor = SqliteCanonicalCommit
            .advance_commit_cursor(&mut tx)
            .expect("mint cursor");
        SqliteGidDecision
            .record_terminal_decision(
                &mut tx,
                &GidTerminalDecision {
                    gid: "rt01-gid".to_owned(),
                    decision: GidTerminalVerdict::Commit,
                    decision_authority: "D".to_owned(),
                    d_commit_cursor: cursor,
                },
            )
            .expect("terminal decision");
        tx.commit().expect("commit");
    }

    let replay = fx.store.replay_gid("rt01-gid").expect("replay");
    assert_eq!(replay.participants.len(), 1);
    assert_eq!(
        replay.terminal.expect("terminal record").d_commit_cursor,
        2,
        "the GID decision carries the cursor minted in the same transaction"
    );
}

/// (f) The one-attempt arm of the retry loop. With `max_attempts: 1` the
/// coordinator reports the first `SQLITE_BUSY` as `WriteLockBusy` without
/// sleeping for a backoff and without spending a second attempt.
///
/// This is the policy `SqliteUnitOfWork::begin` derives from the connection's
/// own busy timeout (`config_from_connection`), so the arm is reachable in
/// production and not only through an explicit config.
#[test]
fn single_attempt_config_reports_busy_without_a_second_attempt() {
    use std::time::Duration;

    let mut fx = fixture("single-attempt");
    seed(&mut fx.store);

    // Hold the writer slot the contender will contend for.
    let tx = fx.store.begin_write().expect("BEGIN IMMEDIATE");

    let mut contender = Connection::open(&fx.path).expect("contending connection");
    let original_busy_timeout: i64 = contender
        .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
        .expect("read busy_timeout");

    let per_attempt_ms = 400;
    let backoff_ms = 200;
    let config = UowRetryConfig {
        max_attempts: 1,
        per_attempt_busy_timeout: Duration::from_millis(per_attempt_ms),
        retry_backoff: Duration::from_millis(backoff_ms),
    };

    let started = Instant::now();
    let result = SqliteUnitOfWork::begin_with_config(&mut contender, config);
    let elapsed = started.elapsed();

    let (attempts, timeout_ms) = match result {
        Err(StorageError::WriteLockBusy {
            attempts,
            timeout_ms,
        }) => (attempts, timeout_ms),
        Ok(_) => panic!("the contended begin must not succeed"),
        Err(other) => panic!("contended begin must fail closed with WriteLockBusy, got {other:?}"),
    };
    // The `Err` payload is Copy, so the match above only read `result`; drop it
    // to release its mutable borrow of `contender` before inspecting it.
    drop(result);

    assert_eq!(attempts, 1, "one attempt configured, exactly one spent");
    assert_eq!(
        timeout_ms, per_attempt_ms,
        "a single attempt's budget carries no backoff term"
    );

    // The one attempt really waited out its busy timeout...
    assert!(
        elapsed >= Duration::from_millis(per_attempt_ms),
        "the single attempt must wait its own busy timeout, took {elapsed:?}"
    );
    // ...and nothing else: a second attempt would cost another full attempt
    // plus the backoff, i.e. at least per_attempt + backoff more.
    assert!(
        elapsed < Duration::from_millis(per_attempt_ms * 2),
        "a second attempt would have doubled the wait, took {elapsed:?}"
    );

    // The failed acquisition leaves the contender in autocommit with its
    // caller-configured timeout restored, not the per-attempt one.
    assert!(
        contender.is_autocommit(),
        "a refused begin must not leave a transaction open"
    );
    let restored_busy_timeout: i64 = contender
        .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
        .expect("read restored busy_timeout");
    assert_eq!(
        restored_busy_timeout, original_busy_timeout,
        "the caller's busy timeout must be restored on the failure path"
    );

    drop(tx);
}

/// The `attempts` field in `WriteLockBusy` is the number of attempts actually
/// spent, so an `attempts == 1` under contention means no retry was performed.
/// Pinning both ends of the same code path (1 and 3) keeps that reading honest:
/// the field tracks the configured maximum instead of being constant.
#[test]
fn retry_attempt_count_equals_configured_max_attempts() {
    use std::time::Duration;

    for max_attempts in [1_u32, 3_u32] {
        let mut fx = fixture(&format!("attempts-{max_attempts}"));
        seed(&mut fx.store);

        let tx = fx.store.begin_write().expect("BEGIN IMMEDIATE");
        let mut contender = Connection::open(&fx.path).expect("contending connection");

        let result = SqliteUnitOfWork::begin_with_config(
            &mut contender,
            UowRetryConfig {
                max_attempts,
                per_attempt_busy_timeout: Duration::from_millis(50),
                retry_backoff: Duration::from_millis(10),
            },
        );

        match result {
            Err(StorageError::WriteLockBusy { attempts, .. }) => assert_eq!(
                attempts, max_attempts,
                "configured {max_attempts} attempt(s), the error must report the same count"
            ),
            Ok(_) => panic!("the contended begin must not succeed (max_attempts={max_attempts})"),
            Err(other) => panic!(
                "contended begin must fail closed with WriteLockBusy, got {other:?} \
                 (max_attempts={max_attempts})"
            ),
        }

        drop(tx);
    }
}
