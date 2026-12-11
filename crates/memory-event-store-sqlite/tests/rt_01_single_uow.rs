use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use memory_domain::{Memory, MemoryLifecycle, OpaqueId, ScopeKind, ScopeRef};
use memory_event_store::uow_ports::{
    CanonicalCommitPort, CompileOutboxPort, EventAcceptanceDraft, EventAcceptancePort,
    GidDecisionPort, GidParticipantPrepare, GidTerminalDecision, GidTerminalVerdict,
    PublicationDecisionPort, StorageProjectionWrite,
};
use memory_event_store::EventClassification;
use memory_event_store_sqlite::{SqliteCompileOutbox, SqliteEventAcceptance, SqliteEventStore};
use memory_storage::MemoryStorage;
use memory_storage_sqlite::authority::{AdvanceFenceRequest, DAuthorityPort, SqliteDAuthority};
use memory_storage_sqlite::uow_ports::{
    SqliteCanonicalCommit, SqliteGidDecision, SqlitePublicationDecision,
};
use memory_storage_sqlite::vector_index::{SqliteVectorIndex, VectorWatermark};
use memory_storage_sqlite::{CanonicalFenceTargetKind, SqliteMemoryStorage};
use rusqlite::Connection;

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).expect("valid opaque ID")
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
        memory_id: id("rt01-memory"),
        memory_kind: "note".to_owned(),
        scope_refs: vec![scope()],
        current_version_id: None,
        lifecycle_state: MemoryLifecycle::Active,
        retention_class: "default".to_owned(),
        sensitivity: "normal".to_owned(),
        created_at: "2026-12-04T00:00:00Z".to_owned(),
        updated_at: "2026-12-04T00:00:00Z".to_owned(),
    }
}

fn draft() -> EventAcceptanceDraft {
    let envelope = memory_event_store::EventEnvelope {
        event_kind: "observation".to_owned(),
        source_type: "test".to_owned(),
        source_id: id("rt01-source"),
        producer_actor_ref: id("rt01-actor"),
        scope_refs: vec![scope()],
        event_time: None,
        payload_ref: "payload://rt01-source".to_owned(),
        payload_digest: "rt01-payload-digest".to_owned(),
        classification: EventClassification::Observed,
        idempotency_key: "rt01-idempotency".to_owned(),
        retention_class: "default".to_owned(),
        correlation_id: id("rt01-correlation"),
    };

    EventAcceptanceDraft {
        producer_actor_ref: envelope.producer_actor_ref.as_str().to_owned(),
        idempotency_key: envelope.idempotency_key.clone(),
        payload_digest: envelope.payload_digest.clone(),
        envelope_json: serde_json::to_string(&envelope).expect("serialize envelope"),
        scope_json: serde_json::to_string(&envelope.scope_refs).expect("serialize scope"),
    }
}

struct Fixture {
    path: PathBuf,
    storage: SqliteMemoryStorage,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "rt01-{label}-{}-{nonce}.sqlite",
            std::process::id()
        ));

        let storage = SqliteMemoryStorage::open(&path).expect("open storage");
        let _event_store = SqliteEventStore::open(&path).expect("initialize event schema");

        {
            let connection = Connection::open(&path).expect("open schema connection");
            SqliteMemoryStorage::init_projection_schema(&connection)
                .expect("initialize projection schema");
            SqliteMemoryStorage::init_gid_ledger_schema(&connection)
                .expect("initialize GID schema");
        }

        drop(SqliteVectorIndex::open(&path).expect("initialize vector schema"));

        Self { path, storage }
    }

    fn readback(&self) -> Connection {
        Connection::open(&self.path).expect("open independent readback")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let mut name = self.path.as_os_str().to_os_string();
            name.push(suffix);
            let _ = std::fs::remove_file(PathBuf::from(name));
        }
    }
}

fn count(connection: &Connection, table: &str) -> i64 {
    assert!(matches!(table, "accepted_events" | "compile_outbox"));
    connection
        .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .expect("count rows")
}

#[test]
fn seven_ports_share_one_active_write_transaction() {
    let mut fixture = Fixture::new("seven-ports");

    fixture
        .storage
        .create_memory(memory(), &[scope()])
        .expect("seed memory before opening the UoW");

    let draft = draft();
    let authority = SqliteDAuthority;
    let event_acceptance = SqliteEventAcceptance;
    let compile_outbox = SqliteCompileOutbox;
    let canonical_commit = SqliteCanonicalCommit;
    let publication = SqlitePublicationDecision;
    let gid = SqliteGidDecision;

    let mut tx = fixture.storage.begin_write().expect("begin one UoW");

    let event_row = event_acceptance
        .accept_event(&mut tx, &draft)
        .expect("accept event");

    let outbox_row = compile_outbox
        .enqueue_compile(&mut tx, event_row)
        .expect("enqueue compile");

    let d_commit_cursor = canonical_commit
        .advance_commit_cursor(&mut tx)
        .expect("advance D commit cursor");

    let fence = authority
        .advance_fence_for_target_in_tx(
            &mut tx,
            &AdvanceFenceRequest {
                target_kind: CanonicalFenceTargetKind::Memory,
                target_id: id("rt01-memory"),
                memory_id: id("rt01-memory"),
                reason_digest: "rt01-fence-reason".to_owned(),
            },
        )
        .expect("advance D fence in the same transaction");

    assert_eq!(fence.d_fence_generation, 1);

    canonical_commit
        .apply_fenced_memory_mutation(&mut tx, &id("rt01-memory"))
        .expect("apply mutation only after D fence");

    publication
        .record_projection(
            &mut tx,
            &StorageProjectionWrite {
                projection_key: "rt01-projection".to_owned(),
                generation: 1,
                d_commit_cursor,
                d_fence_generation: 1,
                payload_digest: "rt01-projection-digest".to_owned(),
                scope: vec![scope()],
            },
        )
        .expect("record projection");

    gid.record_participant_prepare(
        &mut tx,
        &GidParticipantPrepare {
            gid: "rt01-gid".to_owned(),
            participant_id: "rt01-participant".to_owned(),
            participant_tuple_digest: "rt01-participant-digest".to_owned(),
        },
    )
    .expect("record GID participant prepare");

    gid.record_terminal_decision(
        &mut tx,
        &GidTerminalDecision {
            gid: "rt01-gid".to_owned(),
            decision: GidTerminalVerdict::Commit,
            decision_authority: "rt01-test-authority".to_owned(),
            d_commit_cursor,
        },
    )
    .expect("record GID terminal decision");

    SqliteVectorIndex::set_watermark(
        &mut tx,
        VectorWatermark {
            partition_id: "rt01-vector".to_owned(),
            applied_through: d_commit_cursor,
            applied_fence_cursor: fence.d_fence_generation,
            permission_epoch: fence.i_permission_epoch,
            verified_generation: 1,
            has_gap: false,
        },
    )
    .expect("write vector watermark in the same transaction");

    tx.commit().expect("commit the single UoW");

    let readback = fixture.readback();

    assert_eq!(
        readback
            .query_row(
                "SELECT COUNT(*) FROM accepted_events WHERE event_row = ?1",
                [event_row],
                |row| row.get::<_, i64>(0),
            )
            .expect("read accepted event"),
        1
    );
    assert_eq!(
        readback
            .query_row(
                "SELECT COUNT(*) FROM compile_outbox
                 WHERE event_row = ?1 AND outbox_row = ?2",
                rusqlite::params![event_row, outbox_row],
                |row| row.get::<_, i64>(0),
            )
            .expect("read outbox row"),
        1
    );
    assert_eq!(count(&readback, "accepted_events"), 1);
    assert_eq!(count(&readback, "compile_outbox"), 1);

    let fence_count: i64 = readback
        .query_row(
            "SELECT COUNT(*) FROM authoritative_canonical_fences
             WHERE target_kind = 'Memory' AND target_id = 'rt01-memory'
               AND d_fence_generation = 1",
            [],
            |row| row.get(0),
        )
        .expect("read D fence");
    assert_eq!(fence_count, 1);
}

#[test]
fn event_acceptance_and_outbox_replay_preserve_original_rows() {
    let mut fixture = Fixture::new("replay");
    let draft = draft();

    let (original_event_row, original_outbox_row) = {
        let mut tx = fixture.storage.begin_write().expect("begin first UoW");
        let event_row = SqliteEventAcceptance
            .accept_event(&mut tx, &draft)
            .expect("first acceptance");
        let outbox_row = SqliteCompileOutbox
            .enqueue_compile(&mut tx, event_row)
            .expect("first enqueue");
        tx.commit().expect("commit first UoW");
        (event_row, outbox_row)
    };

    {
        let mut tx = fixture.storage.begin_write().expect("begin replay UoW");
        let event_row = SqliteEventAcceptance
            .accept_event(&mut tx, &draft)
            .expect("idempotent acceptance replay");
        assert_eq!(event_row, original_event_row);

        let outbox_row = SqliteCompileOutbox
            .enqueue_compile(&mut tx, event_row)
            .expect("idempotent outbox replay");
        assert_eq!(outbox_row, original_outbox_row);

        tx.commit().expect("commit replay UoW");
    }

    let readback = fixture.readback();
    assert_eq!(count(&readback, "accepted_events"), 1);
    assert_eq!(count(&readback, "compile_outbox"), 1);
}

#[test]
fn missing_event_cannot_create_compile_outbox() {
    let mut fixture = Fixture::new("missing-event");
    let mut tx = fixture.storage.begin_write().expect("begin UoW");

    assert!(SqliteCompileOutbox
        .enqueue_compile(&mut tx, i64::MAX)
        .is_err());

    drop(tx);

    let readback = fixture.readback();
    assert_eq!(count(&readback, "accepted_events"), 0);
    assert_eq!(count(&readback, "compile_outbox"), 0);
}

#[test]
fn rollback_discards_rows_and_preserves_authority_singletons() {
    let mut fixture = Fixture::new("rollback");
    let draft = draft();

    {
        let mut tx = fixture.storage.begin_write().expect("begin UoW");
        let event_row = SqliteEventAcceptance
            .accept_event(&mut tx, &draft)
            .expect("accept event");
        SqliteCompileOutbox
            .enqueue_compile(&mut tx, event_row)
            .expect("enqueue outbox");

        SqliteCanonicalCommit
            .advance_commit_cursor(&mut tx)
            .expect("advance cursor inside transaction");

        // Dropping the active transaction rolls every write back.
    }

    let readback = fixture.readback();
    assert_eq!(count(&readback, "accepted_events"), 0);
    assert_eq!(count(&readback, "compile_outbox"), 0);

    let fence_generation: i64 = readback
        .query_row(
            "SELECT max_d_fence_generation
             FROM canonical_authority_watermarks WHERE singleton = 1",
            [],
            |row| row.get(0),
        )
        .expect("read authority watermark singleton");
    let commit_cursor: i64 = readback
        .query_row(
            "SELECT max_d_commit_cursor
             FROM canonical_commit_authority WHERE singleton = 1",
            [],
            |row| row.get(0),
        )
        .expect("read commit authority singleton");

    assert_eq!(fence_generation, 0);
    assert_eq!(commit_cursor, 0);
}

#[test]
fn active_write_tx_rejects_nested_transaction_control() {
    let mut storage = SqliteMemoryStorage::in_memory().expect("create in-memory storage");
    let tx = storage.begin_write().expect("begin outer UoW");

    for sql in [
        "BEGIN",
        "begin immediate",
        "COMMIT",
        "END",
        "ROLLBACK",
        "SAVEPOINT nested",
        "RELEASE nested",
        "-- comment\nBEGIN IMMEDIATE",
        "/* comment */ COMMIT",
        "SELECT 1; BEGIN",
    ] {
        assert_eq!(tx.execute(sql, []), Err(rusqlite::Error::InvalidQuery));
        assert_eq!(
            tx.query_row(sql, [], |_| Ok(())),
            Err(rusqlite::Error::InvalidQuery)
        );
        assert_eq!(
            tx.query_collect(sql, [], |_| Ok(())),
            Err(rusqlite::Error::InvalidQuery)
        );
    }

    tx.execute(
        "CREATE TABLE IF NOT EXISTS rt01_nested_tx_probe (id INTEGER PRIMARY KEY)",
        [],
    )
    .expect("outer transaction remains active");
    tx.commit().expect("commit outer transaction");
}

#[test]
fn all_seven_ports_share_one_active_write_tx_and_roll_back_together() {
    use memory_storage::StorageError;
    use memory_storage_sqlite::uow::{SqliteUnitOfWork, UowRetryConfig};

    let mut fixture = Fixture::new("seven-ports-rollback");
    fixture
        .storage
        .create_memory(memory(), &[scope()])
        .expect("seed memory");

    let draft = draft();
    let authority = SqliteDAuthority;
    let event_acceptance = SqliteEventAcceptance;
    let compile_outbox = SqliteCompileOutbox;
    let canonical_commit = SqliteCanonicalCommit;
    let publication = SqlitePublicationDecision;
    let gid = SqliteGidDecision;

    // The second connection cannot start a competing write transaction.
    let mut tx = fixture.storage.begin_write().expect("begin one UoW");
    let mut second = Connection::open(&fixture.path).expect("open competing connection");
    assert!(matches!(
        SqliteUnitOfWork::begin_with_config(&mut second, UowRetryConfig::default()),
        Err(StorageError::WriteLockBusy { .. })
    ));
    assert!(matches!(
        tx.execute("SAVEPOINT x", []),
        Err(rusqlite::Error::InvalidQuery)
    ));

    let event_row = event_acceptance
        .accept_event(&mut tx, &draft)
        .expect("accept event");
    compile_outbox
        .enqueue_compile(&mut tx, event_row)
        .expect("enqueue compile");
    let d_commit_cursor = canonical_commit
        .advance_commit_cursor(&mut tx)
        .expect("advance D commit cursor");
    let fence = authority
        .advance_fence_for_target_in_tx(
            &mut tx,
            &AdvanceFenceRequest {
                target_kind: CanonicalFenceTargetKind::Memory,
                target_id: id("rt01-memory"),
                memory_id: id("rt01-memory"),
                reason_digest: "rt01-fence-reason".to_owned(),
            },
        )
        .expect("advance D fence");
    canonical_commit
        .apply_fenced_memory_mutation(&mut tx, &id("rt01-memory"))
        .expect("apply mutation");
    publication
        .record_projection(
            &mut tx,
            &StorageProjectionWrite {
                projection_key: "rt01-projection".to_owned(),
                generation: 1,
                d_commit_cursor,
                d_fence_generation: 1,
                payload_digest: "rt01-projection-digest".to_owned(),
                scope: vec![scope()],
            },
        )
        .expect("record projection");
    gid.record_participant_prepare(
        &mut tx,
        &GidParticipantPrepare {
            gid: "rt01-gid".to_owned(),
            participant_id: "rt01-participant".to_owned(),
            participant_tuple_digest: "rt01-participant-digest".to_owned(),
        },
    )
    .expect("record GID prepare");
    gid.record_terminal_decision(
        &mut tx,
        &GidTerminalDecision {
            gid: "rt01-gid".to_owned(),
            decision: GidTerminalVerdict::Commit,
            decision_authority: "rt01-test-authority".to_owned(),
            d_commit_cursor,
        },
    )
    .expect("record GID terminal");

    {
        assert!(
            d_commit_cursor > 0,
            "D commit cursor must be non-zero before inducing vector failure"
        );
        assert!(
            fence.d_fence_generation > 0,
            "D fence generation must be non-zero before inducing vector failure"
        );

        let accepted_events: i64 = tx
            .query_row("SELECT COUNT(*) FROM accepted_events", [], |row| row.get(0))
            .expect("query staged accepted events");
        assert_eq!(
            accepted_events, 1,
            "accepted event must be visible inside tx"
        );

        let compile_outbox: i64 = tx
            .query_row("SELECT COUNT(*) FROM compile_outbox", [], |row| row.get(0))
            .expect("query staged compile outbox");
        assert_eq!(
            compile_outbox, 1,
            "compile outbox must be visible inside tx"
        );

        let authoritative_canonical_fences: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM authoritative_canonical_fences",
                [],
                |row| row.get(0),
            )
            .expect("query staged canonical fences");
        assert_eq!(
            authoritative_canonical_fences, 1,
            "canonical fence must be visible inside tx"
        );

        let max_d_fence_generation: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(max_d_fence_generation), 0)
             FROM canonical_authority_watermarks",
                [],
                |row| row.get(0),
            )
            .expect("query canonical authority watermark");
        assert!(
            max_d_fence_generation > 0,
            "canonical authority watermark must be advanced inside tx"
        );

        let max_d_commit_cursor: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(max_d_commit_cursor), 0)
             FROM canonical_commit_authority",
                [],
                |row| row.get(0),
            )
            .expect("query canonical commit authority");
        assert!(
            max_d_commit_cursor > 0,
            "canonical commit authority must be advanced inside tx"
        );

        let storage_projections: i64 = tx
            .query_row("SELECT COUNT(*) FROM storage_projections", [], |row| {
                row.get(0)
            })
            .expect("query staged storage projections");
        assert_eq!(
            storage_projections, 1,
            "storage projection must be visible inside tx"
        );

        let staged_memory_json: String = tx
            .query_row(
                "SELECT memory_json FROM memories WHERE memory_id = ?1",
                ["rt01-memory"],
                |row| row.get(0),
            )
            .expect("query staged memory JSON");
        let staged_memory: Memory =
            serde_json::from_str::<Memory>(&staged_memory_json).expect("decode staged memory JSON");
        assert_eq!(
            staged_memory.lifecycle_state,
            MemoryLifecycle::Forgotten,
            "staged memory mutation must be Forgotten"
        );

        let gid_participants: i64 = tx
            .query_row("SELECT COUNT(*) FROM gid_participants", [], |row| {
                row.get(0)
            })
            .expect("query staged GID participants");
        assert_eq!(
            gid_participants, 1,
            "GID participant must be visible inside tx"
        );

        let gid_terminal_decisions: i64 = tx
            .query_row("SELECT COUNT(*) FROM gid_terminal_decisions", [], |row| {
                row.get(0)
            })
            .expect("query staged GID terminal decisions");
        assert_eq!(
            gid_terminal_decisions, 1,
            "GID terminal decision must be visible inside tx"
        );
    }

    assert!(SqliteVectorIndex::set_watermark(
        &mut tx,
        VectorWatermark {
            partition_id: String::new(),
            applied_through: d_commit_cursor,
            applied_fence_cursor: fence.d_fence_generation,
            permission_epoch: fence.i_permission_epoch,
            verified_generation: 1,
            has_gap: false,
        },
    )
    .is_err());

    // Dropping the failed transaction must roll back every port's writes.
    drop(tx);
    drop(second);

    let conn = fixture.readback();
    assert_eq!(count(&conn, "accepted_events"), 0);
    assert_eq!(count(&conn, "compile_outbox"), 0);
    assert_eq!(
        conn.query_row(
            "SELECT COUNT(*) FROM authoritative_canonical_fences",
            [],
            |row| row.get::<_, i64>(0),
        )
        .expect("count fences"),
        0
    );
    assert_eq!(
        conn.query_row(
            "SELECT max_d_fence_generation FROM canonical_authority_watermarks",
            [],
            |row| row.get::<_, i64>(0),
        )
        .expect("read D fence watermark"),
        0
    );
    assert_eq!(
        conn.query_row(
            "SELECT max_d_commit_cursor FROM canonical_commit_authority",
            [],
            |row| row.get::<_, i64>(0),
        )
        .expect("read D commit cursor"),
        0
    );
    assert_eq!(
        conn.query_row("SELECT COUNT(*) FROM storage_projections", [], |row| row
            .get::<_, i64>(0),)
            .expect("count projections"),
        0
    );

    let memory_json: String = conn
        .query_row(
            "SELECT memory_json FROM memories WHERE memory_id = 'rt01-memory'",
            [],
            |row| row.get(0),
        )
        .expect("read seeded memory");
    let stored_memory: Memory = serde_json::from_str(&memory_json).expect("decode seeded memory");
    assert_eq!(stored_memory.lifecycle_state, MemoryLifecycle::Active);

    assert_eq!(
        conn.query_row("SELECT COUNT(*) FROM gid_participants", [], |row| row
            .get::<_, i64>(0),)
            .expect("count gid_participants"),
        0
    );
    assert_eq!(
        conn.query_row("SELECT COUNT(*) FROM gid_terminal_decisions", [], |row| row
            .get::<_, i64>(0),)
            .expect("count gid_terminal_decisions"),
        0
    );
    assert_eq!(
        conn.query_row("SELECT COUNT(*) FROM vector_watermarks", [], |row| row
            .get::<_, i64>(0),)
            .expect("count vector_watermarks"),
        0
    );
    drop(conn);

    // The same seven-port operation succeeds and commits with a valid vector partition.
    let mut tx = fixture.storage.begin_write().expect("begin positive UoW");
    let event_row = event_acceptance
        .accept_event(&mut tx, &draft)
        .expect("accept event");
    compile_outbox
        .enqueue_compile(&mut tx, event_row)
        .expect("enqueue compile");
    let d_commit_cursor = canonical_commit
        .advance_commit_cursor(&mut tx)
        .expect("advance D commit cursor");
    let fence = authority
        .advance_fence_for_target_in_tx(
            &mut tx,
            &AdvanceFenceRequest {
                target_kind: CanonicalFenceTargetKind::Memory,
                target_id: id("rt01-memory"),
                memory_id: id("rt01-memory"),
                reason_digest: "rt01-fence-reason".to_owned(),
            },
        )
        .expect("advance D fence");
    canonical_commit
        .apply_fenced_memory_mutation(&mut tx, &id("rt01-memory"))
        .expect("apply mutation");
    publication
        .record_projection(
            &mut tx,
            &StorageProjectionWrite {
                projection_key: "rt01-projection".to_owned(),
                generation: 1,
                d_commit_cursor,
                d_fence_generation: 1,
                payload_digest: "rt01-projection-digest".to_owned(),
                scope: vec![scope()],
            },
        )
        .expect("record projection");
    gid.record_participant_prepare(
        &mut tx,
        &GidParticipantPrepare {
            gid: "rt01-gid".to_owned(),
            participant_id: "rt01-participant".to_owned(),
            participant_tuple_digest: "rt01-participant-digest".to_owned(),
        },
    )
    .expect("record GID prepare");
    gid.record_terminal_decision(
        &mut tx,
        &GidTerminalDecision {
            gid: "rt01-gid".to_owned(),
            decision: GidTerminalVerdict::Commit,
            decision_authority: "rt01-test-authority".to_owned(),
            d_commit_cursor,
        },
    )
    .expect("record GID terminal");
    SqliteVectorIndex::set_watermark(
        &mut tx,
        VectorWatermark {
            partition_id: "rt01-vector".to_owned(),
            applied_through: d_commit_cursor,
            applied_fence_cursor: fence.d_fence_generation,
            permission_epoch: fence.i_permission_epoch,
            verified_generation: 1,
            has_gap: false,
        },
    )
    .expect("write vector watermark");
    tx.commit().expect("commit positive UoW");

    let conn = fixture.readback();
    assert_eq!(count(&conn, "accepted_events"), 1);
    assert_eq!(count(&conn, "compile_outbox"), 1);
    assert_eq!(
        conn.query_row(
            "SELECT COUNT(*) FROM authoritative_canonical_fences",
            [],
            |row| row.get::<_, i64>(0),
        )
        .expect("count fences"),
        1
    );
    assert!(
        conn.query_row(
            "SELECT max_d_fence_generation FROM canonical_authority_watermarks",
            [],
            |row| row.get::<_, i64>(0),
        )
        .expect("read D fence watermark")
            > 0
    );
    assert!(
        conn.query_row(
            "SELECT max_d_commit_cursor FROM canonical_commit_authority",
            [],
            |row| row.get::<_, i64>(0),
        )
        .expect("read D commit cursor")
            > 0
    );
    assert_eq!(
        conn.query_row("SELECT COUNT(*) FROM storage_projections", [], |row| row
            .get::<_, i64>(0),)
            .expect("count projections"),
        1
    );
    assert_eq!(
        conn.query_row("SELECT COUNT(*) FROM gid_participants", [], |row| row
            .get::<_, i64>(0),)
            .expect("count gid_participants"),
        1
    );
    assert_eq!(
        conn.query_row("SELECT COUNT(*) FROM gid_terminal_decisions", [], |row| row
            .get::<_, i64>(0),)
            .expect("count gid_terminal_decisions"),
        1
    );
    assert_eq!(
        conn.query_row("SELECT COUNT(*) FROM vector_watermarks", [], |row| row
            .get::<_, i64>(0),)
            .expect("count vector_watermarks"),
        1
    );
}
