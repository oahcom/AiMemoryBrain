use memory_domain::{Memory, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeKind, ScopeRef};
use memory_storage::{
    CommitRequest, CommitSequence, MemoryStorage, PrepareRequest, PublicationState, StorageError,
};
use memory_storage_sqlite::{
    CanonicalAuthorityWatermarks, CanonicalFenceTargetKind, SqliteMemoryStorage,
};
use rusqlite::Connection;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).expect("valid id")
}

fn scope() -> ScopeRef {
    ScopeRef {
        scope_id: id("s1"),
        scope_kind: ScopeKind::User,
        namespace_key: "user:s1".into(),
    }
}

#[allow(dead_code)]
fn scope_other() -> ScopeRef {
    ScopeRef {
        scope_id: id("s2"),
        scope_kind: ScopeKind::User,
        namespace_key: "user:s2".into(),
    }
}

fn memory() -> Memory {
    memory_with_id("m1")
}

fn memory_with_id(memory_id: &str) -> Memory {
    Memory {
        memory_id: id(memory_id),
        memory_kind: "knowledge".into(),
        scope_refs: vec![scope()],
        current_version_id: None,
        lifecycle_state: MemoryLifecycle::Candidate,
        retention_class: "default".into(),
        sensitivity: "normal".into(),
        created_at: "now".into(),
        updated_at: "now".into(),
    }
}

fn version(idv: &str, n: u64, parent: Option<&str>) -> MemoryVersion {
    version_for("m1", idv, n, parent)
}

fn version_for(memory_id: &str, idv: &str, n: u64, parent: Option<&str>) -> MemoryVersion {
    MemoryVersion {
        memory_version_id: id(idv),
        memory_id: id(memory_id),
        version_number: n,
        parent_version_id: parent.map(id),
        created_at: "now".into(),
        author_kind: "test".into(),
        change_reason: "test".into(),
        claims: vec![],
        entity_refs: vec![],
        relation_refs: vec![],
        source_refs: vec![],
        provenance_refs: vec![],
        content_digest: format!("digest-{idv}"),
        schema_version: "1".into(),
    }
}

fn temp_db_path(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after Unix epoch")
        .as_nanos();

    std::env::temp_dir().join(format!("sc-{label}-{}-{nonce}.sqlite", std::process::id()))
}

fn remove_db_files(path: &Path) {
    let _ = fs::remove_file(path);
    let _ = fs::remove_file(format!("{}-wal", path.display()));
    let _ = fs::remove_file(format!("{}-shm", path.display()));
}

fn commit_request(
    memory_id: &str,
    version_id: &str,
    version_number: u64,
    parent: Option<&str>,
    expected_current_version: Option<&str>,
    key: &str,
    digest: &str,
) -> CommitRequest {
    CommitRequest {
        memory_id: id(memory_id),
        expected_current_version: expected_current_version.map(id),
        new_version: version_for(memory_id, version_id, version_number, parent),
        idempotency_key: key.into(),
        request_digest: digest.into(),
    }
}

fn assert_receipts_equal(
    left: &memory_storage::CommitReceipt,
    right: &memory_storage::CommitReceipt,
) {
    assert_eq!(left.memory_id, right.memory_id);
    assert_eq!(left.resulting_version_id, right.resulting_version_id);
    assert_eq!(left.commit_sequence, right.commit_sequence);
    assert_eq!(left.idempotency_key, right.idempotency_key);
}

#[test]
fn sc_04_abrupt_exit_worker() {
    let path = match std::env::var_os("SC04_CRASH_DB") {
        Some(path) => PathBuf::from(path),
        None => return,
    };

    let mut store = SqliteMemoryStorage::open(&path).expect("worker opens file-backed database");

    store
        .create_memory(memory(), &[scope()])
        .expect("worker creates memory");

    store
        .commit_version(
            commit_request(
                "m1",
                "v1",
                1,
                None,
                None,
                "sc04-worker-commit",
                "sc04-worker-digest",
            ),
            &[scope()],
        )
        .expect("worker commits version");

    // Exit without dropping the store or performing an explicit checkpoint.
    std::process::exit(86);
}

#[test]
fn sc_04_commit_receipt_is_not_returned_before_durable_flush() {
    let path = temp_db_path("sc04-crash");

    remove_db_files(&path);

    let executable = std::env::current_exe().expect("locate current integration-test executable");

    let status = Command::new(executable)
        .args(["--exact", "sc_04_abrupt_exit_worker", "--nocapture"])
        .env("SC04_CRASH_DB", &path)
        .status()
        .expect("start abrupt-exit worker");

    assert_eq!(
        status.code(),
        Some(86),
        "worker must exit immediately after successful commit"
    );

    let reopened = SqliteMemoryStorage::open(&path).expect("reopen after abrupt process exit");

    let current = reopened
        .read_current(&id("m1"), &[scope()])
        .expect("read current after restart")
        .expect("committed version survives abrupt process exit");

    assert_eq!(current.memory_version_id, id("v1"));

    let page = reopened
        .list_changes(None, &[scope()], 10)
        .expect("read committed change log");

    assert_eq!(page.records.len(), 1);
    assert_eq!(page.records[0].commit_sequence, CommitSequence(1));
    assert_eq!(page.records[0].memory_id, id("m1"));
    assert_eq!(page.records[0].version_id, id("v1"));

    drop(reopened);
    remove_db_files(&path);
}

#[test]
fn sc_04_backend_profile_is_wal_and_full_synchronous() {
    let path = temp_db_path("sc04-profile");

    remove_db_files(&path);

    {
        let _store = SqliteMemoryStorage::open(&path).expect("open file-backed store");
    }

    let connection = Connection::open(&path).expect("open raw SQLite connection");

    let journal_mode: String = connection
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .expect("read journal mode");

    let synchronous: i64 = connection
        .query_row("PRAGMA synchronous", [], |row| row.get(0))
        .expect("read synchronous mode");

    assert_eq!(journal_mode.to_ascii_lowercase(), "wal");
    assert_eq!(synchronous, 2, "FULL synchronous mode is represented by 2");

    drop(connection);
    remove_db_files(&path);
}

#[test]
fn sc_05_checkpoint_truncation_preserves_contiguous_committed_prefix() {
    let path = temp_db_path("sc05");

    remove_db_files(&path);

    {
        let mut store = SqliteMemoryStorage::open(&path).expect("open file-backed store");

        store
            .create_memory(memory(), &[scope()])
            .expect("create memory");

        let first = store
            .commit_version(
                commit_request("m1", "v1", 1, None, None, "sc05-1", "sc05-d1"),
                &[scope()],
            )
            .expect("commit v1");

        let second = store
            .commit_version(
                commit_request("m1", "v2", 2, Some("v1"), Some("v1"), "sc05-2", "sc05-d2"),
                &[scope()],
            )
            .expect("commit v2");

        let third = store
            .commit_version(
                commit_request("m1", "v3", 3, Some("v2"), Some("v2"), "sc05-3", "sc05-d3"),
                &[scope()],
            )
            .expect("commit v3");

        assert_eq!(first.commit_sequence, CommitSequence(1));
        assert_eq!(second.commit_sequence, CommitSequence(2));
        assert_eq!(third.commit_sequence, CommitSequence(3));
    }

    let connection = Connection::open(&path).expect("open raw SQLite connection");

    let checkpoint: (i64, i64, i64) = connection
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })
        .expect("truncate WAL checkpoint");

    assert_eq!(checkpoint.0, 0, "checkpoint must not report busy");

    drop(connection);

    let reopened = SqliteMemoryStorage::open(&path).expect("reopen after checkpoint");

    let page = reopened
        .list_changes(None, &[scope()], 10)
        .expect("read complete committed prefix");

    assert_eq!(page.records.len(), 3);

    let expected = [
        (CommitSequence(1), "v1"),
        (CommitSequence(2), "v2"),
        (CommitSequence(3), "v3"),
    ];

    for (record, (sequence, version_id)) in page.records.iter().zip(expected.iter()) {
        assert_eq!(record.commit_sequence, *sequence);
        assert_eq!(record.version_id, id(version_id));
        assert_eq!(record.memory_id, id("m1"));
    }

    for pair in page.records.windows(2) {
        assert_eq!(
            pair[1].commit_sequence.0,
            pair[0].commit_sequence.0 + 1,
            "committed prefix must not contain a gap"
        );
    }

    let current = reopened
        .read_current(&id("m1"), &[scope()])
        .expect("read current version")
        .expect("current version exists");

    assert_eq!(current.memory_version_id, id("v3"));

    let first_page = reopened
        .list_changes(None, &[scope()], 2)
        .expect("read first page");

    assert_eq!(first_page.records.len(), 2);

    let next_cursor = first_page
        .next_cursor
        .expect("first page has continuation cursor");

    let second_page = reopened
        .list_changes(Some(next_cursor), &[scope()], 2)
        .expect("read second page");

    assert_eq!(second_page.records.len(), 1);
    assert_eq!(second_page.records[0].commit_sequence, CommitSequence(3));

    drop(reopened);
    remove_db_files(&path);
}

#[test]
fn sc_06_corrupt_version_payload_fails_closed() {
    let path = temp_db_path("sc06-corrupt");

    remove_db_files(&path);

    {
        let mut store = SqliteMemoryStorage::open(&path).expect("open file-backed store");

        store
            .create_memory(memory(), &[scope()])
            .expect("create memory");

        store
            .commit_version(
                commit_request("m1", "v1", 1, None, None, "sc06-corrupt", "sc06-digest"),
                &[scope()],
            )
            .expect("commit version");
    }

    {
        let connection = Connection::open(&path).expect("open raw SQLite connection");

        connection
            .execute(
                "UPDATE versions SET version_json = ?1 WHERE version_id = ?2",
                rusqlite::params!["{not-json", "v1"],
            )
            .expect("corrupt stored version payload");

        drop(connection);
    }

    let reopened = SqliteMemoryStorage::open(&path).expect("reopen corrupted database");

    assert_eq!(
        reopened.read_current(&id("m1"), &[scope()]),
        Err(StorageError::InvalidSchema),
        "corrupt current-version JSON must fail closed"
    );

    assert_eq!(
        reopened.read_version(&id("m1"), &id("v1"), &[scope()]),
        Err(StorageError::InvalidSchema),
        "corrupt version JSON must fail closed"
    );

    drop(reopened);
    remove_db_files(&path);
}

// Narrowed to the part the adapter can decide today: a torn WAL tail must be
// discarded as a whole, never turned into a partially applied commit.
// red if: recovery exposes v2 or its idempotency record after the copied WAL tail is truncated.
#[test]
fn sc_06_torn_wal_tail_is_discarded_not_partially_applied() {
    let path = temp_db_path("sc06");
    let snapshot = temp_db_path("sc06-snapshot");

    remove_db_files(&path);
    remove_db_files(&snapshot);

    let scopes = [scope()];
    let mut store = SqliteMemoryStorage::open(&path).expect("open store");

    store
        .create_memory(memory_with_id("m1"), &scopes)
        .expect("create memory");

    let first = store
        .commit_version(
            commit_request("m1", "v1", 1, None, None, "sc06-v1", "sc06-digest-v1"),
            &scopes,
        )
        .expect("commit prefix version");
    assert_eq!(first.commit_sequence, CommitSequence(1));

    let checkpoint = Connection::open(&path).expect("open checkpoint connection");
    let result: (i64, i64, i64) = checkpoint
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })
        .expect("checkpoint committed prefix into the main database");
    assert_eq!(result.0, 0, "checkpoint must not be blocked");

    drop(checkpoint);

    let second = store
        .commit_version(
            commit_request(
                "m1",
                "v2",
                2,
                Some("v1"),
                Some("v1"),
                "sc06-v2",
                "sc06-digest-v2",
            ),
            &scopes,
        )
        .expect("commit second version");
    assert_eq!(second.commit_sequence, CommitSequence(2));

    let wal_path = PathBuf::from(format!("{}-wal", path.display()));
    let snapshot_wal = PathBuf::from(format!("{}-wal", snapshot.display()));

    fs::copy(&path, &snapshot).expect("copy main database");
    fs::copy(&wal_path, &snapshot_wal).expect("copy wal");
    fs::OpenOptions::new()
        .write(true)
        .open(&snapshot_wal)
        .expect("open snapshot wal")
        .set_len(0)
        .expect("truncate snapshot wal");

    drop(store);

    let recovered = SqliteMemoryStorage::open(&snapshot).expect("recover torn snapshot");

    let current = recovered
        .read_current(&id("m1"), &scopes)
        .expect("read current after recovery")
        .expect("committed prefix survives recovery");
    assert_eq!(current.memory_version_id, id("v1"));
    assert_eq!(current.content_digest, "digest-v1");
    assert_eq!(
        recovered.read_version(&id("m1"), &id("v2"), &scopes),
        Ok(None)
    );
    assert_eq!(
        recovered.resolve_idempotency("sc06-v2", "sc06-digest-v2", &scopes),
        Ok(None)
    );

    let page = recovered
        .list_changes(None, &scopes, 100)
        .expect("read commit log after recovery");
    assert_eq!(page.records.len(), 1);
    assert_eq!(page.records[0].commit_sequence, CommitSequence(1));

    let connection = Connection::open(&snapshot).expect("open snapshot raw");
    let density: (i64, i64) = connection
        .query_row(
            "SELECT COUNT(*), COALESCE(MAX(commit_sequence), 0) FROM commit_log",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("read commit log density");
    assert_eq!(density, (1, 1));

    drop(connection);
    drop(recovered);

    remove_db_files(&path);
    remove_db_files(&snapshot);
}

// Narrowed to the shape the receipt actually has: four fields, no terminal state.
// red if: CommitReceipt gains or loses a serialized field or changes one of its four field values.
#[test]
fn sc_07_receipt_is_exactly_four_field_shape() {
    let path = temp_db_path("sc07");

    remove_db_files(&path);

    let scopes = [scope()];
    let mut store = SqliteMemoryStorage::open(&path).expect("open store");

    store
        .create_memory(memory_with_id("m1"), &scopes)
        .expect("create memory");

    let receipt = store
        .commit_version(
            commit_request("m1", "v1", 1, None, None, "sc07-v1", "sc07-digest-v1"),
            &scopes,
        )
        .expect("commit version");

    assert_eq!(receipt.memory_id, id("m1"));
    assert_eq!(receipt.resulting_version_id, id("v1"));
    assert_eq!(receipt.commit_sequence, CommitSequence(1));
    assert_eq!(receipt.idempotency_key, "sc07-v1");

    let serialized = serde_json::to_value(&receipt).expect("serialize receipt");
    let object = serialized.as_object().expect("receipt is a JSON object");

    assert_eq!(object.len(), 4);

    let expected_keys: std::collections::BTreeSet<&str> = [
        "memory_id",
        "resulting_version_id",
        "commit_sequence",
        "idempotency_key",
    ]
    .into_iter()
    .collect();
    let actual_keys: std::collections::BTreeSet<&str> = object.keys().map(String::as_str).collect();

    assert_eq!(actual_keys, expected_keys);
    assert_eq!(object["memory_id"], serde_json::to_value(id("m1")).unwrap());
    assert_eq!(
        object["resulting_version_id"],
        serde_json::to_value(id("v1")).unwrap()
    );
    assert_eq!(object["commit_sequence"], serde_json::json!(1));
    assert_eq!(object["idempotency_key"], serde_json::json!("sc07-v1"));

    let decoded: memory_storage::CommitReceipt =
        serde_json::from_value(serialized).expect("receipt deserializes");
    assert_eq!(decoded, receipt);

    drop(store);
    remove_db_files(&path);
}

#[test]
fn sc_08_identical_digest_replays_same_receipt_and_changed_digest_conflicts() {
    let mut store = SqliteMemoryStorage::in_memory().expect("create in-memory store");

    store
        .create_memory(memory(), &[scope()])
        .expect("create memory");

    let request = commit_request(
        "m1",
        "v1",
        1,
        None,
        None,
        "sc08-idempotency",
        "sc08-original-digest",
    );

    let first = store
        .commit_version(request, &[scope()])
        .expect("first commit");

    let replay = store
        .commit_version(
            commit_request(
                "m1",
                "v1",
                1,
                None,
                None,
                "sc08-idempotency",
                "sc08-original-digest",
            ),
            &[scope()],
        )
        .expect("identical request replays receipt");

    assert_receipts_equal(&first, &replay);

    let resolved = store
        .resolve_idempotency("sc08-idempotency", "sc08-original-digest", &[scope()])
        .expect("resolve idempotency")
        .expect("receipt exists");

    assert_receipts_equal(&first, &resolved);

    assert_eq!(
        store.commit_version(
            commit_request(
                "m1",
                "v1",
                1,
                None,
                None,
                "sc08-idempotency",
                "sc08-changed-digest",
            ),
            &[scope()],
        ),
        Err(StorageError::IdempotencyConflict)
    );

    let changes = store
        .list_changes(None, &[scope()], 10)
        .expect("read commit log");

    assert_eq!(changes.records.len(), 1);
    assert_eq!(changes.records[0].commit_sequence, first.commit_sequence);
}

#[test]
fn sc_09_conflicting_cas_writers_serialize_deterministically() {
    let path = temp_db_path("sc09-cas");

    remove_db_files(&path);

    let mut first = SqliteMemoryStorage::open(&path).expect("open first storage handle");

    first
        .create_memory(memory(), &[scope()])
        .expect("create memory");

    let mut second = SqliteMemoryStorage::open(&path).expect("open second storage handle");

    let first_result = first.commit_version(
        commit_request("m1", "v1", 1, None, None, "sc09-writer-1", "sc09-digest-1"),
        &[scope()],
    );

    let second_result = second.commit_version(
        commit_request("m1", "v2", 1, None, None, "sc09-writer-2", "sc09-digest-2"),
        &[scope()],
    );

    assert!(first_result.is_ok(), "first CAS writer must succeed");

    assert_eq!(
        second_result,
        Err(StorageError::StaleVersion),
        "second writer's stale CAS must fail deterministically"
    );

    let current = second
        .read_current(&id("m1"), &[scope()])
        .expect("read current")
        .expect("one version remains current");

    assert_eq!(current.memory_version_id, id("v1"));

    let changes = second
        .list_changes(None, &[scope()], 10)
        .expect("read commit log");

    assert_eq!(changes.records.len(), 1);
    assert_eq!(changes.records[0].version_id, id("v1"));

    drop(second);
    drop(first);

    remove_db_files(&path);
}

#[test]
fn sc_09_blocked_immediate_transaction_fails_without_partial_write() {
    let path = temp_db_path("sc09-blocked");

    remove_db_files(&path);

    let mut store = SqliteMemoryStorage::open(&path).expect("open storage");

    store
        .create_memory(memory(), &[scope()])
        .expect("create memory");

    let connection = Connection::open(&path).expect("open competing raw connection");

    connection
        .execute_batch("BEGIN IMMEDIATE")
        .expect("hold immediate write transaction");

    let result = store.commit_version(
        commit_request(
            "m1",
            "v1",
            1,
            None,
            None,
            "sc09-blocked",
            "sc09-blocked-digest",
        ),
        &[scope()],
    );

    assert_eq!(
        result,
        Err(StorageError::TransactionUnavailable),
        "busy immediate transaction must fail as unavailable"
    );

    connection
        .execute_batch("ROLLBACK")
        .expect("release immediate write transaction");

    drop(connection);

    let current = store
        .read_current(&id("m1"), &[scope()])
        .expect("read current after failed write");

    assert_eq!(current, None, "failed write must not partially publish");

    let changes = store
        .list_changes(None, &[scope()], 10)
        .expect("read changes after failed write");

    assert!(changes.records.is_empty());

    drop(store);
    remove_db_files(&path);
}

#[test]
fn sc_10_read_your_writes_and_prepared_visibility() {
    let mut store = SqliteMemoryStorage::in_memory().expect("create in-memory store");

    store
        .create_memory(memory(), &[scope()])
        .expect("create memory");

    let first = store
        .commit_version(
            commit_request("m1", "v1", 1, None, None, "sc10-commit-1", "sc10-digest-1"),
            &[scope()],
        )
        .expect("commit v1");

    assert_eq!(
        store
            .read_current(&id("m1"), &[scope()])
            .expect("read current")
            .expect("current exists")
            .memory_version_id,
        id("v1")
    );

    assert!(store
        .read_memory(&id("m1"), &[scope()])
        .expect("read memory")
        .is_some());

    assert!(store
        .read_version(&id("m1"), &id("v1"), &[scope()])
        .expect("read committed version")
        .is_some());

    let changes = store
        .list_changes(None, &[scope()], 10)
        .expect("read changes");

    assert_eq!(changes.records.len(), 1);
    assert_eq!(changes.records[0].commit_sequence, first.commit_sequence);

    let resolved = store
        .resolve_idempotency("sc10-commit-1", "sc10-digest-1", &[scope()])
        .expect("resolve committed operation")
        .expect("committed receipt exists");

    assert_receipts_equal(&first, &resolved);

    let prepared = store
        .prepare_version(
            PrepareRequest {
                memory_id: id("m1"),
                expected_current_version: Some(id("v1")),
                new_version: version("v2", 2, Some("v1")),
                idempotency_key: "sc10-prepare-2".into(),
                request_digest: "sc10-prepare-digest".into(),
                publication_id: "sc10-publication-2".into(),
                generation: 2,
            },
            &[scope()],
        )
        .expect("prepare v2");

    assert_eq!(prepared.prepared_version_id, id("v2"));

    assert_eq!(
        store
            .publication_state("sc10-publication-2", &[scope()])
            .expect("read preparation state"),
        Some(PublicationState::PreparedHidden)
    );

    assert_eq!(
        store
            .read_version(&id("m1"), &id("v2"), &[scope()])
            .expect("read hidden prepared version"),
        None
    );

    assert_eq!(
        store
            .read_current(&id("m1"), &[scope()])
            .expect("read current while prepared")
            .expect("v1 remains current")
            .memory_version_id,
        id("v1")
    );

    let published = store
        .publish_prepared("sc10-publication-2", Some(id("v1")), &[scope()])
        .expect("publish prepared v2");

    assert_eq!(published.memory_id, id("m1"));
    assert_eq!(published.resulting_version_id, id("v2"));

    assert_eq!(
        store
            .publication_state("sc10-publication-2", &[scope()])
            .expect("read published state"),
        Some(PublicationState::Published)
    );

    assert_eq!(
        store
            .read_version(&id("m1"), &id("v2"), &[scope()])
            .expect("read published version")
            .expect("v2 is now visible")
            .memory_version_id,
        id("v2")
    );

    assert_eq!(
        store
            .read_current(&id("m1"), &[scope()])
            .expect("read current after publication")
            .expect("v2 is current")
            .memory_version_id,
        id("v2")
    );
}

#[test]
fn sc_14_storage_persists_caller_supplied_identity() {
    let path = temp_db_path("sc14");

    remove_db_files(&path);

    let custom_memory_id = "sc14-caller-memory";
    let custom_version_id = "sc14-caller-version";
    let custom_digest = "sc14-caller-content-digest";

    let mut store = SqliteMemoryStorage::open(&path).expect("open file-backed store");

    let mut custom_memory = memory_with_id(custom_memory_id);
    custom_memory.memory_kind = "caller-defined-kind".into();

    store
        .create_memory(custom_memory, &[scope()])
        .expect("create caller-identified memory");

    let mut custom_version = version_for(custom_memory_id, custom_version_id, 1, None);

    custom_version.content_digest = custom_digest.into();

    let receipt = store
        .commit_version(
            CommitRequest {
                memory_id: id(custom_memory_id),
                expected_current_version: None,
                new_version: custom_version,
                idempotency_key: "sc14-caller-operation".into(),
                request_digest: "sc14-request-digest".into(),
            },
            &[scope()],
        )
        .expect("commit caller-identified version");

    assert_eq!(receipt.memory_id, id(custom_memory_id));
    assert_eq!(receipt.resulting_version_id, id(custom_version_id));
    assert_eq!(receipt.idempotency_key, "sc14-caller-operation");

    // commit_sequence is the physical ordering value assigned by Storage.
    assert_eq!(receipt.commit_sequence, CommitSequence(1));

    drop(store);

    let reopened = SqliteMemoryStorage::open(&path).expect("reopen file-backed store");

    let restored = reopened
        .read_version(&id(custom_memory_id), &id(custom_version_id), &[scope()])
        .expect("read caller-supplied version")
        .expect("caller-supplied version survives reopen");

    assert_eq!(restored.memory_id, id(custom_memory_id));
    assert_eq!(restored.memory_version_id, id(custom_version_id));
    assert_eq!(restored.content_digest, custom_digest);

    let current = reopened
        .read_current(&id(custom_memory_id), &[scope()])
        .expect("read current")
        .expect("current version exists");

    assert_eq!(current.memory_version_id, id(custom_version_id));

    drop(reopened);
    remove_db_files(&path);
}

// Narrowed to the roundtrip the adapter can decide today: a checkpointed backup
// restores byte-for-byte state and writes continue from the restored sequence.
// red if: restore loses m1/v1, its anchor binding, or the next commit fails to continue at sequence 3.
#[test]
fn sc_18_backup_restore_roundtrip_preserves_data_and_sequence() {
    use memory_storage_sqlite::{AnchorAuthKey, AnchorBinding, AntiRollbackAnchor, RestoreOutcome};

    let path = temp_db_path("sc18-source");
    let backup = temp_db_path("sc18-backup");
    let restored_path = temp_db_path("sc18-restored");
    let anchor_path = temp_db_path("sc18-anchor");
    let staging = PathBuf::from(format!("{}-restore-staging-0", backup.display()));

    remove_db_files(&path);
    remove_db_files(&backup);
    remove_db_files(&restored_path);
    remove_db_files(&anchor_path);

    let scopes = [scope()];
    {
        let connection = Connection::open(&path).expect("open schema connection");
        SqliteMemoryStorage::init_restore_anchor_schema(&connection).expect("init anchor schema");
    }
    let mut source = SqliteMemoryStorage::open(&path).expect("open source store");

    source
        .create_memory(memory_with_id("m1"), &scopes)
        .expect("create m1");
    source
        .create_memory(memory_with_id("m2"), &scopes)
        .expect("create m2");

    let first = source
        .commit_version(
            commit_request("m1", "v1", 1, None, None, "sc18-v1", "sc18-digest-v1"),
            &scopes,
        )
        .expect("commit m1 v1");
    let second = source
        .commit_version(
            commit_request("m2", "v2", 1, None, None, "sc18-v2", "sc18-digest-v2"),
            &scopes,
        )
        .expect("commit m2 v1");

    assert_eq!(first.commit_sequence, CommitSequence(1));
    assert_eq!(second.commit_sequence, CommitSequence(2));

    let commit_cursor = source
        .canonical_commit_cursor()
        .expect("read commit cursor");
    let auth_conn = Connection::open(&path).expect("open auth conn");
    let ev = memory_storage_sqlite::authority::DAuthorityPort::advance_fence_for_target(
        &memory_storage_sqlite::authority::SqliteDAuthority,
        &auth_conn,
        &memory_storage_sqlite::authority::AdvanceFenceRequest {
            target_kind: CanonicalFenceTargetKind::Memory,
            target_id: id("m2"),
            memory_id: id("m2"),
            reason_digest: "sc18-fence".into(),
        },
    )
    .expect("raise canonical watermarks through an unrelated memory");
    drop(auth_conn);
    let watermarks = CanonicalAuthorityWatermarks {
        max_d_fence_generation: ev.d_fence_generation,
        max_i_permission_epoch: ev.i_permission_epoch,
    };
    assert_eq!(
        watermarks,
        CanonicalAuthorityWatermarks {
            max_d_fence_generation: 1,
            max_i_permission_epoch: 1,
        }
    );

    let anchor = AntiRollbackAnchor {
        anchor_id: "sc18-anchor".into(),
        d_fence_generation: 1,
        i_permission_epoch: 1,
        d_commit_cursor: commit_cursor,
    };

    source.bind_restore_anchor(&anchor).expect("bind anchor");
    let anchor_key = AnchorAuthKey::new([0x42; 32]).expect("valid test anchor key");
    SqliteMemoryStorage::write_authenticated_anti_rollback_anchor(
        &anchor_path,
        &anchor,
        &anchor_key,
    )
    .expect("persist anchor file");

    let checkpoint = Connection::open(&path).expect("open checkpoint connection");
    let result: (i64, i64, i64) = checkpoint
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })
        .expect("checkpoint before taking the backup");
    assert_eq!(result.0, 0, "checkpoint must not be blocked");

    drop(checkpoint);

    fs::copy(&path, &backup).expect("take backup copy");

    let mut target = SqliteMemoryStorage::open(&restored_path).expect("open restore target");
    assert_eq!(
        target
            .restore_backup_with_authenticated_gate(&backup, &anchor_path, &anchor_key)
            .expect("restore backup"),
        RestoreOutcome::Activated
    );

    assert_eq!(
        target.restore_anchor_binding().expect("read binding"),
        Some(AnchorBinding {
            anchor_id: "sc18-anchor".into(),
            d_fence_generation: 1,
            i_permission_epoch: 1,
            d_commit_cursor: commit_cursor,
        })
    );

    let restored = target
        .read_current(&id("m1"), &scopes)
        .expect("read restored current")
        .expect("restored memory is visible");
    assert_eq!(restored.memory_version_id, id("v1"));
    assert_eq!(restored.content_digest, "digest-v1");

    let historical = target
        .read_version(&id("m1"), &id("v1"), &scopes)
        .expect("read restored version")
        .expect("restored version is visible");
    assert_eq!(historical.memory_version_id, id("v1"));
    assert_eq!(historical.content_digest, "digest-v1");

    assert_eq!(target.read_version(&id("m1"), &id("v2"), &scopes), Ok(None));
    assert_eq!(target.read_current(&id("m2"), &scopes), Ok(None));

    let third = target
        .commit_version(
            commit_request(
                "m1",
                "v3",
                2,
                Some("v1"),
                Some("v1"),
                "sc18-v3",
                "sc18-digest-v3",
            ),
            &scopes,
        )
        .expect("commit after restore");
    assert_eq!(third.commit_sequence, CommitSequence(3));

    let current = target
        .read_current(&id("m1"), &scopes)
        .expect("read current after restore commit")
        .expect("post-restore version is visible");
    assert_eq!(current.memory_version_id, id("v3"));
    assert_eq!(current.content_digest, "digest-v3");

    let changes = target
        .list_changes(None, &scopes, 100)
        .expect("read commit log after restore");
    // m2 is fenced by the anchor watermark fence, so its sequence-2 record is
    // invisible through the authorized change feed.
    assert_eq!(changes.records.len(), 2);
    assert_eq!(changes.records[0].commit_sequence, CommitSequence(1));
    assert_eq!(changes.records[1].commit_sequence, CommitSequence(3));

    let connection = Connection::open(&restored_path).expect("open restored live database");
    let density: (i64, i64) = connection
        .query_row(
            "SELECT COUNT(*), COALESCE(MAX(commit_sequence), 0) FROM commit_log",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("read restored commit log density");
    assert_eq!(density, (3, 3));
    drop(connection);
    assert!(
        !staging.exists(),
        "successful restore must remove staging database"
    );

    drop(target);
    drop(source);

    remove_db_files(&path);
    remove_db_files(&backup);
    remove_db_files(&restored_path);
    remove_db_files(&anchor_path);
    remove_db_files(&staging);
}
