use memory_domain::{Memory, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeKind, ScopeRef};
use memory_storage::{ChangeRecord, CommitReceipt, CommitRequest, MemoryStorage, StorageError};
use memory_storage_sqlite::{AppliedPosition, ReplicaServingDecision, SqliteMemoryStorage};
use rusqlite::Connection;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).unwrap()
}

fn scope() -> ScopeRef {
    ScopeRef {
        scope_id: id("sc10-scope"),
        scope_kind: ScopeKind::User,
        namespace_key: "user:sc10-scope".into(),
    }
}

fn memory() -> Memory {
    Memory {
        memory_id: id("sc10-memory"),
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

fn version(version_id: &str, number: u64, parent: Option<&str>) -> MemoryVersion {
    MemoryVersion {
        memory_version_id: id(version_id),
        memory_id: id("sc10-memory"),
        version_number: number,
        parent_version_id: parent.map(id),
        created_at: "now".into(),
        author_kind: "test".into(),
        change_reason: "replica convergence".into(),
        claims: vec![],
        entity_refs: vec![],
        relation_refs: vec![],
        source_refs: vec![],
        provenance_refs: vec![],
        content_digest: format!("digest-{version_id}"),
        schema_version: "1".into(),
    }
}

fn path(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "sc10-convergence-{label}-{}-{}.sqlite",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ))
}

fn cleanup(path: &PathBuf) {
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(format!("{}-wal", path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", path.display()));
}

fn initialized_store(path: &PathBuf) -> SqliteMemoryStorage {
    {
        let connection = Connection::open(path).unwrap();
        SqliteMemoryStorage::init_gid_ledger_schema(&connection).unwrap();
        SqliteMemoryStorage::init_replica_visibility_schema(&connection).unwrap();
    }
    SqliteMemoryStorage::open(path).unwrap()
}

fn create_primary(path: &PathBuf) -> SqliteMemoryStorage {
    let mut primary = initialized_store(path);
    primary.create_memory(memory(), &[scope()]).unwrap();

    commit_primary(&mut primary, "sc10-v1", 1, None);
    commit_primary(&mut primary, "sc10-v2", 2, Some("sc10-v1"));
    commit_primary(&mut primary, "sc10-v3", 3, Some("sc10-v2"));

    primary
}

fn commit_primary(
    primary: &mut SqliteMemoryStorage,
    version_id: &str,
    number: u64,
    parent: Option<&str>,
) -> CommitReceipt {
    primary
        .commit_version(
            CommitRequest {
                memory_id: id("sc10-memory"),
                expected_current_version: parent.map(id),
                new_version: version(version_id, number, parent),
                idempotency_key: format!("sc10-op-{version_id}"),
                request_digest: format!("sc10-request-{version_id}"),
            },
            &[scope()],
        )
        .unwrap()
}

fn create_replica(path: &PathBuf) -> SqliteMemoryStorage {
    let mut replica = initialized_store(path);
    replica.create_memory(memory(), &[scope()]).unwrap();
    replica
}

fn authoritative_stream(primary: &SqliteMemoryStorage) -> Vec<ChangeRecord> {
    primary.list_changes(None, &[scope()], 10).unwrap().records
}

fn idempotency_for_version(primary_path: &PathBuf, version_id: &OpaqueId) -> (String, String) {
    let connection = Connection::open(primary_path).unwrap();
    let mut statement = connection
        .prepare(
            "SELECT idempotency_key, request_digest, receipt_json
             FROM idempotency
             ORDER BY idempotency_key ASC",
        )
        .unwrap();

    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })
        .unwrap();

    for row in rows {
        let (key, digest, receipt_json) = row.unwrap();
        let receipt: CommitReceipt = serde_json::from_str(&receipt_json).unwrap();

        if &receipt.resulting_version_id == version_id {
            return (key, digest);
        }
    }

    panic!(
        "no persisted idempotency receipt found for version {}",
        version_id.as_str()
    );
}

fn apply_record(
    primary_path: &PathBuf,
    primary: &SqliteMemoryStorage,
    replica: &mut SqliteMemoryStorage,
    record: &ChangeRecord,
) -> Result<CommitReceipt, StorageError> {
    let new_version = primary
        .read_version(&record.memory_id, &record.version_id, &[scope()])?
        .ok_or(StorageError::NotFoundOrNotVisible)?;

    let (idempotency_key, request_digest) =
        idempotency_for_version(primary_path, &record.version_id);

    replica.commit_version(
        CommitRequest {
            memory_id: record.memory_id.clone(),
            expected_current_version: new_version.parent_version_id.clone(),
            new_version,
            idempotency_key,
            request_digest,
        },
        &[scope()],
    )
}

fn apply_prefix(
    primary_path: &PathBuf,
    primary: &SqliteMemoryStorage,
    replica: &mut SqliteMemoryStorage,
    records: &[ChangeRecord],
    count: usize,
) -> Result<(), StorageError> {
    for record in records.iter().take(count) {
        apply_record(primary_path, primary, replica, record)?;
    }
    Ok(())
}

fn change_order(store: &SqliteMemoryStorage) -> Vec<(u64, String)> {
    store
        .list_changes(None, &[scope()], 10)
        .unwrap()
        .records
        .into_iter()
        .map(|record| {
            (
                record.commit_sequence.0,
                record.version_id.as_str().to_owned(),
            )
        })
        .collect()
}

fn record_primary_position(
    replica: &mut SqliteMemoryStorage,
    primary: &SqliteMemoryStorage,
) -> AppliedPosition {
    let position = primary.authoritative_serving_position().unwrap();
    replica
        .record_replica_applied_position("primary", position)
        .unwrap();
    position
}

#[test]
fn two_replicas_applying_the_same_authoritative_stream_converge() {
    let primary_path = path("two-replicas-primary");
    let replica_a_path = path("two-replicas-a");
    let replica_b_path = path("two-replicas-b");

    let primary = create_primary(&primary_path);
    let records = authoritative_stream(&primary);
    assert_eq!(records.len(), 3);

    let mut replica_a = create_replica(&replica_a_path);
    let mut replica_b = create_replica(&replica_b_path);

    apply_prefix(
        &primary_path,
        &primary,
        &mut replica_a,
        &records,
        records.len(),
    )
    .unwrap();
    apply_prefix(
        &primary_path,
        &primary,
        &mut replica_b,
        &records,
        records.len(),
    )
    .unwrap();

    let authoritative = record_primary_position(&mut replica_a, &primary);
    replica_b
        .record_replica_applied_position("primary", authoritative)
        .unwrap();

    assert_eq!(
        replica_a
            .read_current(&id("sc10-memory"), &[scope()])
            .unwrap(),
        replica_b
            .read_current(&id("sc10-memory"), &[scope()])
            .unwrap()
    );
    assert_eq!(change_order(&replica_a), change_order(&replica_b));

    assert_eq!(
        replica_a
            .replica_serving_decision("primary", authoritative)
            .unwrap(),
        ReplicaServingDecision::Serve
    );
    assert_eq!(
        replica_b
            .replica_serving_decision("primary", authoritative)
            .unwrap(),
        ReplicaServingDecision::Serve
    );

    drop(replica_a);
    drop(replica_b);
    drop(primary);
    cleanup(&primary_path);
    cleanup(&replica_a_path);
    cleanup(&replica_b_path);
}

#[test]
fn replica_that_lags_is_denied_service_until_it_catches_up() {
    let primary_path = path("lag-primary");
    let replica_a_path = path("lag-a");
    let replica_b_path = path("lag-b");

    let primary = create_primary(&primary_path);
    let records = authoritative_stream(&primary);
    assert_eq!(records.len(), 3);

    let mut replica_a = create_replica(&replica_a_path);
    let mut replica_b = create_replica(&replica_b_path);

    apply_prefix(
        &primary_path,
        &primary,
        &mut replica_a,
        &records,
        records.len(),
    )
    .unwrap();
    apply_prefix(&primary_path, &primary, &mut replica_b, &records, 2).unwrap();

    let authoritative = record_primary_position(&mut replica_a, &primary);
    let lagging_position = AppliedPosition {
        commit_sequence: records[1].commit_sequence.0,
        d_fence_generation: authoritative.d_fence_generation,
        i_permission_epoch: authoritative.i_permission_epoch,
    };
    replica_b
        .record_replica_applied_position("primary", lagging_position)
        .unwrap();

    assert_eq!(
        replica_b
            .replica_serving_decision("primary", authoritative)
            .unwrap(),
        ReplicaServingDecision::DenyStaleCommitSequence {
            applied: records[1].commit_sequence.0,
            authoritative: authoritative.commit_sequence,
        }
    );
    assert_eq!(
        replica_a
            .replica_serving_decision("primary", authoritative)
            .unwrap(),
        ReplicaServingDecision::Serve
    );

    apply_record(&primary_path, &primary, &mut replica_b, &records[2]).unwrap();
    replica_b
        .record_replica_applied_position("primary", authoritative)
        .unwrap();

    assert_eq!(
        replica_a
            .replica_serving_decision("primary", authoritative)
            .unwrap(),
        ReplicaServingDecision::Serve
    );
    assert_eq!(
        replica_b
            .replica_serving_decision("primary", authoritative)
            .unwrap(),
        ReplicaServingDecision::Serve
    );
    assert_eq!(change_order(&replica_a), change_order(&replica_b));

    drop(replica_a);
    drop(replica_b);
    drop(primary);
    cleanup(&primary_path);
    cleanup(&replica_a_path);
    cleanup(&replica_b_path);
}

#[test]
fn out_of_order_application_diverges_and_is_not_served() {
    let primary_path = path("out-of-order-primary");
    let replica_a_path = path("out-of-order-a");
    let replica_b_path = path("out-of-order-b");

    let primary = create_primary(&primary_path);
    let records = authoritative_stream(&primary);
    assert_eq!(records.len(), 3);

    let mut replica_a = create_replica(&replica_a_path);
    let mut replica_b = create_replica(&replica_b_path);

    apply_prefix(
        &primary_path,
        &primary,
        &mut replica_a,
        &records,
        records.len(),
    )
    .unwrap();

    apply_record(&primary_path, &primary, &mut replica_b, &records[0]).unwrap();

    let out_of_order_result = apply_record(&primary_path, &primary, &mut replica_b, &records[2]);
    assert_eq!(out_of_order_result, Err(StorageError::StaleVersion));

    let authoritative = record_primary_position(&mut replica_a, &primary);
    replica_b
        .record_replica_applied_position("primary", authoritative)
        .unwrap();

    let primary_current = primary
        .read_current(&id("sc10-memory"), &[scope()])
        .unwrap();
    let replica_a_current = replica_a
        .read_current(&id("sc10-memory"), &[scope()])
        .unwrap();
    let replica_b_current = replica_b
        .read_current(&id("sc10-memory"), &[scope()])
        .unwrap();

    assert_eq!(replica_a_current, primary_current);
    assert_ne!(replica_b_current, replica_a_current);
    assert_ne!(change_order(&replica_b), change_order(&replica_a));

    assert_eq!(
        replica_b.replica_applied_position("primary").unwrap(),
        Some(authoritative)
    );

    drop(replica_a);
    drop(replica_b);
    drop(primary);
    cleanup(&primary_path);
    cleanup(&replica_a_path);
    cleanup(&replica_b_path);
}

fn convergence_snapshot(
    primary_path: &PathBuf,
    primary: &SqliteMemoryStorage,
    replica_path: &PathBuf,
) -> (
    Option<MemoryVersion>,
    Vec<(u64, String)>,
    ReplicaServingDecision,
) {
    let mut replica = create_replica(replica_path);
    let records = authoritative_stream(primary);

    apply_prefix(primary_path, primary, &mut replica, &records, records.len()).unwrap();

    let authoritative = record_primary_position(&mut replica, primary);
    let current = replica
        .read_current(&id("sc10-memory"), &[scope()])
        .unwrap();
    let changes = change_order(&replica);
    let decision = replica
        .replica_serving_decision("primary", authoritative)
        .unwrap();

    drop(replica);
    (current, changes, decision)
}

#[test]
fn convergence_is_repeatable_from_an_empty_replica() {
    let primary_path = path("repeat-primary");
    let replica_a_path = path("repeat-a");
    let replica_b_path = path("repeat-b");

    let primary = create_primary(&primary_path);

    let first = convergence_snapshot(&primary_path, &primary, &replica_a_path);
    let second = convergence_snapshot(&primary_path, &primary, &replica_b_path);

    assert_eq!(first, second);
    assert_eq!(first.1.len(), 3);
    assert_eq!(first.2, ReplicaServingDecision::Serve);
    assert_eq!(second.2, ReplicaServingDecision::Serve);

    drop(primary);
    cleanup(&primary_path);
    cleanup(&replica_a_path);
    cleanup(&replica_b_path);
}
