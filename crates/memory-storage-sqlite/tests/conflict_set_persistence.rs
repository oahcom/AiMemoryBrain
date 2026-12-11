use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use memory_domain::{
    ActorRef, ConflictAdjudication, ConflictMember, ConflictSetId, DomainError, EvidenceRef,
    FactRevisionRef, OpaqueId, ScopeKind, ScopeRef, SupersedesId, TimeValue, TypedSupersedes,
};
use memory_storage_sqlite::conflict_store::{ConflictStoreError, SqliteConflictStore};
use rusqlite::Connection;

fn unique_db_path(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_nanos();

    std::env::temp_dir().join(format!(
        "memory-domain-conflict-{label}-{}-{nonce}.sqlite",
        std::process::id()
    ))
}

fn scope() -> ScopeRef {
    ScopeRef {
        scope_id: OpaqueId::new("scope-project-a").unwrap(),
        scope_kind: ScopeKind::Project,
        namespace_key: "tenant-a".to_owned(),
    }
}

fn time(value: &str) -> TimeValue {
    TimeValue::Instant(value.to_owned())
}

fn fact_revision(value: &str) -> FactRevisionRef {
    FactRevisionRef::new(value).unwrap()
}

fn evidence(value: &str) -> EvidenceRef {
    EvidenceRef::new(value).unwrap()
}

fn member(revision: &str, evidence_id: &str) -> ConflictMember {
    ConflictMember {
        fact_revision_ref: Some(fact_revision(revision)),
        claim_revision_ref: None,
        scope: scope(),
        evidence_refs: vec![evidence(evidence_id)],
        recorded_at: time("2026-12-01T10:00:00Z"),
    }
}

fn adjudication(winner: &str) -> ConflictAdjudication {
    ConflictAdjudication {
        adjudicator: ActorRef::new("actor-owner").unwrap(),
        scope: scope(),
        winning_revision: Some(fact_revision(winner)),
        rationale: "Owner adjudication".to_owned(),
        canonical_commit_id: OpaqueId::new("canonical-commit-1").unwrap(),
        evidence_refs: vec![evidence("adjudication-evidence-1")],
        valid_time: None,
        adjudicated_at: time("2026-12-01T10:05:00Z"),
    }
}

fn supersedes(id: &str, predecessor: &str, successor: &str) -> TypedSupersedes {
    TypedSupersedes::new(
        SupersedesId::new(id).unwrap(),
        fact_revision(predecessor),
        fact_revision(successor),
        scope(),
        None,
        ActorRef::new("actor-owner").unwrap(),
        format!("{predecessor} is superseded by {successor}"),
        OpaqueId::new(format!("canonical-{id}")).unwrap(),
        vec![evidence(&format!("evidence-{id}"))],
    )
    .unwrap()
}

fn remove_db_files(path: &PathBuf) {
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
    let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
}

#[test]
fn e2e_13_conflict_set_lifecycle_persists_reloads_and_fails_closed_on_corruption() {
    let path = unique_db_path("e2e13");
    let id = ConflictSetId::new("conflict-set-1").unwrap();

    {
        let mut store = SqliteConflictStore::open(&path).unwrap();

        store
            .create_conflict_set(id.clone(), scope(), time("2026-12-01T09:00:00Z"))
            .unwrap();

        assert_eq!(store.conflict_set_version(&id).unwrap(), 1);

        let version = store
            .add_conflict_member(&id, 1, member("fact-rev-a", "evidence-a"))
            .unwrap();
        assert_eq!(version, 2);

        // A stale writer must not overwrite the successful append.
        assert_eq!(
            store.add_conflict_member(&id, 1, member("fact-rev-b", "evidence-b")),
            Err(ConflictStoreError::VersionConflict)
        );
        assert_eq!(store.conflict_set_version(&id).unwrap(), 2);

        let version = store
            .add_conflict_member(&id, 2, member("fact-rev-b", "evidence-b"))
            .unwrap();
        assert_eq!(version, 3);

        let version = store
            .adjudicate_conflict_set(&id, 3, adjudication("fact-rev-a"))
            .unwrap();
        assert_eq!(version, 4);

        let version = store
            .close_conflict_set(&id, 4, time("2026-12-01T10:10:00Z"))
            .unwrap();
        assert_eq!(version, 5);

        let aggregate = store.load_conflict_set(&id).unwrap();
        assert_eq!(aggregate.members().len(), 2);
        assert_eq!(aggregate.adjudications().len(), 1);
        assert!(aggregate.is_closed());
        aggregate.validate().unwrap();
    }

    // Reopening the database must recover the exact closed aggregate.
    {
        let store = SqliteConflictStore::open(&path).unwrap();
        let aggregate = store.load_conflict_set(&id).unwrap();

        assert!(aggregate.is_closed());
        assert_eq!(aggregate.members().len(), 2);
        assert_eq!(aggregate.adjudications().len(), 1);
        assert_eq!(store.conflict_set_version(&id).unwrap(), 5);
    }

    // Simulate an out-of-band database modification. The row remains valid
    // SQLite text, but the aggregate JSON is not a valid ConflictSet.
    {
        let connection = Connection::open(&path).unwrap();
        connection
            .execute(
                "UPDATE conflict_sets
                 SET aggregate_json = ?1
                 WHERE conflict_set_id = ?2",
                rusqlite::params!["{\"status\":\"Closed\",\"members\":[]}", id.as_str()],
            )
            .unwrap();
    }

    {
        let store = SqliteConflictStore::open(&path).unwrap();
        assert!(matches!(
            store.load_conflict_set(&id),
            Err(ConflictStoreError::CorruptedAggregate(_))
        ));
    }

    remove_db_files(&path);
}

#[test]
fn e2e_13_domain_rejection_does_not_advance_aggregate_version() {
    let mut store = SqliteConflictStore::in_memory().unwrap();
    let id = ConflictSetId::new("conflict-set-empty-adjudication").unwrap();

    store
        .create_conflict_set(id.clone(), scope(), time("2026-12-01T09:00:00Z"))
        .unwrap();

    let result = store.adjudicate_conflict_set(
        &id,
        1,
        ConflictAdjudication {
            adjudicator: ActorRef::new("actor-owner").unwrap(),
            scope: scope(),
            winning_revision: None,
            rationale: "Must not adjudicate an empty set".to_owned(),
            canonical_commit_id: OpaqueId::new("canonical-empty").unwrap(),
            evidence_refs: vec![evidence("evidence-empty")],
            valid_time: None,
            adjudicated_at: time("2026-12-01T09:05:00Z"),
        },
    );

    assert_eq!(
        result,
        Err(ConflictStoreError::Domain(DomainError::MissingFactEvidence))
    );
    assert_eq!(store.conflict_set_version(&id).unwrap(), 1);
    assert!(store.load_conflict_set(&id).unwrap().members().is_empty());
}

#[test]
fn e2e_14_typed_supersedes_persists_and_reloads_across_database_reopen() {
    let path = unique_db_path("e2e14-persist");
    let relation = supersedes("supersedes-1", "fact-rev-old", "fact-rev-new");

    {
        let mut store = SqliteConflictStore::open(&path).unwrap();
        store.record_supersedes(&relation).unwrap();

        let loaded = store.load_supersedes(relation.supersedes_id()).unwrap();

        assert_eq!(loaded, relation);
        assert_eq!(
            store
                .list_supersedes_from(&fact_revision("fact-rev-old"))
                .unwrap(),
            vec![relation.clone()]
        );
    }

    {
        let store = SqliteConflictStore::open(&path).unwrap();

        let loaded = store.load_supersedes(relation.supersedes_id()).unwrap();

        assert_eq!(loaded, relation);
        assert_eq!(
            store
                .list_supersedes_from(&fact_revision("fact-rev-old"))
                .unwrap()
                .len(),
            1
        );
    }

    remove_db_files(&path);
}

#[test]
fn e2e_14_direct_supersedes_cycle_is_rejected() {
    let mut store = SqliteConflictStore::in_memory().unwrap();

    store
        .record_supersedes(&supersedes("edge-a-b", "A", "B"))
        .unwrap();

    assert_eq!(
        store.record_supersedes(&supersedes("edge-b-a", "B", "A")),
        Err(ConflictStoreError::SupersedesCycleDetected)
    );

    assert_eq!(
        store
            .list_supersedes_from(&fact_revision("B"))
            .unwrap()
            .len(),
        0
    );
}

#[test]
fn e2e_14_indirect_supersedes_cycle_is_rejected() {
    let mut store = SqliteConflictStore::in_memory().unwrap();

    store
        .record_supersedes(&supersedes("edge-a-b", "A", "B"))
        .unwrap();
    store
        .record_supersedes(&supersedes("edge-b-c", "B", "C"))
        .unwrap();

    assert_eq!(
        store.record_supersedes(&supersedes("edge-c-a", "C", "A")),
        Err(ConflictStoreError::SupersedesCycleDetected)
    );

    assert_eq!(
        store
            .list_supersedes_from(&fact_revision("C"))
            .unwrap()
            .len(),
        0
    );
}

#[test]
fn e2e_14_duplicate_supersedes_id_and_endpoint_pair_are_rejected() {
    let mut store = SqliteConflictStore::in_memory().unwrap();

    let first = supersedes("edge-a-b", "A", "B");
    store.record_supersedes(&first).unwrap();

    assert_eq!(
        store.record_supersedes(&first),
        Err(ConflictStoreError::AlreadyExists)
    );

    assert_eq!(
        store.record_supersedes(&supersedes("edge-a-b-other-id", "A", "B")),
        Err(ConflictStoreError::AlreadyExists)
    );
}

#[test]
fn e2e_14_corrupted_supersedes_columns_fail_closed_during_cycle_check() {
    let path = unique_db_path("e2e14-corrupted-columns");
    let relation = supersedes("edge-a-b", "A", "B");

    {
        let mut store = SqliteConflictStore::open(&path).unwrap();
        store.record_supersedes(&relation).unwrap();
    }

    // Tamper with the denormalized endpoint while preserving relation_json.
    {
        let connection = Connection::open(&path).unwrap();
        connection
            .execute(
                "UPDATE typed_supersedes
                 SET successor_id = 'X'
                 WHERE supersedes_id = ?1",
                rusqlite::params![relation.supersedes_id().as_str()],
            )
            .unwrap();
    }

    {
        let mut store = SqliteConflictStore::open(&path).unwrap();

        assert!(matches!(
            store.record_supersedes(&supersedes("edge-b-a", "B", "A")),
            Err(ConflictStoreError::CorruptedAggregate(_))
        ));

        // The rejected B -> A edge was not inserted.
        let count: i64 = Connection::open(&path)
            .unwrap()
            .query_row(
                "SELECT COUNT(*)
                 FROM typed_supersedes
                 WHERE predecessor_id = 'B' AND successor_id = 'A'",
                [],
                |row| row.get(0),
            )
            .unwrap();

        assert_eq!(count, 0);
    }

    remove_db_files(&path);
}

#[test]
fn e2e_13_two_connections_racing_same_version_allow_only_one_winner() {
    use std::sync::{Arc, Barrier};
    use std::thread;

    let path = unique_db_path("e2e13-concurrent-writers");
    let id = ConflictSetId::new("conflict-set-concurrent").unwrap();

    {
        let mut store = SqliteConflictStore::open(&path).unwrap();
        store
            .create_conflict_set(id.clone(), scope(), time("2026-12-01T09:00:00Z"))
            .unwrap();
        assert_eq!(store.conflict_set_version(&id).unwrap(), 1);
    }

    let barrier = Arc::new(Barrier::new(2));

    let mut first_store = SqliteConflictStore::open(&path).unwrap();
    let first_id = id.clone();
    let first_barrier = Arc::clone(&barrier);
    let first = thread::spawn(move || {
        first_barrier.wait();
        first_store.add_conflict_member(
            &first_id,
            1,
            member("fact-rev-concurrent-a", "evidence-concurrent-a"),
        )
    });

    let mut second_store = SqliteConflictStore::open(&path).unwrap();
    let second_id = id.clone();
    let second_barrier = Arc::clone(&barrier);
    let second = thread::spawn(move || {
        second_barrier.wait();
        second_store.add_conflict_member(
            &second_id,
            1,
            member("fact-rev-concurrent-b", "evidence-concurrent-b"),
        )
    });

    let results = [first.join().unwrap(), second.join().unwrap()];

    assert_eq!(results.iter().filter(|result| **result == Ok(2)).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|result| **result == Err(ConflictStoreError::VersionConflict))
            .count(),
        1
    );

    let store = SqliteConflictStore::open(&path).unwrap();
    assert_eq!(store.conflict_set_version(&id).unwrap(), 2);
    assert_eq!(store.load_conflict_set(&id).unwrap().members().len(), 1);

    remove_db_files(&path);
}

#[test]
fn e2e_14_load_supersedes_rejects_corrupted_supersedes_id_column() {
    let path = unique_db_path("e2e14-corrupted-supersedes-id");
    let relation = supersedes("edge-a-b", "A", "B");

    {
        let mut store = SqliteConflictStore::open(&path).unwrap();
        store.record_supersedes(&relation).unwrap();
    }

    // Tamper with the denormalized ID while preserving relation_json.
    {
        let connection = Connection::open(&path).unwrap();
        connection
            .execute(
                "UPDATE typed_supersedes
                 SET supersedes_id = 'tampered-id'
                 WHERE supersedes_id = ?1",
                rusqlite::params![relation.supersedes_id().as_str()],
            )
            .unwrap();
    }

    {
        let store = SqliteConflictStore::open(&path).unwrap();

        assert!(matches!(
            store.load_supersedes(&SupersedesId::new("tampered-id").unwrap()),
            Err(ConflictStoreError::CorruptedAggregate(_))
        ));

        assert!(matches!(
            store.load_supersedes(&SupersedesId::new("edge-a-b").unwrap()),
            Err(ConflictStoreError::CorruptedAggregate(_))
        ));
    }

    remove_db_files(&path);
}

#[test]
fn e2e_14_list_supersedes_from_rejects_corrupted_predecessor_column() {
    let path = unique_db_path("e2e14-corrupted-predecessor");
    let relation = supersedes("edge-a-b", "A", "B");

    {
        let mut store = SqliteConflictStore::open(&path).unwrap();
        store.record_supersedes(&relation).unwrap();
    }

    // Tamper with the denormalized predecessor while preserving relation_json.
    {
        let connection = Connection::open(&path).unwrap();
        connection
            .execute(
                "UPDATE typed_supersedes
                 SET predecessor_id = 'Z'
                 WHERE supersedes_id = ?1",
                rusqlite::params![relation.supersedes_id().as_str()],
            )
            .unwrap();
    }

    {
        let store = SqliteConflictStore::open(&path).unwrap();

        assert!(matches!(
            store.list_supersedes_from(&fact_revision("Z")),
            Err(ConflictStoreError::CorruptedAggregate(_))
        ));

        assert!(matches!(
            store.list_supersedes_from(&fact_revision("A")),
            Err(ConflictStoreError::CorruptedAggregate(_))
        ));
    }

    remove_db_files(&path);
}
