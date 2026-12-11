use rusqlite::Connection;
use std::path::PathBuf;

use memory_domain::{OpaqueId, ScopeKind, ScopeRef};
use memory_storage_sqlite::authority::SqliteDAuthority;
use memory_storage_sqlite::vector_index::{
    SqliteVectorIndex, VectorDocument, VectorIndexError, VectorSearchHit, VectorSearchQuery,
    VectorWatermark,
};

fn unique_db_path(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "vector-index-{label}-{}.sqlite",
        OpaqueId::new(uuid_like_id()).unwrap().as_str()
    ))
}

fn uuid_like_id() -> String {
    format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )
}

fn opaque(value: &str) -> OpaqueId {
    OpaqueId::new(value).unwrap()
}

fn scope(value: &str) -> ScopeRef {
    ScopeRef {
        scope_id: OpaqueId::new(value).expect("valid scope id"),
        scope_kind: ScopeKind::Project,
        namespace_key: value.to_owned(),
    }
}

fn watermark() -> VectorWatermark {
    VectorWatermark {
        partition_id: "partition-a".to_owned(),
        applied_through: 100,
        applied_fence_cursor: 100,
        permission_epoch: 7,
        verified_generation: 3,
        has_gap: false,
    }
}

fn document(
    memory: &str,
    scopes: Vec<ScopeRef>,
    embedding: Vec<f32>,
    cursor: u64,
) -> VectorDocument {
    VectorDocument {
        memory_id: opaque(memory),
        version_id: opaque(&format!("version-{memory}")),
        scope_refs: scopes,
        canonical_cursor: cursor,
        forget_fence_cursor: 0,
        permission_epoch: 7,
        embedding,
    }
}

fn query(scopes: Vec<ScopeRef>, embedding: Vec<f32>, limit: usize) -> VectorSearchQuery {
    VectorSearchQuery {
        partition_id: "partition-a".to_owned(),
        caller_scopes: scopes,
        query_embedding: embedding,
        limit,
        required_commit_cursor: 100,
        required_fence_cursor: 100,
        required_permission_epoch: 7,
        required_verified_generation: 3,
    }
}

fn remove_db_files(path: &PathBuf) {
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
    let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
}

// Every write goes through the caller-owned `ActiveWriteTx`; the index opens no
// transaction of its own. Fence verdicts come from `DAuthorityPort`, which
// reads the D authority projection on the connection handed to it.

fn ensure_authority_table(index: &SqliteVectorIndex) {
    index
        .connection()
        .execute_batch(
            "CREATE TABLE IF NOT EXISTS authoritative_canonical_fences (
                 target_kind TEXT NOT NULL CHECK(target_kind IN ('Memory','Version')),
                 target_id TEXT NOT NULL,
                 d_fence_generation INTEGER NOT NULL CHECK(d_fence_generation > 0),
                 d_commit_cursor INTEGER NOT NULL CHECK(d_commit_cursor > 0),
                 i_permission_epoch INTEGER NOT NULL CHECK(i_permission_epoch > 0),
                 reason_digest TEXT NOT NULL,
                 recorded_at TEXT NOT NULL,
                 PRIMARY KEY (target_kind, target_id)
             );
             CREATE TABLE IF NOT EXISTS canonical_authority_watermarks (
                 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                 max_d_fence_generation INTEGER NOT NULL CHECK(max_d_fence_generation >= 0),
                 max_i_permission_epoch INTEGER NOT NULL CHECK(max_i_permission_epoch >= 0)
             );
             INSERT OR IGNORE INTO canonical_authority_watermarks
                 (singleton, max_d_fence_generation, max_i_permission_epoch)
                 VALUES (1, 3, 7);",
        )
        .expect("create authoritative fence schema");
}

fn set_authority_generation(index: &SqliteVectorIndex, generation: u64) {
    ensure_authority_table(index);

    let generation = i64::try_from(generation).expect("generation fits SQLite integer");

    index
        .connection()
        .execute(
            "UPDATE canonical_authority_watermarks
             SET max_d_fence_generation = ?1
             WHERE singleton = 1",
            [generation],
        )
        .expect("advance authoritative fence generation");
}

fn record_fence(index: &SqliteVectorIndex, memory_id: &str) {
    ensure_authority_table(index);

    index
        .connection()
        .execute(
            "INSERT INTO authoritative_canonical_fences (
                 target_kind, target_id, d_fence_generation, d_commit_cursor,
                 i_permission_epoch, reason_digest, recorded_at
             ) VALUES ('Memory', ?1, 1, 1, 1, 'test-reason-digest', CURRENT_TIMESTAMP)",
            [memory_id],
        )
        .expect("record authoritative fence");
}

fn set_watermark(
    index: &mut SqliteVectorIndex,
    watermark: VectorWatermark,
) -> Result<(), VectorIndexError> {
    ensure_authority_table(index);
    let mut tx = index.begin_write()?;
    SqliteVectorIndex::set_watermark(&mut tx, watermark)?;
    tx.commit()
        .map_err(|error| VectorIndexError::Sqlite(format!("{error:?}")))
}

fn upsert(
    index: &mut SqliteVectorIndex,
    partition: &str,
    doc: &VectorDocument,
) -> Result<(), VectorIndexError> {
    ensure_authority_table(index);
    let mut tx = index.begin_write()?;
    SqliteVectorIndex::upsert_document(&mut tx, partition, doc, &SqliteDAuthority)?;
    tx.commit()
        .map_err(|error| VectorIndexError::Sqlite(format!("{error:?}")))
}

fn search(
    index: &SqliteVectorIndex,
    query: &VectorSearchQuery,
) -> Result<Vec<VectorSearchHit>, VectorIndexError> {
    ensure_authority_table(index);
    index.search(query, &SqliteDAuthority)
}

fn verify_and_clear_gap(
    index: &mut SqliteVectorIndex,
    recovered: VectorWatermark,
) -> Result<(), VectorIndexError> {
    ensure_authority_table(index);
    let mut tx = index.begin_write()?;
    SqliteVectorIndex::verify_and_clear_gap(&mut tx, recovered, &SqliteDAuthority)?;
    tx.commit()
        .map_err(|error| VectorIndexError::Sqlite(format!("{error:?}")))
}

#[test]
fn vector_index_scope_filtering_precedes_limit() {
    let mut index = SqliteVectorIndex::in_memory().unwrap();
    set_watermark(&mut index, watermark()).unwrap();

    upsert(
        &mut index,
        "partition-a",
        &document("outside-1", vec![scope("tenant-b")], vec![1.0, 0.0], 10),
    )
    .unwrap();
    upsert(
        &mut index,
        "partition-a",
        &document("outside-2", vec![scope("tenant-c")], vec![0.99, 0.01], 11),
    )
    .unwrap();
    upsert(
        &mut index,
        "partition-a",
        &document("inside", vec![scope("tenant-a")], vec![0.8, 0.2], 12),
    )
    .unwrap();

    let hits = search(&index, &query(vec![scope("tenant-a")], vec![1.0, 0.0], 1)).unwrap();

    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].memory_id, opaque("inside"));
}

#[test]
fn vector_index_forget_fence_suppresses_and_prevents_resurrection() {
    let mut index = SqliteVectorIndex::in_memory().unwrap();
    set_watermark(&mut index, watermark()).unwrap();

    let doc = document(
        "forgotten-memory",
        vec![scope("tenant-a")],
        vec![1.0, 0.0],
        10,
    );
    upsert(&mut index, "partition-a", &doc).unwrap();

    // The D authority is the only fence authority: no index-local table.
    record_fence(&index, doc.memory_id.as_str());

    let hits = index
        .search(
            &query(vec![scope("tenant-a")], vec![1.0, 0.0], 10),
            &SqliteDAuthority,
        )
        .unwrap();
    assert!(hits.is_empty());

    let mut tx = index.begin_write().unwrap();
    assert_eq!(
        SqliteVectorIndex::upsert_document(&mut tx, "partition-a", &doc, &SqliteDAuthority),
        Err(VectorIndexError::Forgotten)
    );
    drop(tx);
}

#[test]
fn vector_index_enforces_watermark_requirements() {
    let base_query = query(vec![scope("tenant-a")], vec![1.0, 0.0], 5);

    let index = SqliteVectorIndex::in_memory().unwrap();
    assert_eq!(search(&index, &base_query), Err(VectorIndexError::IndexGap));

    let mut gap_index = SqliteVectorIndex::in_memory().unwrap();
    let mut gap = watermark();
    gap.has_gap = true;
    set_watermark(&mut gap_index, gap).unwrap();
    assert_eq!(
        search(&gap_index, &base_query),
        Err(VectorIndexError::IndexGap)
    );

    let mut commit_index = SqliteVectorIndex::in_memory().unwrap();
    let mut commit_lag = watermark();
    commit_lag.applied_through = 99;
    set_watermark(&mut commit_index, commit_lag).unwrap();
    assert_eq!(
        search(&commit_index, &base_query),
        Err(VectorIndexError::CommitLag)
    );

    let mut fence_index = SqliteVectorIndex::in_memory().unwrap();
    let mut fence_lag = watermark();
    fence_lag.applied_fence_cursor = 99;
    set_watermark(&mut fence_index, fence_lag).unwrap();
    assert_eq!(
        search(&fence_index, &base_query),
        Err(VectorIndexError::FenceLag)
    );

    let mut epoch_index = SqliteVectorIndex::in_memory().unwrap();
    let mut epoch_mismatch = watermark();
    epoch_mismatch.permission_epoch = 8;
    set_watermark(&mut epoch_index, epoch_mismatch).unwrap();
    assert_eq!(
        search(&epoch_index, &base_query),
        Err(VectorIndexError::PermissionEpochMismatch)
    );

    let mut gen_index = SqliteVectorIndex::in_memory().unwrap();

    // Authority advances first, so projection generation 4 is admissible.
    set_authority_generation(&gen_index, 4);

    let mut generation_mismatch = watermark();
    generation_mismatch.verified_generation = 4;
    set_watermark(&mut gen_index, generation_mismatch).unwrap();

    // The projection is valid relative to authority, but does not satisfy this
    // query's required generation 3.
    assert_eq!(
        search(&gen_index, &base_query),
        Err(VectorIndexError::GenerationMismatch)
    );
}

#[test]
fn vector_index_set_watermark_rejects_corrupted_has_gap_value() {
    let path = unique_db_path("corrupt-watermark-has-gap");

    {
        let mut index = SqliteVectorIndex::open(&path).expect("open index");
        set_watermark(&mut index, watermark()).expect("set initial watermark");
    }

    {
        let connection = Connection::open(&path).expect("open database for corruption fixture");
        connection
            .execute(
                "UPDATE vector_watermarks SET has_gap = 2 WHERE partition_id = ?1",
                ["partition-a"],
            )
            .expect("corrupt has_gap value");
    }

    {
        let mut index = SqliteVectorIndex::open(&path).expect("reopen index");
        assert!(matches!(
            set_watermark(&mut index, watermark()),
            Err(VectorIndexError::CorruptedEntry(_))
        ));
    }

    remove_db_files(&path);
}

#[test]
fn vector_index_excludes_documents_above_snapshot_cursor() {
    let mut index = SqliteVectorIndex::in_memory().unwrap();
    set_watermark(&mut index, watermark()).unwrap();

    upsert(
        &mut index,
        "partition-a",
        &document("visible", vec![scope("tenant-a")], vec![1.0, 0.0], 90),
    )
    .unwrap();
    upsert(
        &mut index,
        "partition-a",
        &document("future", vec![scope("tenant-a")], vec![1.0, 0.0], 101),
    )
    .unwrap();

    let hits = search(&index, &query(vec![scope("tenant-a")], vec![1.0, 0.0], 10)).unwrap();

    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].memory_id, opaque("visible"));
}

#[test]
fn vector_index_persists_documents_and_watermarks_across_reopen() {
    let path = unique_db_path("persistence");

    {
        let mut index = SqliteVectorIndex::open(&path).unwrap();
        set_watermark(&mut index, watermark()).unwrap();
        upsert(
            &mut index,
            "partition-a",
            &document("persisted", vec![scope("tenant-a")], vec![1.0, 0.0], 10),
        )
        .unwrap();
    }

    {
        let index = SqliteVectorIndex::open(&path).unwrap();
        assert_eq!(
            index.load_watermark("partition-a").unwrap(),
            Some(watermark())
        );

        let hits = search(&index, &query(vec![scope("tenant-a")], vec![1.0, 0.0], 10)).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].memory_id, opaque("persisted"));
    }

    remove_db_files(&path);
}

#[test]
fn vector_index_corrupted_embedding_fails_closed() {
    let path = unique_db_path("corrupt-embedding");

    {
        let mut index = SqliteVectorIndex::open(&path).unwrap();
        set_watermark(&mut index, watermark()).unwrap();
        upsert(
            &mut index,
            "partition-a",
            &document(
                "corrupt-embedding",
                vec![scope("tenant-a")],
                vec![1.0, 0.0],
                10,
            ),
        )
        .unwrap();
    }

    {
        let connection = Connection::open(&path).unwrap();
        connection
            .execute(
                "UPDATE vector_documents SET embedding_json = '[1.0, NaN]'
                 WHERE memory_id = 'corrupt-embedding'",
                [],
            )
            .unwrap();
    }

    {
        let index = SqliteVectorIndex::open(&path).unwrap();

        assert!(matches!(
            search(&index, &query(vec![scope("tenant-a")], vec![1.0, 0.0], 10)),
            Err(VectorIndexError::CorruptedEntry(_))
        ));
    }

    remove_db_files(&path);
}

#[test]
fn vector_index_corrupted_scope_json_fails_closed() {
    let path = unique_db_path("corrupt-scope");

    {
        let mut index = SqliteVectorIndex::open(&path).unwrap();
        set_watermark(&mut index, watermark()).unwrap();
        upsert(
            &mut index,
            "partition-a",
            &document("corrupt-scope", vec![scope("tenant-a")], vec![1.0, 0.0], 10),
        )
        .unwrap();
    }

    {
        let connection = Connection::open(&path).unwrap();
        connection
            .execute(
                "UPDATE vector_documents SET scope_refs_json = '{not-json'
                 WHERE memory_id = 'corrupt-scope'",
                [],
            )
            .unwrap();
    }

    {
        let index = SqliteVectorIndex::open(&path).unwrap();

        assert!(matches!(
            search(&index, &query(vec![scope("tenant-a")], vec![1.0, 0.0], 10)),
            Err(VectorIndexError::CorruptedEntry(_))
        ));
    }

    remove_db_files(&path);
}

#[test]
fn vector_index_dimension_mismatch_fails_closed() {
    let path = unique_db_path("dimension-mismatch");
    let mut index = SqliteVectorIndex::open(&path).expect("open index");

    set_watermark(&mut index, watermark()).expect("set watermark");
    upsert(
        &mut index,
        "partition-a",
        &document("memory-a", vec![scope("tenant-a")], vec![1.0, 0.0], 10),
    )
    .expect("insert document");

    let mismatch = query(vec![scope("tenant-a")], vec![1.0, 0.0, 0.0], 5);

    assert!(matches!(
        search(&index, &mismatch),
        Err(VectorIndexError::InvalidQuery(_))
    ));

    drop(index);
    remove_db_files(&path);
}

#[test]
fn vector_index_watermark_rollback_and_unverified_gap_clear_are_rejected() {
    let path = unique_db_path("watermark-monotonicity");
    let mut index = SqliteVectorIndex::open(&path).expect("open index");

    set_authority_generation(&index, 4);

    let initial = watermark();
    set_watermark(&mut index, initial.clone()).expect("set initial watermark");

    let mut commit_rollback = initial.clone();
    commit_rollback.applied_through -= 1;
    assert_eq!(
        set_watermark(&mut index, commit_rollback),
        Err(VectorIndexError::CommitLag)
    );

    let mut fence_rollback = initial.clone();
    fence_rollback.applied_fence_cursor -= 1;
    assert_eq!(
        set_watermark(&mut index, fence_rollback),
        Err(VectorIndexError::FenceLag)
    );

    let mut permission_rollback = initial.clone();
    permission_rollback.permission_epoch -= 1;
    assert_eq!(
        set_watermark(&mut index, permission_rollback),
        Err(VectorIndexError::PermissionEpochMismatch)
    );

    let mut generation_rollback = initial.clone();
    generation_rollback.verified_generation -= 1;
    assert_eq!(
        set_watermark(&mut index, generation_rollback),
        Err(VectorIndexError::GenerationMismatch)
    );

    let mut gap_watermark = initial;
    gap_watermark.has_gap = true;
    set_watermark(&mut index, gap_watermark.clone()).expect("record index gap");

    let mut unverified_clear = gap_watermark;
    unverified_clear.has_gap = false;
    unverified_clear.verified_generation += 1;
    assert_eq!(
        set_watermark(&mut index, unverified_clear.clone()),
        Err(VectorIndexError::IndexGap)
    );

    upsert(
        &mut index,
        "partition-a",
        &document("memory-valid", vec![scope("tenant-a")], vec![1.0, 0.0], 10),
    )
    .expect("insert valid document");

    verify_and_clear_gap(&mut index, unverified_clear)
        .expect("clear gap after successful partition audit");

    assert!(
        !index
            .load_watermark("partition-a")
            .expect("load recovered watermark")
            .expect("watermark exists")
            .has_gap
    );

    drop(index);
    remove_db_files(&path);

    // A fenced document must prevent recovery even if its other fields are valid.
    let fenced_path = unique_db_path("watermark-fenced-document");
    let mut fenced_index = SqliteVectorIndex::open(&fenced_path).expect("open fenced index");

    set_authority_generation(&fenced_index, 4);

    let mut fenced_gap = watermark();
    fenced_gap.has_gap = true;
    set_watermark(&mut fenced_index, fenced_gap.clone()).expect("record fenced partition gap");

    let fenced_doc = document("memory-fenced", vec![scope("tenant-a")], vec![1.0, 0.0], 10);
    upsert(&mut fenced_index, "partition-a", &fenced_doc).expect("insert document before fence");
    record_fence(&fenced_index, fenced_doc.memory_id.as_str());

    let mut fenced_recovery = fenced_gap;
    fenced_recovery.has_gap = false;
    fenced_recovery.verified_generation += 1;
    assert_eq!(
        verify_and_clear_gap(&mut fenced_index, fenced_recovery),
        Err(VectorIndexError::Forgotten)
    );

    drop(fenced_index);
    remove_db_files(&fenced_path);

    // A document from another permission epoch must also prevent recovery.
    let wrong_epoch_path = unique_db_path("watermark-wrong-epoch");
    let mut wrong_epoch_index =
        SqliteVectorIndex::open(&wrong_epoch_path).expect("open wrong-epoch index");

    set_authority_generation(&wrong_epoch_index, 4);

    let mut wrong_epoch_gap = watermark();
    wrong_epoch_gap.has_gap = true;
    set_watermark(&mut wrong_epoch_index, wrong_epoch_gap.clone())
        .expect("record wrong-epoch partition gap");

    let mut wrong_epoch_doc = document(
        "memory-wrong-epoch",
        vec![scope("tenant-a")],
        vec![1.0, 0.0],
        10,
    );
    wrong_epoch_doc.permission_epoch = wrong_epoch_gap.permission_epoch + 1;
    upsert(&mut wrong_epoch_index, "partition-a", &wrong_epoch_doc)
        .expect("insert wrong-epoch document");

    let mut wrong_epoch_recovery = wrong_epoch_gap;
    wrong_epoch_recovery.has_gap = false;
    wrong_epoch_recovery.verified_generation += 1;
    assert_eq!(
        verify_and_clear_gap(&mut wrong_epoch_index, wrong_epoch_recovery),
        Err(VectorIndexError::PermissionEpochMismatch)
    );

    drop(wrong_epoch_index);
    remove_db_files(&wrong_epoch_path);
}

#[test]
fn vector_index_gap_recovery_rejects_document_fence_lag() {
    let mut index = SqliteVectorIndex::in_memory().expect("open index");

    set_authority_generation(&index, 4);

    let mut gap_watermark = watermark();
    gap_watermark.has_gap = true;
    set_watermark(&mut index, gap_watermark.clone()).expect("record index gap");

    let mut doc = document(
        "memory-fence-lag",
        vec![scope("tenant-a")],
        vec![1.0, 0.0],
        10,
    );
    doc.forget_fence_cursor = gap_watermark.applied_fence_cursor + 1;
    upsert(&mut index, "partition-a", &doc)
        .expect("insert document with an unapplied fence cursor");

    let mut recovered = gap_watermark;
    recovered.has_gap = false;
    recovered.verified_generation += 1;

    assert_eq!(
        verify_and_clear_gap(&mut index, recovered),
        Err(VectorIndexError::FenceLag)
    );
    assert!(
        index
            .load_watermark("partition-a")
            .expect("load watermark")
            .expect("watermark exists")
            .has_gap
    );
}

#[test]
fn vector_index_search_excludes_documents_above_required_fence_cursor() {
    let mut index = SqliteVectorIndex::in_memory().expect("open index");
    set_watermark(&mut index, watermark()).expect("set watermark");

    let mut doc = document(
        "memory-fence-cursor-ahead",
        vec![scope("tenant-a")],
        vec![1.0, 0.0],
        10,
    );
    doc.forget_fence_cursor = 101;
    upsert(&mut index, "partition-a", &doc)
        .expect("insert document with a future forget fence cursor");

    let fence_query = query(vec![scope("tenant-a")], vec![1.0, 0.0], 10);
    assert!(doc.canonical_cursor <= fence_query.required_commit_cursor);
    assert!(doc.forget_fence_cursor > fence_query.required_fence_cursor);
    assert!(search(&index, &fence_query)
        .expect("search succeeds")
        .is_empty());
}

#[test]
fn vector_index_stale_document_cannot_overwrite_newer_version() {
    let path = unique_db_path("stale-document");
    let mut index = SqliteVectorIndex::open(&path).expect("open index");

    set_watermark(&mut index, watermark()).expect("set watermark");

    let newer = document("memory-a", vec![scope("tenant-a")], vec![1.0, 0.0], 50);
    upsert(&mut index, "partition-a", &newer).expect("insert newer document");

    let stale = document("memory-a", vec![scope("tenant-a")], vec![0.0, 1.0], 49);

    assert_eq!(
        upsert(&mut index, "partition-a", &stale),
        Err(VectorIndexError::CommitLag)
    );

    drop(index);
    remove_db_files(&path);
}

#[test]
fn vector_projection_ahead_of_authority_fails_closed() {
    // 1. set_watermark: reject a new projection at generation 4 while the
    //    authority remains at generation 3.
    {
        let mut index = SqliteVectorIndex::in_memory().unwrap();

        let mut ahead = watermark();
        ahead.verified_generation = 4;

        assert_eq!(
            set_watermark(&mut index, ahead),
            Err(VectorIndexError::ProjectionAheadOfAuthority {
                partition_id: "partition-a".to_owned(),
                projection_generation: 4,
                authority_generation: 3,
            })
        );
    }

    // 2. verify_and_clear_gap: recovery must not clear a gap using a
    //    generation ahead of the authority.
    {
        let mut index = SqliteVectorIndex::in_memory().unwrap();

        let mut existing = watermark();
        existing.has_gap = true;
        set_watermark(&mut index, existing.clone()).unwrap();

        let mut recovered = existing;
        recovered.has_gap = false;
        recovered.verified_generation = 4;

        assert_eq!(
            verify_and_clear_gap(&mut index, recovered),
            Err(VectorIndexError::ProjectionAheadOfAuthority {
                partition_id: "partition-a".to_owned(),
                projection_generation: 4,
                authority_generation: 3,
            })
        );

        assert!(
            index
                .load_watermark("partition-a")
                .unwrap()
                .unwrap()
                .has_gap
        );
    }

    // 3. upsert_document: a legacy projection row already persisted at
    //    generation 4 must not accept new documents.
    {
        let mut index = SqliteVectorIndex::in_memory().unwrap();

        set_watermark(&mut index, watermark()).unwrap();

        index
            .connection()
            .execute(
                "UPDATE vector_watermarks
                 SET verified_generation = 4
                 WHERE partition_id = 'partition-a'",
                [],
            )
            .unwrap();

        let doc = document(
            "projection-ahead-upsert",
            vec![scope("tenant-a")],
            vec![1.0, 0.0],
            10,
        );

        assert_eq!(
            upsert(&mut index, "partition-a", &doc),
            Err(VectorIndexError::ProjectionAheadOfAuthority {
                partition_id: "partition-a".to_owned(),
                projection_generation: 4,
                authority_generation: 3,
            })
        );

        let exists: i64 = index
            .connection()
            .query_row(
                "SELECT COUNT(*)
                 FROM vector_documents
                 WHERE partition_id = 'partition-a'
                   AND memory_id = 'projection-ahead-upsert'",
                [],
                |row| row.get(0),
            )
            .unwrap();

        assert_eq!(exists, 0);
    }

    // 4. search: an existing projection ahead of the authority must never
    //    produce search results.
    {
        let mut index = SqliteVectorIndex::in_memory().unwrap();

        set_watermark(&mut index, watermark()).unwrap();

        index
            .connection()
            .execute(
                "UPDATE vector_watermarks
                 SET verified_generation = 4
                 WHERE partition_id = 'partition-a'",
                [],
            )
            .unwrap();

        let mut search_query = query(vec![scope("tenant-a")], vec![1.0, 0.0], 10);
        search_query.required_verified_generation = 4;

        assert_eq!(
            search(&index, &search_query),
            Err(VectorIndexError::ProjectionAheadOfAuthority {
                partition_id: "partition-a".to_owned(),
                projection_generation: 4,
                authority_generation: 3,
            })
        );
    }
}

#[test]
fn vector_projection_equal_to_authority_is_served() {
    let mut index = SqliteVectorIndex::in_memory().unwrap();

    // Fixture authority generation = 3, projection generation = 3.
    set_watermark(&mut index, watermark()).unwrap();

    let doc = document(
        "projection-equal",
        vec![scope("tenant-a")],
        vec![1.0, 0.0],
        10,
    );

    upsert(&mut index, "partition-a", &doc).unwrap();

    let hits = search(&index, &query(vec![scope("tenant-a")], vec![1.0, 0.0], 10)).unwrap();

    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].memory_id, opaque("projection-equal"));
}
