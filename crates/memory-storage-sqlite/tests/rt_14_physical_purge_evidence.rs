use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use memory_domain::{
    Claim, EpistemicStatus, Memory, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeKind, ScopeRef,
};
use memory_storage::{CommitRequest, MemoryStorage, StorageError};
use memory_storage_sqlite::fts5::{Fts5ConsistencyMode, Fts5SearchRequest};
use memory_storage_sqlite::{
    AnchorAuthKey, AnchorBinding, AntiRollbackAnchor, RestoreOutcome, SqliteMemoryStorage,
};
use rusqlite::types::ValueRef;
use rusqlite::Connection;

const CANARY: &str = "RT14CANARYSECRET";
const CANARY_V2: &str = "RT14CANARYV2PAYLOAD";

fn anchor_key() -> AnchorAuthKey {
    AnchorAuthKey::new([0x42; 32]).unwrap()
}

/// Each call creates an isolated authenticated-anchor fixture.
/// Removing the previous fixture is test-only isolation; production
/// authenticated writes retain their same-path monotonicity checks.
fn write_anchor_fixture(path: &Path, anchor: &AntiRollbackAnchor) {
    let _ = std::fs::remove_file(path);
    SqliteMemoryStorage::write_authenticated_anti_rollback_anchor(path, anchor, &anchor_key())
        .unwrap();
}

struct Paths {
    database: PathBuf,
    backup: PathBuf,
    snapshot: PathBuf,
    anchor: PathBuf,
    delete_database: PathBuf,
}

impl Paths {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        let prefix = format!("rt14-{}-{nonce}", std::process::id());
        let directory = std::env::temp_dir();

        Self {
            database: directory.join(format!("{prefix}.sqlite")),
            backup: directory.join(format!("{prefix}-backup.sqlite")),
            snapshot: directory.join(format!("{prefix}-snapshot.sqlite")),
            anchor: directory.join(format!("{prefix}-anchor.json")),
            delete_database: directory.join(format!("{prefix}-delete.sqlite")),
        }
    }

    fn cleanup(&self) {
        for path in [
            &self.database,
            &self.backup,
            &self.snapshot,
            &self.anchor,
            &self.delete_database,
        ] {
            remove_database_files(path);
        }

        let Some(parent) = self.backup.parent() else {
            return;
        };
        let Some(prefix) = self.backup.file_name().and_then(|name| name.to_str()) else {
            return;
        };
        let staging_prefix = format!("{prefix}-restore-staging-");

        if let Ok(entries) = std::fs::read_dir(parent) {
            for entry in entries.flatten() {
                if entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(&staging_prefix)
                {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
    }
}

impl Drop for Paths {
    fn drop(&mut self) {
        self.cleanup();
    }
}

fn remove_database_files(path: &Path) {
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let mut name = path.as_os_str().to_os_string();
        name.push(suffix);
        let _ = std::fs::remove_file(PathBuf::from(name));
    }
}

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).expect("valid opaque ID")
}

fn scope() -> ScopeRef {
    ScopeRef {
        scope_id: id("rt14-scope"),
        scope_kind: ScopeKind::User,
        namespace_key: "user:rt14".to_owned(),
    }
}

fn seed(store: &mut SqliteMemoryStorage) {
    let memory_id = id("rt14-memory");
    let version_1 = id("rt14-version");
    let version_2 = id("rt14-version-2");
    let scopes = [scope()];

    store
        .create_memory(
            Memory::from_parts_unchecked(
                memory_id.clone(),
                "knowledge".into(),
                scopes.to_vec(),
                None,
                MemoryLifecycle::Active,
                "default".into(),
                "normal".into(),
                "2026-12-04T00:00:00Z".into(),
                "2026-12-04T00:00:00Z".into(),
            ),
            &scopes,
        )
        .expect("create memory");

    for (version_id, number, parent, expected, payload, claim_id) in [
        (version_1.clone(), 1, None, None, CANARY, "rt14-claim"),
        (
            version_2.clone(),
            2,
            Some(version_1.clone()),
            Some(version_1.clone()),
            CANARY_V2,
            "rt14-claim-2",
        ),
    ] {
        store
            .commit_version(
                CommitRequest {
                    memory_id: memory_id.clone(),
                    expected_current_version: expected,
                    new_version: MemoryVersion {
                        memory_version_id: version_id.clone(),
                        memory_id: memory_id.clone(),
                        version_number: number,
                        parent_version_id: parent,
                        created_at: "2026-12-04T00:00:00Z".into(),
                        author_kind: "test".into(),
                        change_reason: "RT-14 physical purge evidence".into(),
                        claims: vec![Claim {
                            claim_id: id(claim_id),
                            subject_ref: id("rt14-subject"),
                            predicate: "contains-canary".into(),
                            object_value: payload.into(),
                            polarity: "positive".into(),
                            epistemic_status: EpistemicStatus::Observed,
                            confidence: None,
                            temporal_ref: None,
                            asserted_at: "2026-12-04T00:00:00Z".into(),
                            scope_refs: scopes.to_vec(),
                            qualifiers: vec![],
                            evidence_refs: vec![],
                        }],
                        entity_refs: vec![],
                        relation_refs: vec![],
                        source_refs: vec![],
                        provenance_refs: vec![],
                        content_digest: format!("rt14-digest-{number}"),
                        schema_version: "1".into(),
                    },
                    idempotency_key: format!("rt14-commit-{number}"),
                    request_digest: format!("rt14-request-{number}"),
                },
                &scopes,
            )
            .expect("commit version");

        store
            .upsert_fts5_entry(memory_id.as_str(), version_id.as_str(), payload, &scopes)
            .expect("index version");
    }
}

fn count_occurrences(bytes: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || bytes.len() < needle.len() {
        return 0;
    }

    bytes
        .windows(needle.len())
        .filter(|window| *window == needle)
        .count()
}

fn file_canary_hits(path: &Path, canary: &[u8]) -> usize {
    match std::fs::read(path) {
        Ok(bytes) => count_occurrences(&bytes, canary),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
        Err(error) => panic!("read {}: {error}", path.display()),
    }
}

fn assert_sidecars_clean(database: &Path) {
    let mut wal = database.as_os_str().to_os_string();
    wal.push("-wal");
    let mut shm = database.as_os_str().to_os_string();
    shm.push("-shm");

    assert_eq!(file_canary_hits(&PathBuf::from(wal), CANARY.as_bytes()), 0);
    assert_eq!(file_canary_hits(&PathBuf::from(shm), CANARY.as_bytes()), 0);
}

fn checkpoint_and_copy(source: &Path, destination: &Path) {
    let connection = Connection::open(source).expect("open checkpoint connection");
    let checkpoint: (i64, i64, i64) = connection
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })
        .expect("checkpoint source database");
    assert_eq!(checkpoint.0, 0);
    drop(connection);

    std::fs::copy(source, destination).expect("copy SQLite database");
}

fn assert_integrity_ok(path: &Path) {
    let connection = Connection::open(path).expect("open integrity-check database");
    let result: String = connection
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .expect("run integrity_check");
    assert_eq!(result, "ok");
}

fn assert_snapshot_has_d_fence(path: &Path, expected_generation: i64) {
    let connection = Connection::open(path).expect("open snapshot");
    let (generation,): (i64,) = connection
        .query_row(
            "SELECT d_fence_generation
             FROM authoritative_canonical_fences
             WHERE target_kind = 'Memory' AND target_id = 'rt14-memory'",
            [],
            |row| Ok((row.get(0)?,)),
        )
        .expect("read snapshot D fence");
    assert_eq!(generation, expected_generation);
}

fn assert_physical_unrecoverability(db_path: &Path) {
    let connection = Connection::open(db_path).expect("open purge database");

    let freelist: i64 = connection
        .query_row("PRAGMA freelist_count", [], |r| r.get(0))
        .expect("freelist_count");
    assert_eq!(freelist, 0);

    let checkpoint: (i64, i64, i64) = connection
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .expect("WAL checkpoint");
    assert_eq!(checkpoint, (0, 0, 0));

    let mut wal = db_path.as_os_str().to_os_string();
    wal.push("-wal");
    let wal = PathBuf::from(wal);
    assert!(!wal.exists() || std::fs::metadata(&wal).unwrap().len() == 0);

    let memory_json: String = connection
        .query_row(
            "SELECT memory_json FROM memories WHERE memory_id='rt14-memory'",
            [],
            |r| r.get(0),
        )
        .expect("read lifecycle");
    assert!(memory_json.contains("Forgotten"), "{memory_json}");

    let scan = |table: &str| -> usize {
        let mut statement = connection
            .prepare(&format!("SELECT * FROM {table}"))
            .expect("prepare scan");
        let columns = statement.column_count();
        let mut rows = statement.query([]).expect("scan rows");
        let mut hits = 0;
        while let Some(row) = rows.next().expect("next row") {
            for i in 0..columns {
                if let Ok(ValueRef::Blob(bytes) | ValueRef::Text(bytes)) = row.get_ref(i) {
                    hits += count_occurrences(bytes, CANARY.as_bytes());
                    hits += count_occurrences(bytes, CANARY_V2.as_bytes());
                }
            }
        }
        hits
    };

    assert_eq!(scan("versions"), 0);
    let documents: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM fts5_documents WHERE memory_id='rt14-memory'",
            [],
            |r| r.get(0),
        )
        .expect("count FTS documents");
    assert_eq!(documents, 0);

    for table in [
        "memories_fts_data",
        "memories_fts_idx",
        "memories_fts_docsize",
    ] {
        assert_eq!(scan(table), 0, "{table} contains canary bytes");
    }
    drop(connection);

    for suffix in ["", "-wal", "-shm"] {
        let mut name = db_path.as_os_str().to_os_string();
        name.push(suffix);
        let path = PathBuf::from(name);
        for canary in [CANARY.as_bytes(), CANARY_V2.as_bytes()] {
            assert_eq!(file_canary_hits(&path, canary), 0);
        }
    }
}

fn assert_anti_rollback_matrix(
    store: &mut SqliteMemoryStorage,
    backup: &Path,
    anchor_path: &Path,
    t1_sequence: i64,
    commit_cursor: u64,
) {
    let ahead_anchors = [
        (t1_sequence as u64 + 1, 1, commit_cursor),
        (1, 2, commit_cursor),
        (1, 1, commit_cursor + 1),
    ];

    for (d_fence_generation, i_permission_epoch, d_commit_cursor) in ahead_anchors {
        let anchor = AntiRollbackAnchor {
            anchor_id: "rt14-anchor".into(),
            d_fence_generation,
            i_permission_epoch,
            d_commit_cursor,
        };
        write_anchor_fixture(anchor_path, &anchor);

        assert!(matches!(
            store.restore_backup_with_authenticated_gate(backup, anchor_path, &anchor_key()),
            Err(StorageError::StaleVersion)
        ));
    }

    let altered_anchor = AntiRollbackAnchor {
        anchor_id: "rt14-altered-anchor".into(),
        d_fence_generation: 1,
        i_permission_epoch: 1,
        d_commit_cursor: commit_cursor,
    };
    write_anchor_fixture(anchor_path, &altered_anchor);
    assert!(store
        .restore_backup_with_authenticated_gate(backup, anchor_path, &anchor_key())
        .is_err());

    let mut unbound_name = backup.as_os_str().to_os_string();
    unbound_name.push("-unbound");
    let unbound = PathBuf::from(unbound_name);
    std::fs::copy(backup, &unbound).unwrap();
    {
        let conn = Connection::open(&unbound).unwrap();
        conn.execute("DELETE FROM restore_anchor_binding", [])
            .unwrap();
    }
    write_anchor_fixture(
        anchor_path,
        &AntiRollbackAnchor {
            anchor_id: "rt14-anchor".into(),
            d_fence_generation: 1,
            i_permission_epoch: 1,
            d_commit_cursor: commit_cursor,
        },
    );
    assert!(store
        .restore_backup_with_authenticated_gate(&unbound, anchor_path, &anchor_key())
        .is_err());
    remove_database_files(&unbound);
}

fn assert_isolated_cursor_rollback(
    store: &mut SqliteMemoryStorage,
    snapshot: &Path,
    anchor_path: &Path,
    t1_sequence: i64,
    commit_cursor: u64,
) {
    let anchor = AntiRollbackAnchor {
        anchor_id: "rt14-anchor".into(),
        d_fence_generation: t1_sequence as u64,
        i_permission_epoch: 1,
        d_commit_cursor: commit_cursor + 1,
    };
    write_anchor_fixture(anchor_path, &anchor);
    assert_eq!(
        store.restore_backup_with_authenticated_gate(snapshot, anchor_path, &anchor_key()),
        Err(StorageError::StaleVersion)
    );
    assert_eq!(store.read_memory(&id("rt14-memory"), &[scope()]), Ok(None));
}

fn assert_canonical_commit_authority_gate(
    store: &mut SqliteMemoryStorage,
    snapshot: &Path,
    anchor_path: &Path,
    t1_sequence: i64,
    commit_cursor: u64,
) {
    let mut missing_name = snapshot.as_os_str().to_os_string();
    missing_name.push("-missing-auth");
    let missing_auth = PathBuf::from(missing_name);
    std::fs::copy(snapshot, &missing_auth).unwrap();

    {
        let conn = Connection::open(&missing_auth).unwrap();
        conn.execute("DELETE FROM canonical_commit_authority", [])
            .unwrap();
    }

    let matching_anchor = AntiRollbackAnchor {
        anchor_id: "rt14-anchor".into(),
        d_fence_generation: t1_sequence as u64,
        i_permission_epoch: 1,
        d_commit_cursor: commit_cursor,
    };
    write_anchor_fixture(anchor_path, &matching_anchor);

    assert_eq!(
        store.restore_backup_with_authenticated_gate(&missing_auth, anchor_path, &anchor_key()),
        Err(StorageError::InvalidSchema)
    );
    assert_eq!(store.read_memory(&id("rt14-memory"), &[scope()]), Ok(None));
    remove_database_files(&missing_auth);

    let mut lower_name = snapshot.as_os_str().to_os_string();
    lower_name.push("-lower-canonical");
    let lower_canonical = PathBuf::from(lower_name);
    std::fs::copy(snapshot, &lower_canonical).unwrap();

    {
        let conn = Connection::open(&lower_canonical).unwrap();
        conn.execute(
            "UPDATE restore_anchor_binding SET d_commit_cursor = ?1 WHERE singleton = 1",
            [commit_cursor as i64 + 1],
        )
        .unwrap();
        conn.execute(
            "UPDATE canonical_commit_authority SET max_d_commit_cursor = ?1 WHERE singleton = 1",
            [commit_cursor as i64],
        )
        .unwrap();
    }

    let higher_anchor = AntiRollbackAnchor {
        anchor_id: "rt14-anchor".into(),
        d_fence_generation: t1_sequence as u64,
        i_permission_epoch: 1,
        d_commit_cursor: commit_cursor + 1,
    };
    write_anchor_fixture(anchor_path, &higher_anchor);

    assert_eq!(
        store.restore_backup_with_authenticated_gate(&lower_canonical, anchor_path, &anchor_key()),
        Err(StorageError::StaleVersion)
    );
    assert_eq!(store.read_memory(&id("rt14-memory"), &[scope()]), Ok(None));
    remove_database_files(&lower_canonical);

    let mut zero_name = snapshot.as_os_str().to_os_string();
    zero_name.push("-zero-canonical");
    let zero_canonical = PathBuf::from(zero_name);
    std::fs::copy(snapshot, &zero_canonical).unwrap();
    Connection::open(&zero_canonical)
        .unwrap()
        .execute(
            "UPDATE canonical_commit_authority SET max_d_commit_cursor = 0 WHERE singleton = 1",
            [],
        )
        .unwrap();
    write_anchor_fixture(anchor_path, &matching_anchor);
    assert_eq!(
        store.restore_backup_with_authenticated_gate(&zero_canonical, anchor_path, &anchor_key()),
        Err(StorageError::StaleVersion)
    );
    assert_eq!(store.read_memory(&id("rt14-memory"), &[scope()]), Ok(None));
    remove_database_files(&zero_canonical);

    let mut neg_name = snapshot.as_os_str().to_os_string();
    neg_name.push("-neg-binding");
    let neg_binding = PathBuf::from(neg_name);
    std::fs::copy(snapshot, &neg_binding).unwrap();
    Connection::open(&neg_binding)
        .unwrap()
        .execute(
            "UPDATE restore_anchor_binding SET d_commit_cursor = -1 WHERE singleton = 1",
            [],
        )
        .unwrap();
    assert_eq!(
        store.restore_backup_with_authenticated_gate(&neg_binding, anchor_path, &anchor_key()),
        Err(StorageError::InvalidSchema)
    );
    assert_eq!(store.read_memory(&id("rt14-memory"), &[scope()]), Ok(None));
    remove_database_files(&neg_binding);

    let mut lower_fence_name = snapshot.as_os_str().to_os_string();
    lower_fence_name.push("-lower-binding-fence");
    let lower_binding_fence = PathBuf::from(lower_fence_name);
    std::fs::copy(snapshot, &lower_binding_fence).unwrap();

    {
        let conn = Connection::open(&lower_binding_fence).unwrap();
        conn.execute(
            "UPDATE canonical_authority_watermarks
             SET max_d_fence_generation = ?1
             WHERE singleton = 1",
            [t1_sequence + 1],
        )
        .unwrap();
        conn.execute(
            "UPDATE restore_anchor_binding
             SET d_fence_generation = ?1
             WHERE singleton = 1",
            [t1_sequence],
        )
        .unwrap();
    }

    let higher_fence_anchor = AntiRollbackAnchor {
        anchor_id: "rt14-anchor".into(),
        d_fence_generation: t1_sequence as u64 + 1,
        i_permission_epoch: 1,
        d_commit_cursor: 1,
    };
    write_anchor_fixture(anchor_path, &higher_fence_anchor);

    assert_eq!(
        store.restore_backup_with_authenticated_gate(
            &lower_binding_fence,
            anchor_path,
            &anchor_key()
        ),
        Err(StorageError::StaleVersion)
    );
    assert_eq!(store.read_memory(&id("rt14-memory"), &[scope()]), Ok(None));
    remove_database_files(&lower_binding_fence);

    let mut lower_epoch_name = snapshot.as_os_str().to_os_string();
    lower_epoch_name.push("-lower-binding-epoch");
    let lower_binding_epoch = PathBuf::from(lower_epoch_name);
    std::fs::copy(snapshot, &lower_binding_epoch).unwrap();

    {
        let conn = Connection::open(&lower_binding_epoch).unwrap();
        conn.execute(
            "UPDATE canonical_authority_watermarks
             SET max_i_permission_epoch = 2
             WHERE singleton = 1",
            [],
        )
        .unwrap();
        conn.execute(
            "UPDATE restore_anchor_binding
             SET i_permission_epoch = 1
             WHERE singleton = 1",
            [],
        )
        .unwrap();
    }

    let higher_epoch_anchor = AntiRollbackAnchor {
        anchor_id: "rt14-anchor".into(),
        d_fence_generation: t1_sequence as u64,
        i_permission_epoch: 2,
        d_commit_cursor: 1,
    };
    write_anchor_fixture(anchor_path, &higher_epoch_anchor);

    assert_eq!(
        store.restore_backup_with_authenticated_gate(
            &lower_binding_epoch,
            anchor_path,
            &anchor_key()
        ),
        Err(StorageError::StaleVersion)
    );
    assert_eq!(store.read_memory(&id("rt14-memory"), &[scope()]), Ok(None));
    remove_database_files(&lower_binding_epoch);
}

fn assert_equal_anchor_restore(
    snapshot: &Path,
    anchor_path: &Path,
    t1_sequence: i64,
    commit_cursor: u64,
) {
    let mut target_name = snapshot.as_os_str().to_os_string();
    target_name.push("-equal-target");
    let target_path = PathBuf::from(target_name);
    let mut equal_store = SqliteMemoryStorage::open(&target_path).unwrap();
    write_anchor_fixture(
        anchor_path,
        &AntiRollbackAnchor {
            anchor_id: "rt14-anchor".into(),
            d_fence_generation: t1_sequence as u64,
            i_permission_epoch: 1,
            d_commit_cursor: commit_cursor,
        },
    );
    assert_eq!(
        equal_store
            .restore_backup_with_authenticated_gate(snapshot, anchor_path, &anchor_key())
            .unwrap(),
        RestoreOutcome::Activated
    );
    drop(equal_store);
    remove_database_files(&target_path);
}

#[test]
fn bind_restore_anchor_rejects_commit_cursor_and_binding_downgrades() {
    let paths = Paths::new();
    let mut store = SqliteMemoryStorage::open(&paths.database).unwrap();

    {
        let connection = Connection::open(&paths.database).unwrap();
        SqliteMemoryStorage::init_restore_anchor_schema(&connection).unwrap();
        connection
            .execute(
                "UPDATE canonical_commit_authority
                 SET max_d_commit_cursor = 5 WHERE singleton = 1",
                [],
            )
            .unwrap();
    }

    let stale_cursor = AntiRollbackAnchor {
        anchor_id: "rt14-binding-anchor".into(),
        d_fence_generation: 1,
        i_permission_epoch: 1,
        d_commit_cursor: 4,
    };
    assert_eq!(
        store.bind_restore_anchor(&stale_cursor),
        Err(StorageError::StaleVersion)
    );
    assert_eq!(store.restore_anchor_binding().unwrap(), None);

    {
        let connection = Connection::open(&paths.database).unwrap();
        connection
            .execute(
                "UPDATE canonical_commit_authority
                 SET max_d_commit_cursor = 1 WHERE singleton = 1",
                [],
            )
            .unwrap();
    }

    let original = AntiRollbackAnchor {
        anchor_id: "rt14-binding-anchor".into(),
        d_fence_generation: 2,
        i_permission_epoch: 2,
        d_commit_cursor: 2,
    };
    store.bind_restore_anchor(&original).unwrap();

    for downgraded in [
        AntiRollbackAnchor {
            d_fence_generation: 1,
            ..original.clone()
        },
        AntiRollbackAnchor {
            i_permission_epoch: 1,
            ..original.clone()
        },
        AntiRollbackAnchor {
            d_commit_cursor: 1,
            ..original.clone()
        },
    ] {
        assert_eq!(
            store.bind_restore_anchor(&downgraded),
            Err(StorageError::StaleVersion)
        );
    }

    assert_eq!(
        store.restore_anchor_binding().unwrap(),
        Some(memory_storage_sqlite::AnchorBinding {
            anchor_id: original.anchor_id,
            d_fence_generation: 2,
            i_permission_epoch: 2,
            d_commit_cursor: 2,
        })
    );
}

#[test]
fn restore_rejects_candidates_older_than_live_authority_and_cleans_staging() {
    let paths = Paths::new();

    {
        let mut candidate = SqliteMemoryStorage::open(&paths.backup).unwrap();
        {
            let connection = Connection::open(&paths.backup).unwrap();
            SqliteMemoryStorage::init_restore_anchor_schema(&connection).unwrap();
            connection
                .execute(
                    "UPDATE canonical_authority_watermarks
                     SET max_d_fence_generation = 1,
                         max_i_permission_epoch = 1
                     WHERE singleton = 1",
                    [],
                )
                .unwrap();
            connection
                .execute(
                    "UPDATE canonical_commit_authority
                     SET max_d_commit_cursor = 1 WHERE singleton = 1",
                    [],
                )
                .unwrap();
        }

        candidate
            .bind_restore_anchor(&AntiRollbackAnchor {
                anchor_id: "rt14-stale-anchor".into(),
                d_fence_generation: 1,
                i_permission_epoch: 1,
                d_commit_cursor: 1,
            })
            .unwrap();
    }

    write_anchor_fixture(
        &paths.anchor,
        &AntiRollbackAnchor {
            anchor_id: "rt14-stale-anchor".into(),
            d_fence_generation: 1,
            i_permission_epoch: 1,
            d_commit_cursor: 1,
        },
    );

    for (column, value) in [
        ("max_d_fence_generation", 2_i64),
        ("max_i_permission_epoch", 2_i64),
    ] {
        let mut target_name = paths.database.as_os_str().to_os_string();
        target_name.push(format!("-{column}"));
        let target_path = PathBuf::from(target_name);
        let mut store = SqliteMemoryStorage::open(&target_path).unwrap();

        Connection::open(&target_path)
            .unwrap()
            .execute(
                &format!(
                    "UPDATE canonical_authority_watermarks
                     SET {column} = ?1 WHERE singleton = 1"
                ),
                [value],
            )
            .unwrap();

        assert_eq!(
            store.restore_backup_with_authenticated_gate(
                &paths.backup,
                &paths.anchor,
                &anchor_key()
            ),
            Err(StorageError::StaleVersion)
        );
        assert_eq!(
            store
                .canonical_authority_watermarks()
                .unwrap()
                .max_d_fence_generation
                + store
                    .canonical_authority_watermarks()
                    .unwrap()
                    .max_i_permission_epoch,
            value as u64
        );

        let prefix = format!(
            "{}-restore-staging-",
            paths.backup.file_name().unwrap().to_string_lossy()
        );
        assert!(!std::fs::read_dir(paths.backup.parent().unwrap())
            .unwrap()
            .flatten()
            .any(|entry| entry.file_name().to_string_lossy().starts_with(&prefix)));

        drop(store);
        remove_database_files(&target_path);
    }

    let mut cursor_name = paths.database.as_os_str().to_os_string();
    cursor_name.push("-commit-cursor");
    let cursor_path = PathBuf::from(cursor_name);
    let mut cursor_store = SqliteMemoryStorage::open(&cursor_path).unwrap();

    Connection::open(&cursor_path)
        .unwrap()
        .execute(
            "UPDATE canonical_commit_authority
             SET max_d_commit_cursor = 2 WHERE singleton = 1",
            [],
        )
        .unwrap();

    assert_eq!(
        cursor_store.restore_backup_with_authenticated_gate(
            &paths.backup,
            &paths.anchor,
            &anchor_key()
        ),
        Err(StorageError::StaleVersion)
    );
    assert_eq!(cursor_store.canonical_commit_cursor().unwrap(), 2);

    let prefix = format!(
        "{}-restore-staging-",
        paths.backup.file_name().unwrap().to_string_lossy()
    );
    assert!(!std::fs::read_dir(paths.backup.parent().unwrap())
        .unwrap()
        .flatten()
        .any(|entry| entry.file_name().to_string_lossy().starts_with(&prefix)));

    drop(cursor_store);
    remove_database_files(&cursor_path);
}

#[test]
fn physical_purge_proves_canary_absence_and_restore_anti_rollback() {
    let paths = Paths::new();

    let mut store = SqliteMemoryStorage::open(&paths.database).expect("open primary database");
    seed(&mut store);
    let commit_cursor = store.canonical_commit_cursor().expect("read commit cursor");

    {
        let connection = Connection::open(&paths.database).expect("open restore schema connection");
        SqliteMemoryStorage::init_restore_anchor_schema(&connection)
            .expect("initialize restore anchor schema");
    }

    let binding_anchor = AntiRollbackAnchor {
        anchor_id: "rt14-anchor".to_owned(),
        d_fence_generation: 1,
        i_permission_epoch: 1,
        d_commit_cursor: commit_cursor,
    };
    store
        .bind_restore_anchor(&binding_anchor)
        .expect("bind restore anchor");

    checkpoint_and_copy(&paths.database, &paths.backup);
    assert!(
        file_canary_hits(&paths.backup, CANARY.as_bytes()) > 0,
        "pre-purge backup must contain the canary"
    );

    let t1_sequence = store
        .forget_t1(&id("rt14-memory"), "rt14-forget-reason", &[scope()])
        .expect("T1 writes authoritative D fence");
    assert!(t1_sequence > 0);

    let t2 = store
        .forget_t2(&id("rt14-memory"), CANARY.as_bytes())
        .expect("T2 physically purges canary");
    assert_eq!(t2.fence_sequence, t1_sequence);
    assert_eq!(t2.cleanup_state, "done");
    assert_eq!(t2.canary_hits, 0);
    assert_eq!(t2.erased_documents, 0);
    assert!(store
        .pending_forget_cleanup()
        .expect("read cleanup queue")
        .is_empty());

    assert_eq!(
        store
            .canary_hits(CANARY.as_bytes())
            .expect("scan DB and sidecars"),
        0
    );
    assert_sidecars_clean(&paths.database);
    assert_physical_unrecoverability(&paths.database);

    assert_anti_rollback_matrix(
        &mut store,
        &paths.backup,
        &paths.anchor,
        t1_sequence,
        commit_cursor,
    );
    assert_eq!(store.read_memory(&id("rt14-memory"), &[scope()]), Ok(None));

    Connection::open(&paths.database)
        .unwrap()
        .execute(
            "UPDATE canonical_commit_authority SET max_d_commit_cursor = ?1 WHERE singleton = 1",
            [commit_cursor as i64],
        )
        .unwrap();
    checkpoint_and_copy(&paths.database, &paths.snapshot);
    assert_eq!(file_canary_hits(&paths.snapshot, CANARY.as_bytes()), 0);
    assert_eq!(file_canary_hits(&paths.snapshot, CANARY_V2.as_bytes()), 0);
    assert_integrity_ok(&paths.snapshot);
    assert_snapshot_has_d_fence(&paths.snapshot, t1_sequence);
    assert_isolated_cursor_rollback(
        &mut store,
        &paths.snapshot,
        &paths.anchor,
        t1_sequence,
        commit_cursor,
    );
    assert_canonical_commit_authority_gate(
        &mut store,
        &paths.snapshot,
        &paths.anchor,
        t1_sequence,
        commit_cursor,
    );
    assert_equal_anchor_restore(&paths.snapshot, &paths.anchor, t1_sequence, commit_cursor);
}

#[test]
fn rollback_journal_delete_mode_purge_leaves_no_journal_or_canary() {
    let paths = Paths::new();

    {
        let connection =
            Connection::open(&paths.delete_database).expect("open rollback-journal database");
        let journal_mode: String = connection
            .query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))
            .expect("switch to DELETE journal mode");
        assert_eq!(journal_mode.to_ascii_lowercase(), "delete");

        connection
            .execute_batch(
                "PRAGMA secure_delete=ON;
                 CREATE TABLE purge_probe (id INTEGER PRIMARY KEY, payload BLOB NOT NULL);",
            )
            .expect("initialize rollback-journal probe");

        connection
            .execute(
                "INSERT INTO purge_probe(payload) VALUES (?1)",
                [CANARY.as_bytes()],
            )
            .expect("insert rollback-journal canary");

        let stored: Vec<u8> = connection
            .query_row("SELECT payload FROM purge_probe WHERE id=1", [], |row| {
                row.get(0)
            })
            .expect("read seeded canary");
        assert_eq!(stored, CANARY.as_bytes());

        connection
            .execute_batch(
                "BEGIN IMMEDIATE;
                 DELETE FROM purge_probe;
                 COMMIT;
                 VACUUM;",
            )
            .expect("purge and compact rollback-journal database");
    }

    assert_eq!(
        file_canary_hits(&paths.delete_database, CANARY.as_bytes()),
        0
    );

    let journal_path = {
        let mut name = paths.delete_database.as_os_str().to_os_string();
        name.push("-journal");
        PathBuf::from(name)
    };
    assert!(
        !journal_path.exists(),
        "DELETE-mode rollback journal must not remain after commit"
    );

    assert_integrity_ok(&paths.delete_database);
}

#[test]
fn restore_serializes_with_concurrent_live_authority_advance() {
    let paths = Paths::new();
    let live_path = paths.snapshot.clone();
    let anchor = AntiRollbackAnchor {
        anchor_id: "rt14-concurrent-restore-anchor".to_owned(),
        d_fence_generation: 1,
        i_permission_epoch: 1,
        d_commit_cursor: 1,
    };

    // Build a valid candidate whose authority state is exactly (1, 1, 1).
    let mut candidate_store =
        SqliteMemoryStorage::open(&paths.database).expect("open candidate database");
    {
        let connection = Connection::open(&paths.database).expect("open candidate connection");
        connection
            .execute_batch(
                "UPDATE canonical_authority_watermarks
                 SET max_d_fence_generation = 1,
                     max_i_permission_epoch = 1
                 WHERE singleton = 1;
                 UPDATE canonical_commit_authority
                 SET max_d_commit_cursor = 1
                 WHERE singleton = 1;",
            )
            .expect("initialize candidate authority state");
        SqliteMemoryStorage::init_restore_anchor_schema(&connection)
            .expect("initialize candidate restore-anchor schema");
    }
    candidate_store
        .bind_restore_anchor(&anchor)
        .expect("bind candidate restore anchor");
    drop(candidate_store);
    checkpoint_and_copy(&paths.database, &paths.backup);
    write_anchor_fixture(&paths.anchor, &anchor);

    // Initialize a distinct live database at the same authority state.
    let store = SqliteMemoryStorage::open(&live_path).expect("open live database");
    Connection::open(&live_path)
        .expect("open live authority connection")
        .execute_batch(
            "UPDATE canonical_authority_watermarks
             SET max_d_fence_generation = 1,
                 max_i_permission_epoch = 1
             WHERE singleton = 1;
             UPDATE canonical_commit_authority
             SET max_d_commit_cursor = 1
             WHERE singleton = 1;",
        )
        .expect("initialize live authority state");

    // Hold the live write lock while the restore worker attempts to acquire it.
    let lock_connection = Connection::open(&live_path).expect("open competing writer");
    lock_connection
        .execute_batch("BEGIN IMMEDIATE;")
        .expect("acquire competing writer lock");

    let backup_path = paths.backup.clone();
    let anchor_path = paths.anchor.clone();
    let (started_tx, started_rx) = mpsc::channel();
    let worker = thread::spawn(move || {
        let mut store = store;
        started_tx.send(()).expect("signal restore worker start");
        let result =
            store.restore_backup_with_authenticated_gate(&backup_path, &anchor_path, &anchor_key());
        (store, result)
    });

    started_rx.recv().expect("wait for restore worker start");
    thread::sleep(Duration::from_millis(100));
    lock_connection
        .execute(
            "UPDATE canonical_authority_watermarks
             SET max_d_fence_generation = 2
             WHERE singleton = 1",
            [],
        )
        .expect("advance live D-fence generation");
    lock_connection
        .execute_batch("COMMIT;")
        .expect("commit concurrent authority advance");

    let (store, restore_result) = worker.join().expect("join restore worker");
    assert_eq!(restore_result, Err(StorageError::StaleVersion));
    assert_eq!(
        store
            .canonical_authority_watermarks()
            .expect("read live authority watermarks")
            .max_d_fence_generation,
        2
    );

    let staging_prefix = format!(
        "{}-restore-staging-",
        paths.backup.file_name().unwrap().to_string_lossy()
    );
    assert!(
        !std::fs::read_dir(paths.backup.parent().unwrap())
            .expect("read staging directory")
            .flatten()
            .any(|entry| entry
                .file_name()
                .to_string_lossy()
                .starts_with(&staging_prefix)),
        "failed restore must remove all staging files"
    );
}

#[test]
fn restore_updates_live_database_and_cleans_staging_artifacts() {
    let paths = Paths::new();
    let live_path = paths.snapshot.clone();
    let mut source = SqliteMemoryStorage::open(&paths.database).expect("open restore source");
    seed(&mut source);

    let commit_cursor = source
        .canonical_commit_cursor()
        .expect("read source commit cursor");
    {
        let connection =
            Connection::open(&paths.database).expect("open source authority connection");
        connection
            .execute(
                "UPDATE canonical_authority_watermarks
                 SET max_d_fence_generation = 1,
                     max_i_permission_epoch = 1
                 WHERE singleton = 1",
                [],
            )
            .expect("set source authority watermarks");
        SqliteMemoryStorage::init_restore_anchor_schema(&connection)
            .expect("initialize source restore-anchor schema");
    }

    let anchor = AntiRollbackAnchor {
        anchor_id: "rt14-durable-restore-anchor".into(),
        d_fence_generation: 1,
        i_permission_epoch: 1,
        d_commit_cursor: commit_cursor,
    };
    source
        .bind_restore_anchor(&anchor)
        .expect("bind source restore anchor");
    checkpoint_and_copy(&paths.database, &paths.backup);
    write_anchor_fixture(&paths.anchor, &anchor);

    let mut target = SqliteMemoryStorage::open(&live_path).expect("open live restore target");
    assert_eq!(
        target
            .restore_backup_with_authenticated_gate(&paths.backup, &paths.anchor, &anchor_key())
            .expect("restore backup into live database"),
        RestoreOutcome::Activated
    );

    let independent = Connection::open(&live_path).expect("open independent restored handle");
    let density: (i64, i64) = independent
        .query_row(
            "SELECT COUNT(*), COALESCE(MAX(commit_sequence), 0) FROM commit_log",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("read restored commit sequence from live path");
    assert_eq!(density, (2, 2));

    let binding: (String, i64, i64, i64) = independent
        .query_row(
            "SELECT anchor_id, d_fence_generation,
                    i_permission_epoch, d_commit_cursor
             FROM restore_anchor_binding WHERE singleton = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .expect("read restored anchor binding from live path");
    assert_eq!(
        binding,
        (anchor.anchor_id.clone(), 1, 1, commit_cursor as i64)
    );
    drop(independent);

    let staging_prefix = format!(
        "{}-restore-staging-",
        paths.backup.file_name().unwrap().to_string_lossy()
    );
    assert!(
        !std::fs::read_dir(paths.backup.parent().unwrap())
            .expect("read staging directory")
            .flatten()
            .any(|entry| entry
                .file_name()
                .to_string_lossy()
                .starts_with(&staging_prefix)),
        "successful restore must remove staging database and sidecars"
    );

    {
        let connection = Connection::open(&live_path).expect("open post-restore writer connection");
        connection
            .execute_batch(
                "CREATE TABLE restore_durability_probe (
                    value TEXT PRIMARY KEY
                 );",
            )
            .expect("create post-restore durability probe");
        connection
            .execute(
                "INSERT INTO restore_durability_probe(value) VALUES ('durable')",
                [],
            )
            .expect("write after restore");
    }

    drop(target);
    drop(source);

    let reopened = SqliteMemoryStorage::open(&live_path).expect("reopen restored live database");
    let connection = Connection::open(&live_path).expect("open reopened raw database");
    let value: String = connection
        .query_row("SELECT value FROM restore_durability_probe", [], |row| {
            row.get(0)
        })
        .expect("read durable post-restore write");
    assert_eq!(value, "durable");
    assert_eq!(
        reopened
            .restore_anchor_binding()
            .expect("read binding after reopen"),
        Some(AnchorBinding {
            anchor_id: anchor.anchor_id,
            d_fence_generation: 1,
            i_permission_epoch: 1,
            d_commit_cursor: commit_cursor,
        })
    );
}

#[test]
fn restore_rejects_different_live_anchor_identity_and_cleans_staging() {
    let paths = Paths::new();

    // Build a valid candidate with an anchor identity distinct from the live binding.
    let mut candidate_store =
        SqliteMemoryStorage::open(&paths.database).expect("open candidate database");
    seed(&mut candidate_store);
    let candidate_commit_cursor = candidate_store
        .canonical_commit_cursor()
        .expect("read candidate commit cursor");
    {
        let connection =
            Connection::open(&paths.database).expect("open candidate authority connection");
        connection
            .execute(
                "UPDATE canonical_authority_watermarks
                 SET max_d_fence_generation = 1,
                     max_i_permission_epoch = 1
                 WHERE singleton = 1",
                [],
            )
            .expect("set candidate authority watermarks");
        SqliteMemoryStorage::init_restore_anchor_schema(&connection)
            .expect("initialize candidate restore-anchor schema");
    }

    let candidate_anchor = AntiRollbackAnchor {
        anchor_id: "rt14-candidate-anchor-identity".into(),
        d_fence_generation: 1,
        i_permission_epoch: 1,
        d_commit_cursor: candidate_commit_cursor,
    };
    candidate_store
        .bind_restore_anchor(&candidate_anchor)
        .expect("bind candidate restore anchor");
    drop(candidate_store);
    checkpoint_and_copy(&paths.database, &paths.backup);
    write_anchor_fixture(&paths.anchor, &candidate_anchor);

    // Give the live database equal counters but a different, already-bound identity.
    let mut live_store = SqliteMemoryStorage::open(&paths.snapshot).expect("open live database");
    seed(&mut live_store);
    let live_commit_cursor = live_store
        .canonical_commit_cursor()
        .expect("read live commit cursor");
    assert_eq!(live_commit_cursor, candidate_commit_cursor);
    {
        let connection = Connection::open(&paths.snapshot).expect("open live authority connection");
        connection
            .execute(
                "UPDATE canonical_authority_watermarks
                 SET max_d_fence_generation = 1,
                     max_i_permission_epoch = 1
                 WHERE singleton = 1",
                [],
            )
            .expect("set live authority watermarks");
        SqliteMemoryStorage::init_restore_anchor_schema(&connection)
            .expect("initialize live restore-anchor schema");
    }

    let live_anchor = AntiRollbackAnchor {
        anchor_id: "rt14-live-anchor-identity".into(),
        d_fence_generation: 1,
        i_permission_epoch: 1,
        d_commit_cursor: live_commit_cursor,
    };
    live_store
        .bind_restore_anchor(&live_anchor)
        .expect("bind live restore anchor");
    let previous_binding = live_store
        .restore_anchor_binding()
        .expect("read live restore anchor binding");
    assert_eq!(
        previous_binding,
        Some(AnchorBinding {
            anchor_id: live_anchor.anchor_id,
            d_fence_generation: 1,
            i_permission_epoch: 1,
            d_commit_cursor: live_commit_cursor,
        })
    );

    assert_eq!(
        live_store.restore_backup_with_authenticated_gate(
            &paths.backup,
            &paths.anchor,
            &anchor_key()
        ),
        Err(StorageError::IdempotencyConflict)
    );
    assert_eq!(
        live_store
            .restore_anchor_binding()
            .expect("read binding after rejected restore"),
        previous_binding,
        "rejected restore must preserve the live anchor binding"
    );

    let staging_prefix = format!(
        "{}-restore-staging-",
        paths.backup.file_name().unwrap().to_string_lossy()
    );
    assert!(
        !std::fs::read_dir(paths.backup.parent().unwrap())
            .expect("read staging directory")
            .flatten()
            .any(|entry| entry
                .file_name()
                .to_string_lossy()
                .starts_with(&staging_prefix)),
        "rejected restore must remove all staging files"
    );
}

#[test]
fn bind_restore_anchor_serializes_with_concurrent_authority_advances() {
    for (table, column) in [
        ("canonical_authority_watermarks", "max_d_fence_generation"),
        ("canonical_authority_watermarks", "max_i_permission_epoch"),
        ("canonical_commit_authority", "max_d_commit_cursor"),
    ] {
        let paths = Paths::new();
        let mut store = SqliteMemoryStorage::open(&paths.database).expect("open binding database");

        {
            let connection =
                Connection::open(&paths.database).expect("open restore schema connection");
            SqliteMemoryStorage::init_restore_anchor_schema(&connection)
                .expect("initialize restore anchor schema");
        }

        let anchor = AntiRollbackAnchor {
            anchor_id: format!("rt14-concurrent-bind-{column}"),
            d_fence_generation: 1,
            i_permission_epoch: 1,
            d_commit_cursor: 1,
        };
        let previous_binding = AnchorBinding {
            anchor_id: anchor.anchor_id.clone(),
            d_fence_generation: 1,
            i_permission_epoch: 1,
            d_commit_cursor: 1,
        };
        store
            .bind_restore_anchor(&anchor)
            .expect("bind initial restore anchor");

        let lock_connection = Connection::open(&paths.database).expect("open competing writer");
        lock_connection
            .execute_batch("BEGIN IMMEDIATE;")
            .expect("acquire competing writer lock");

        let worker_anchor = anchor.clone();
        let (started_tx, started_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            started_tx.send(()).expect("signal binding worker start");
            let result = store.bind_restore_anchor(&worker_anchor);
            (store, result)
        });

        started_rx.recv().expect("wait for binding worker start");
        thread::sleep(Duration::from_millis(100));
        lock_connection
            .execute(
                &format!("UPDATE {table} SET {column} = 2 WHERE singleton = 1"),
                [],
            )
            .expect("advance authority while binding worker is blocked");
        lock_connection
            .execute_batch("COMMIT;")
            .expect("commit concurrent authority advance");

        let (store, bind_result) = worker.join().expect("join binding worker");
        assert_eq!(bind_result, Err(StorageError::StaleVersion));
        assert_eq!(
            store
                .restore_anchor_binding()
                .expect("read restore anchor binding"),
            Some(previous_binding),
            "rejected stale bind must preserve the previous binding for {column}"
        );

        drop(store);
        paths.cleanup();
    }
}

#[derive(Debug)]
struct PhysicalPurgeEvidenceMatrix {
    wal_canary_hits: usize,
    shm_canary_hits: usize,
    rollback_journal_absent_and_clean: bool,
    backup_anti_rollback_rejected: bool,
    backup_physically_purged_and_unrecoverable: bool,
    snapshot_clean_integrity_and_d_fenced: bool,
}

#[test]
fn rt14_physical_purge_evidence_matrix() {
    let paths = Paths::new();
    let mut store = SqliteMemoryStorage::open(&paths.database).expect("open primary database");

    seed(&mut store);
    let commit_cursor = store.canonical_commit_cursor().expect("read commit cursor");

    {
        let connection = Connection::open(&paths.database).expect("open restore schema connection");
        SqliteMemoryStorage::init_restore_anchor_schema(&connection)
            .expect("initialize restore anchor schema");
    }

    let binding_anchor = AntiRollbackAnchor {
        anchor_id: "rt14-anchor".to_owned(),
        d_fence_generation: 1,
        i_permission_epoch: 1,
        d_commit_cursor: commit_cursor,
    };
    store
        .bind_restore_anchor(&binding_anchor)
        .expect("bind restore anchor");

    checkpoint_and_copy(&paths.database, &paths.backup);
    assert!(
        file_canary_hits(&paths.backup, CANARY.as_bytes()) > 0,
        "pre-purge backup should contain the canary"
    );

    let binding: (i64, i64, i64) = Connection::open(&paths.backup)
        .unwrap()
        .query_row(
            "SELECT d_fence_generation, i_permission_epoch, d_commit_cursor
             FROM restore_anchor_binding",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(binding, (1, 1, commit_cursor as i64));

    let t1_sequence = store
        .forget_t1(&id("rt14-memory"), "rt14-forget-reason", &[scope()])
        .expect("T1");
    assert!(t1_sequence > 0);

    let t2 = store
        .forget_t2(&id("rt14-memory"), CANARY.as_bytes())
        .expect("T2");
    assert_eq!(t2.fence_sequence, t1_sequence);
    assert_eq!(t2.cleanup_state, "done");
    assert_eq!(t2.canary_hits, 0);
    assert_eq!(t2.erased_documents, 0);
    assert!(store
        .pending_forget_cleanup()
        .expect("read cleanup queue")
        .is_empty());
    assert_eq!(
        store
            .canary_hits(CANARY.as_bytes())
            .expect("scan database and sidecars"),
        0
    );
    assert_sidecars_clean(&paths.database);
    assert_physical_unrecoverability(&paths.database);

    let mut wal_name = paths.database.as_os_str().to_os_string();
    wal_name.push("-wal");
    let wal_path = PathBuf::from(wal_name);

    let mut shm_name = paths.database.as_os_str().to_os_string();
    shm_name.push("-shm");
    let shm_path = PathBuf::from(shm_name);

    let wal_canary_hits = file_canary_hits(&wal_path, CANARY.as_bytes());
    let shm_canary_hits = file_canary_hits(&shm_path, CANARY.as_bytes());

    // SQLite DELETE-journal behavior coverage (production adapter uses WAL).
    {
        let connection =
            Connection::open(&paths.delete_database).expect("open rollback-journal database");
        let journal_mode: String = connection
            .query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))
            .expect("set DELETE journal mode");
        assert_eq!(journal_mode.to_ascii_lowercase(), "delete");

        connection
            .execute_batch(
                "PRAGMA secure_delete=ON;
                 CREATE TABLE purge_probe (
                     id INTEGER PRIMARY KEY,
                     payload BLOB NOT NULL
                 );",
            )
            .expect("initialize rollback-journal purge probe");
        connection
            .execute(
                "INSERT INTO purge_probe(payload) VALUES (?1)",
                [CANARY.as_bytes()],
            )
            .expect("insert rollback-journal canary");
        connection
            .execute_batch(
                "BEGIN IMMEDIATE;
                 DELETE FROM purge_probe;
                 COMMIT;
                 VACUUM;",
            )
            .expect("purge rollback-journal canary");
    }

    let mut journal_name = paths.delete_database.as_os_str().to_os_string();
    journal_name.push("-journal");
    let journal_path = PathBuf::from(journal_name);
    let rollback_journal_absent_and_clean =
        !journal_path.exists() && file_canary_hits(&paths.delete_database, CANARY.as_bytes()) == 0;
    assert_integrity_ok(&paths.delete_database);

    assert_anti_rollback_matrix(
        &mut store,
        &paths.backup,
        &paths.anchor,
        t1_sequence,
        commit_cursor,
    );
    let backup_anti_rollback_rejected = true;

    let purge_receipt = SqliteMemoryStorage::physically_purge_backup_file(&paths.backup)
        .expect("physically purge pre-forget backup");
    assert!(
        purge_receipt.original_file_size > 0,
        "pre-purge backup must have a non-empty primary file"
    );
    assert_eq!(
        purge_receipt.overwritten_bytes, purge_receipt.original_file_size,
        "physical purge must overwrite the complete primary backup file"
    );
    assert!(
        purge_receipt.primary_file_removed,
        "physical purge must remove the primary backup file"
    );
    assert!(
        !paths.backup.exists(),
        "primary backup path must not exist after physical purge"
    );
    let backup_physically_purged_and_unrecoverable = purge_receipt.original_file_size > 0
        && purge_receipt.overwritten_bytes == purge_receipt.original_file_size
        && purge_receipt.primary_file_removed
        && !paths.backup.exists();

    assert_eq!(store.read_memory(&id("rt14-memory"), &[scope()]), Ok(None));
    let search = store
        .search_fts5(
            &Fts5SearchRequest {
                partition_id: "rt14-partition".into(),
                query: CANARY.into(),
                limit: 10,
                consistency: Fts5ConsistencyMode::NonStrict,
            },
            &[scope()],
        )
        .unwrap();
    assert!(search.hits.is_empty());

    Connection::open(&paths.database)
        .unwrap()
        .execute(
            "UPDATE canonical_commit_authority SET max_d_commit_cursor = ?1 WHERE singleton = 1",
            [commit_cursor as i64],
        )
        .unwrap();
    checkpoint_and_copy(&paths.database, &paths.snapshot);

    let snapshot_conn = Connection::open(&paths.snapshot).unwrap();
    let freelist_count: i64 = snapshot_conn
        .query_row("PRAGMA freelist_count", [], |row| row.get(0))
        .unwrap();
    assert_eq!(freelist_count, 0);
    let snapshot_documents: i64 = snapshot_conn
        .query_row(
            "SELECT COUNT(*) FROM fts5_documents WHERE memory_id = 'rt14-memory'",
            [],
            |row| row.get(0),
        )
        .expect("count snapshot FTS documents");
    assert_eq!(snapshot_documents, 0);
    drop(snapshot_conn);

    let snapshot_canary_hits = file_canary_hits(&paths.snapshot, CANARY.as_bytes())
        + file_canary_hits(&paths.snapshot, CANARY_V2.as_bytes());
    assert_eq!(snapshot_canary_hits, 0);

    assert_integrity_ok(&paths.snapshot);
    assert_snapshot_has_d_fence(&paths.snapshot, t1_sequence);
    assert_isolated_cursor_rollback(
        &mut store,
        &paths.snapshot,
        &paths.anchor,
        t1_sequence,
        commit_cursor,
    );
    assert_canonical_commit_authority_gate(
        &mut store,
        &paths.snapshot,
        &paths.anchor,
        t1_sequence,
        commit_cursor,
    );
    assert_equal_anchor_restore(&paths.snapshot, &paths.anchor, t1_sequence, commit_cursor);

    let snapshot_clean_integrity_and_d_fenced =
        snapshot_canary_hits == 0 && snapshot_documents == 0;

    let matrix = PhysicalPurgeEvidenceMatrix {
        wal_canary_hits,
        shm_canary_hits,
        rollback_journal_absent_and_clean,
        backup_anti_rollback_rejected,
        backup_physically_purged_and_unrecoverable,
        snapshot_clean_integrity_and_d_fenced,
    };

    assert_eq!(matrix.wal_canary_hits, 0, "WAL contains canary bytes");
    assert_eq!(matrix.shm_canary_hits, 0, "SHM contains canary bytes");
    assert!(
        matrix.rollback_journal_absent_and_clean,
        "rollback journal remains or the DELETE-mode database contains canary bytes"
    );
    assert!(
        matrix.backup_anti_rollback_rejected,
        "pre-purge backup was not rejected by the anti-rollback gate"
    );
    assert!(
        matrix.backup_physically_purged_and_unrecoverable,
        "pre-forget backup was not fully overwritten and removed"
    );
    assert!(
        matrix.snapshot_clean_integrity_and_d_fenced,
        "snapshot is not clean, integral, and D-fenced"
    );

    println!("RT14 physical purge evidence matrix: {matrix:#?}");
    println!("RT14_PHYSICAL_PURGE_EVIDENCE_MATRIX_COMPLETE");
}

#[test]
fn rt14_restore_fenced_quarantine_blocks_serving_until_verified_activation() {
    use memory_storage_sqlite::{AuthenticatedFileAnchorSource, MonotonicAnchorSource};

    let paths = Paths::new();
    let mut store = SqliteMemoryStorage::open(&paths.database).expect("open primary database");
    seed(&mut store);
    let commit_cursor = store.canonical_commit_cursor().expect("read commit cursor");

    {
        let connection = Connection::open(&paths.database).expect("open restore schema");
        SqliteMemoryStorage::init_restore_anchor_schema(&connection)
            .expect("init restore anchor schema");
    }

    let anchor = AntiRollbackAnchor {
        anchor_id: "rt14-fenced-anchor".to_owned(),
        d_fence_generation: 1,
        i_permission_epoch: 1,
        d_commit_cursor: commit_cursor,
    };
    store
        .bind_restore_anchor(&anchor)
        .expect("bind restore anchor");

    let t1_sequence = store
        .forget_t1(&id("rt14-memory"), "rt14-fence-reason", &[scope()])
        .expect("T1 forget");
    let t2 = store
        .forget_t2(&id("rt14-memory"), CANARY.as_bytes())
        .expect("T2 purge");
    assert_eq!(t2.canary_hits, 0);

    let current_anchor = AntiRollbackAnchor {
        anchor_id: "rt14-fenced-anchor".to_owned(),
        d_fence_generation: t1_sequence as u64,
        i_permission_epoch: 1,
        d_commit_cursor: commit_cursor,
    };
    store
        .bind_restore_anchor(&current_anchor)
        .expect("advance bound anchor");

    let key = AnchorAuthKey::new([0x5A; 32]).unwrap();
    let source = AuthenticatedFileAnchorSource::new(&paths.anchor, &key);
    source
        .advance_anchor(&current_anchor)
        .expect("write authenticated anchor");

    store
        .set_restore_fenced("quarantine_during_recovery")
        .expect("enter restore fence");
    checkpoint_and_copy(&paths.database, &paths.snapshot);

    assert!(store.is_restore_fenced().unwrap());
    assert_eq!(
        store.read_memory(&id("rt14-memory"), &[scope()]),
        Err(StorageError::PermissionDenied)
    );
    assert!(matches!(
        store.search_fts5(
            &Fts5SearchRequest {
                partition_id: "rt14-partition".into(),
                query: CANARY.into(),
                limit: 10,
                consistency: Fts5ConsistencyMode::NonStrict,
            },
            &[scope()],
        ),
        Err(StorageError::PermissionDenied)
    ));

    assert_eq!(
        store.restore_backup_with_monotonic_source(&paths.snapshot, &source),
        Ok(RestoreOutcome::Activated)
    );
    assert!(!store.is_restore_fenced().unwrap());
    assert_eq!(store.read_memory(&id("rt14-memory"), &[scope()]), Ok(None));
    let search = store
        .search_fts5(
            &Fts5SearchRequest {
                partition_id: "rt14-partition".into(),
                query: CANARY.into(),
                limit: 10,
                consistency: Fts5ConsistencyMode::NonStrict,
            },
            &[scope()],
        )
        .expect("fts5 search after verified activation");
    assert!(search.hits.is_empty());
}
