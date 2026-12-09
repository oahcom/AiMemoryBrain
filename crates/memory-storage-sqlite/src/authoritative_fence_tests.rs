use crate::{
    AuthoritativeCanonicalFence, CanonicalAuthorityWatermarks, CanonicalFenceTargetKind,
    SqliteMemoryStorage,
};
use memory_domain::{Memory, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeKind, ScopeRef};
use memory_storage::{CommitRequest, MemoryStorage, PrepareRequest, StorageError};

use rusqlite::Connection;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn version(idv: &str, n: u64, parent: Option<&str>) -> MemoryVersion {
    version_for("m1", idv, n, parent)
}

fn temp_db_path(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after Unix epoch")
        .as_nanos();
    std::env::temp_dir().join(format!("af-{label}-{}-{nonce}.sqlite", std::process::id()))
}

fn remove_db_files(path: &Path) {
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(format!("{}-wal", path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", path.display()));
}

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

fn authoritative_fence(
    memory_id: &str,
    generation: u64,
    cursor: u64,
    epoch: u64,
    reason_digest: &str,
) -> AuthoritativeCanonicalFence {
    AuthoritativeCanonicalFence {
        target_kind: CanonicalFenceTargetKind::Memory,
        target_id: id(memory_id),
        memory_id: id(memory_id),
        d_fence_generation: generation,
        d_commit_cursor: cursor,
        i_permission_epoch: epoch,
        reason_digest: reason_digest.into(),
    }
}

#[test]
fn sc_11_storage_persists_d_issued_fence_without_advancing_it() {
    let path = temp_db_path("sc11");

    remove_db_files(&path);

    let mut store = SqliteMemoryStorage::open(&path).expect("open file-backed store");

    store
        .create_memory(memory(), &[scope()])
        .expect("create m1");

    let fence = authoritative_fence("m1", 5, 9, 4, "sc11-reason");

    let first = store
        .apply_authoritative_forget_fence_inner(&fence, &[scope()])
        .expect("apply D-issued fence");

    assert_eq!(
        first,
        CanonicalAuthorityWatermarks {
            max_d_fence_generation: 5,
            max_i_permission_epoch: 4,
        }
    );

    let replay = store
        .apply_authoritative_forget_fence_inner(&fence, &[scope()])
        .expect("replay identical D-issued fence");

    assert_eq!(replay, first);

    let connection = Connection::open(&path).expect("inspect authoritative fence table");

    let count: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM authoritative_canonical_fences",
            [],
            |row| row.get(0),
        )
        .expect("count authoritative fence records");

    assert_eq!(count, 1);

    drop(connection);

    store
        .create_memory(memory_with_id("m2"), &[scope()])
        .expect("create unrelated memory");

    store
        .commit_version(
            commit_request(
                "m2",
                "v2",
                1,
                None,
                None,
                "sc11-unrelated",
                "sc11-unrelated-digest",
            ),
            &[scope()],
        )
        .expect("commit unrelated memory");

    assert_eq!(
        store
            .canonical_authority_watermarks()
            .expect("read authority watermarks"),
        first,
        "ordinary storage commits must not advance D or I authority"
    );

    let conflicting = authoritative_fence("m1", 5, 9, 4, "sc11-different-reason");

    assert_eq!(
        store.apply_authoritative_forget_fence_inner(&conflicting, &[scope()]),
        Err(StorageError::IdempotencyConflict)
    );

    drop(store);
    remove_db_files(&path);
}

#[test]
fn sc_12_stale_fence_blocks_read_and_publication() {
    let mut store = SqliteMemoryStorage::in_memory().expect("create in-memory store");

    store
        .create_memory(memory(), &[scope()])
        .expect("create m1");

    store
        .create_memory(memory_with_id("m2"), &[scope()])
        .expect("create unrelated m2");

    store
        .commit_version(
            commit_request(
                "m1",
                "v1",
                1,
                None,
                None,
                "sc12-commit",
                "sc12-commit-digest",
            ),
            &[scope()],
        )
        .expect("commit m1");

    store
        .prepare_version(
            PrepareRequest {
                memory_id: id("m1"),
                expected_current_version: Some(id("v1")),
                new_version: version("v2", 2, Some("v1")),
                idempotency_key: "sc12-prepare".into(),
                request_digest: "sc12-prepare-digest".into(),
                publication_id: "sc12-publication".into(),
                generation: 2,
            },
            &[scope()],
        )
        .expect("prepare m1 v2");

    store
        .apply_authoritative_forget_fence_inner(
            &authoritative_fence("m1", 5, 9, 4, "sc12-reason"),
            &[scope()],
        )
        .expect("apply fence to m1");

    assert_eq!(
        store
            .read_current(&id("m1"), &[scope()])
            .expect("read fenced current"),
        None
    );

    assert_eq!(
        store
            .read_memory(&id("m1"), &[scope()])
            .expect("read fenced memory"),
        None
    );

    assert_eq!(
        store.publish_prepared("sc12-publication", Some(id("v1")), &[scope()],),
        Err(StorageError::Forgotten)
    );

    assert!(
        store
            .read_memory(&id("m2"), &[scope()])
            .expect("read unrelated memory")
            .is_some(),
        "unrelated memory must remain readable"
    );

    assert_eq!(
        store.apply_authoritative_forget_fence_inner(
            &authoritative_fence("m2", 4, 8, 3, "sc12-stale"),
            &[scope()],
        ),
        Err(StorageError::StaleVersion)
    );
}

#[test]
fn sc_12_underscoped_fence_is_rejected() {
    let mut store = SqliteMemoryStorage::in_memory().expect("create in-memory store");

    store
        .create_memory(memory(), &[scope()])
        .expect("create memory");

    assert_eq!(
        store.apply_authoritative_forget_fence_inner(
            &authoritative_fence("m1", 5, 9, 4, "sc12-underscoped"),
            &[scope_other()],
        ),
        Err(StorageError::ScopeMismatch)
    );

    assert!(
        store
            .read_memory(&id("m1"), &[scope()])
            .expect("read memory after rejected projection")
            .is_some(),
        "rejected underscoped projection must not hide the memory"
    );

    assert_eq!(
        store
            .canonical_authority_watermarks()
            .expect("read watermarks"),
        CanonicalAuthorityWatermarks {
            max_d_fence_generation: 0,
            max_i_permission_epoch: 0,
        }
    );
}

#[test]
fn sc_13_stale_projection_cannot_roll_back_authority() {
    let mut store = SqliteMemoryStorage::in_memory().expect("create in-memory store");

    // Each projection target must be distinct when testing watermark regression:
    // an existing target with different projection values returns IdempotencyConflict
    // before the global watermark-regression check is reached.
    store
        .create_memory(memory_with_id("m1"), &[scope()])
        .expect("create m1");

    store
        .create_memory(memory_with_id("m2"), &[scope()])
        .expect("create m2");

    store
        .create_memory(memory_with_id("m3"), &[scope()])
        .expect("create m3");

    // First target establishes authority watermarks 5/4.
    let m1_fence = authoritative_fence("m1", 5, 9, 4, "sc13-m1-reason");

    let first = store
        .apply_authoritative_forget_fence_inner(&m1_fence, &[scope()])
        .expect("fence m1");

    assert_eq!(
        first,
        CanonicalAuthorityWatermarks {
            max_d_fence_generation: 5,
            max_i_permission_epoch: 4,
        }
    );

    assert_eq!(
        store
            .read_memory(&id("m1"), &[scope()])
            .expect("read fenced m1"),
        None
    );

    // A different target advances authority to 6/5.
    let m2_fence = authoritative_fence("m2", 6, 10, 5, "sc13-m2-reason");

    let advanced = store
        .apply_authoritative_forget_fence_inner(&m2_fence, &[scope()])
        .expect("advance authority using m2");

    assert_eq!(
        advanced,
        CanonicalAuthorityWatermarks {
            max_d_fence_generation: 6,
            max_i_permission_epoch: 5,
        }
    );

    assert_eq!(
        store
            .read_memory(&id("m2"), &[scope()])
            .expect("read fenced m2"),
        None
    );

    // A third, previously unfenced target carrying the older authority
    // values must be rejected as a stale projection.
    let m3_stale_fence = authoritative_fence("m3", 5, 9, 4, "sc13-m3-stale-reason");

    assert_eq!(
        store.apply_authoritative_forget_fence_inner(&m3_stale_fence, &[scope()]),
        Err(StorageError::StaleVersion)
    );

    let after_rejection = store
        .canonical_authority_watermarks()
        .expect("read watermarks after stale rejection");

    assert_eq!(
        after_rejection,
        CanonicalAuthorityWatermarks {
            max_d_fence_generation: 6,
            max_i_permission_epoch: 5,
        },
        "rejected stale projection must not move authority backwards"
    );

    assert!(
        store
            .read_memory(&id("m3"), &[scope()])
            .expect("read m3 after rejected projection")
            .is_some(),
        "rejected stale projection must not hide m3"
    );

    // An exact replay of the original m1 projection remains idempotent.
    // It must not resurrect the already fenced memory.
    let replay = store
        .apply_authoritative_forget_fence_inner(&m1_fence, &[scope()])
        .expect("replay original m1 projection");

    assert_eq!(
        replay,
        CanonicalAuthorityWatermarks {
            max_d_fence_generation: 6,
            max_i_permission_epoch: 5,
        }
    );

    assert_eq!(
        store
            .read_memory(&id("m1"), &[scope()])
            .expect("read m1 after replay"),
        None,
        "replaying an old identical projection must not resurrect m1"
    );

    // A different projection for an already-fenced target conflicts
    // before the global stale-watermark check.
    let m2_conflict = authoritative_fence("m2", 5, 9, 4, "sc13-other-digest");

    assert_eq!(
        store.apply_authoritative_forget_fence_inner(&m2_conflict, &[scope()]),
        Err(StorageError::IdempotencyConflict)
    );

    assert_eq!(
        store
            .canonical_authority_watermarks()
            .expect("read final authority watermarks"),
        CanonicalAuthorityWatermarks {
            max_d_fence_generation: 6,
            max_i_permission_epoch: 5,
        }
    );

    assert_eq!(
        store
            .read_memory(&id("m1"), &[scope()])
            .expect("final m1 read"),
        None
    );

    assert_eq!(
        store
            .read_memory(&id("m2"), &[scope()])
            .expect("final m2 read"),
        None
    );

    assert!(store
        .read_memory(&id("m3"), &[scope()])
        .expect("final m3 read")
        .is_some());
}

#[cfg(test)]
mod moved_cli_primitive_tests {
    use crate::{
        AuthoritativeCanonicalFence, CanonicalAuthorityWatermarks, CanonicalFenceTargetKind,
        SqliteMemoryStorage,
    };
    use memory_domain::{Memory, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeKind, ScopeRef};
    use memory_storage::{CommitRequest, MemoryStorage, StorageError};
    use std::fs;
    use std::path::{Path, PathBuf};

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "aimba-af-{name}-{}-{}.sqlite",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn opaque(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("valid opaque id")
    }

    fn scope(namespace_key: &str) -> ScopeRef {
        ScopeRef {
            scope_id: opaque(namespace_key),
            scope_kind: ScopeKind::User,
            namespace_key: format!("user:{namespace_key}"),
        }
    }

    fn digest(value: &str) -> String {
        format!("sha256:{value}")
    }

    fn cleanup(path: &Path) {
        let _ = fs::remove_file(path);
        let _ = fs::remove_file(format!("{}-wal", path.display()));
        let _ = fs::remove_file(format!("{}-shm", path.display()));
    }

    fn commit_memory(
        storage: &mut SqliteMemoryStorage,
        memory_id: &OpaqueId,
        s: &ScopeRef,
        version_id: &OpaqueId,
        version_number: u64,
        parent: Option<OpaqueId>,
        text: &str,
    ) {
        if version_number == 1 {
            storage
                .create_memory(
                    Memory {
                        memory_id: memory_id.clone(),
                        memory_kind: "note".into(),
                        scope_refs: vec![s.clone()],
                        current_version_id: None,
                        lifecycle_state: MemoryLifecycle::Candidate,
                        retention_class: "standard".into(),
                        sensitivity: "normal".into(),
                        created_at: "now".into(),
                        updated_at: "now".into(),
                    },
                    std::slice::from_ref(s),
                )
                .expect("create memory");
        }
        storage
            .commit_version(
                CommitRequest {
                    memory_id: memory_id.clone(),
                    expected_current_version: parent.clone(),
                    new_version: MemoryVersion {
                        memory_version_id: version_id.clone(),
                        memory_id: memory_id.clone(),
                        version_number,
                        parent_version_id: parent,
                        created_at: "now".into(),
                        author_kind: "test".into(),
                        change_reason: text.into(),
                        claims: vec![],
                        entity_refs: vec![],
                        relation_refs: vec![],
                        source_refs: vec![],
                        provenance_refs: vec![],
                        content_digest: digest(text),
                        schema_version: "1".into(),
                    },
                    idempotency_key: format!("idem-{}-{}", memory_id.as_str(), version_id.as_str()),
                    request_digest: digest(text),
                },
                std::slice::from_ref(s),
            )
            .expect("commit version");
    }

    fn canonical_fence(
        memory_id: &OpaqueId,
        generation: u64,
        cursor: u64,
        epoch: u64,
        reason: &str,
    ) -> AuthoritativeCanonicalFence {
        AuthoritativeCanonicalFence {
            target_kind: CanonicalFenceTargetKind::Memory,
            target_id: memory_id.clone(),
            memory_id: memory_id.clone(),
            d_fence_generation: generation,
            d_commit_cursor: cursor,
            i_permission_epoch: epoch,
            reason_digest: digest(reason),
        }
    }
    #[test]
    fn e2e_vs_01_storage_authoritative_fence_replay_conflict_and_regression() {
        let path = temp_path("vs01-prim");
        let _ = fs::remove_file(&path);
        let mut storage = SqliteMemoryStorage::open(&path).expect("open sqlite storage");
        let secret_scope = scope("alice");
        let public_scope = scope("bob");
        let secret_id = opaque("m-secret");
        let public_id = opaque("m-public");
        commit_memory(
            &mut storage,
            &secret_id,
            &secret_scope,
            &opaque("v-secret-1"),
            1,
            None,
            "secret",
        );
        commit_memory(
            &mut storage,
            &public_id,
            &public_scope,
            &opaque("v-public-1"),
            1,
            None,
            "public",
        );

        let fence = AuthoritativeCanonicalFence {
            target_kind: CanonicalFenceTargetKind::Memory,
            target_id: secret_id.clone(),
            memory_id: secret_id.clone(),
            d_fence_generation: 5,
            d_commit_cursor: 50,
            i_permission_epoch: 3,
            reason_digest: "sha256:forget-secret".to_owned(),
        };
        let expected = CanonicalAuthorityWatermarks {
            max_d_fence_generation: 5,
            max_i_permission_epoch: 3,
        };
        assert_eq!(
            storage
                .apply_authoritative_forget_fence_inner(&fence, std::slice::from_ref(&secret_scope))
                .expect("apply authoritative fence"),
            expected
        );
        assert_eq!(
            storage
                .apply_authoritative_forget_fence_inner(&fence, std::slice::from_ref(&secret_scope))
                .expect("replay authoritative fence"),
            expected
        );
        let conflicting = AuthoritativeCanonicalFence {
            reason_digest: "sha256:conflicting-reason".to_owned(),
            ..fence.clone()
        };
        assert!(matches!(
            storage.apply_authoritative_forget_fence_inner(
                &conflicting,
                std::slice::from_ref(&secret_scope)
            ),
            Err(StorageError::IdempotencyConflict)
        ));
        let regressed_d = AuthoritativeCanonicalFence {
            target_id: public_id.clone(),
            memory_id: public_id.clone(),
            d_fence_generation: 4,
            d_commit_cursor: 51,
            i_permission_epoch: 3,
            reason_digest: "sha256:regressed-d".to_owned(),
            ..fence.clone()
        };
        assert!(matches!(
            storage.apply_authoritative_forget_fence_inner(
                &regressed_d,
                std::slice::from_ref(&public_scope)
            ),
            Err(StorageError::StaleVersion)
        ));
        let regressed_i = AuthoritativeCanonicalFence {
            target_id: public_id.clone(),
            memory_id: public_id.clone(),
            d_fence_generation: 6,
            d_commit_cursor: 52,
            i_permission_epoch: 2,
            reason_digest: "sha256:regressed-i".to_owned(),
            ..fence
        };
        assert!(matches!(
            storage.apply_authoritative_forget_fence_inner(
                &regressed_i,
                std::slice::from_ref(&public_scope)
            ),
            Err(StorageError::StaleVersion)
        ));
        drop(storage);
        cleanup(&path);
    }

    #[test]
    fn f_tc_01_02_03_authoritative_fence_rejects_regression_and_conflict() {
        let path = temp_path("regression");
        let s = scope("user:alice");
        let memory_id = opaque("m-regression");
        let other_id = opaque("m-other");

        let mut storage = SqliteMemoryStorage::open(&path).expect("open store");

        commit_memory(
            &mut storage,
            &memory_id,
            &s,
            &opaque("v-reg"),
            1,
            None,
            "secret",
        );
        commit_memory(
            &mut storage,
            &other_id,
            &s,
            &opaque("v-other"),
            1,
            None,
            "other",
        );

        let original = canonical_fence(&memory_id, 5, 100, 3, "original");

        assert!(storage
            .apply_authoritative_forget_fence_inner(&original, std::slice::from_ref(&s))
            .is_ok());

        assert!(storage
            .apply_authoritative_forget_fence_inner(&original, std::slice::from_ref(&s))
            .is_ok());

        let conflict = canonical_fence(&memory_id, 5, 100, 3, "conflicting");
        assert!(matches!(
            storage.apply_authoritative_forget_fence_inner(&conflict, std::slice::from_ref(&s)),
            Err(StorageError::IdempotencyConflict)
        ));

        let generation_regression = canonical_fence(&other_id, 4, 101, 3, "generation");

        assert!(matches!(
            storage.apply_authoritative_forget_fence_inner(
                &generation_regression,
                std::slice::from_ref(&s)
            ),
            Err(StorageError::StaleVersion)
        ));

        let epoch_regression = canonical_fence(&other_id, 6, 101, 2, "epoch");
        assert!(matches!(
            storage.apply_authoritative_forget_fence_inner(
                &epoch_regression,
                std::slice::from_ref(&s)
            ),
            Err(StorageError::StaleVersion)
        ));

        drop(storage);
        cleanup(&path);
    }
}
#[test]
fn db_clock_is_used_by_apply_authoritative_forget_fence_inner() {
    let path = temp_db_path("db-clock");
    remove_db_files(&path);
    let mut store = SqliteMemoryStorage::open(&path).expect("open store");
    store
        .create_memory(memory(), &[scope()])
        .expect("create memory");
    store
        .connection
        .execute_batch(
            "CREATE TRIGGER db_clock_guard BEFORE INSERT ON authoritative_canonical_fences
         WHEN NEW.recorded_at IS NOT strftime('%Y-%m-%dT%H:%M:%fZ','now')
         BEGIN SELECT RAISE(ABORT, 'DB clock mismatch'); END;",
        )
        .expect("install DB-clock trigger");
    let fence = authoritative_fence("m1", 5, 9, 4, "db-clock");
    store
        .apply_authoritative_forget_fence_inner(&fence, &[scope()])
        .expect("apply authoritative fence");
    let value: String = store
        .connection
        .query_row(
            "SELECT recorded_at FROM authoritative_canonical_fences WHERE target_id='m1'",
            [],
            |r| r.get(0),
        )
        .expect("read recorded_at");
    let b = value.as_bytes();
    assert!(
        value.len() == 24
            && value[..4].parse::<u32>().is_ok_and(|y| y >= 2000)
            && [0..4, 5..7, 8..10, 11..13, 14..16, 17..19, 20..23]
                .iter()
                .all(|r| b[r.clone()].iter().all(u8::is_ascii_digit))
            && b[4] == b'-'
            && b[7] == b'-'
            && b[10] == b'T'
            && b[13] == b':'
            && b[16] == b':'
            && b[19] == b'.'
            && b[23] == b'Z',
        "recorded_at is not YYYY-MM-DDTHH:MM:SS.sssZ: {value}"
    );
    drop(store);
    remove_db_files(&path);
}
