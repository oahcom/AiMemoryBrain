//! Grant-gated forget: the authorization re-read, the nonce consumption and
//! the T1 writes share one write transaction.

use crate::forget::ForgetAuthorization;
use crate::SqliteMemoryStorage;
use memory_domain::{OpaqueId, ScopeKind, ScopeRef};
use memory_storage::StorageError;
use rusqlite::params;

const PROBE: &str = "ZZAUTHFORGETPROBE";
const SCOPE_JSON: &str = r#"[{"scope_id":"s1","scope_kind":"User","namespace_key":"user:s1"}]"#;
const PRINCIPAL: &str = "principal-1";
const TENANT: &str = "tenant-1";

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).expect("opaque id")
}

fn scope() -> ScopeRef {
    ScopeRef {
        scope_id: id("s1"),
        scope_kind: ScopeKind::User,
        namespace_key: "user:s1".into(),
    }
}

/// One memory, one version whose claim carries [`PROBE`], one FTS document.
fn seed(store: &mut SqliteMemoryStorage, name: &str) -> OpaqueId {
    let memory_id = id(name);
    let version_id = id(&format!("{name}-v1"));
    let memory_json = format!(
        r#"{{"memory_id":"{name}","memory_kind":"note","scope_refs":{SCOPE_JSON},"current_version_id":"{name}-v1","lifecycle_state":"Active","retention_class":"standard","sensitivity":"normal","created_at":"memory-created-at","updated_at":"memory-updated-at"}}"#
    );
    let version_json = format!(
        r#"{{"memory_version_id":"{name}-v1","memory_id":"{name}","version_number":1,"parent_version_id":null,"created_at":"version-created-at","author_kind":"test","change_reason":"seed reason","claims":[{{"claim_id":"claim-1","subject_ref":"subject-1","predicate":"notes","object_value":"{PROBE} payload","polarity":"positive","epistemic_status":"Observed","confidence":null,"temporal_ref":null,"asserted_at":"now","scope_refs":{SCOPE_JSON},"qualifiers":[],"evidence_refs":[]}}],"entity_refs":[],"relation_refs":[],"source_refs":[],"provenance_refs":[],"content_digest":"digest-fixed","schema_version":"1"}}"#
    );
    store
        .connection
        .execute(
            "INSERT INTO memories(memory_id, scope_json, current_version_id, memory_json)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                memory_id.as_str(),
                SCOPE_JSON,
                version_id.as_str(),
                memory_json
            ],
        )
        .expect("insert memory");
    store
        .connection
        .execute(
            "INSERT INTO versions(version_id, memory_id, version_number, parent_version_id,
                                  scope_json, version_json, commit_sequence)
             VALUES (?1, ?2, 1, NULL, ?3, ?4, 1)",
            params![
                version_id.as_str(),
                memory_id.as_str(),
                SCOPE_JSON,
                version_json
            ],
        )
        .expect("insert version");
    store
        .upsert_fts5_entry(memory_id.as_str(), version_id.as_str(), PROBE, &[scope()])
        .expect("index fts5");
    memory_id
}

/// Identity plus epoch, then one grant row per `(scope_id, grant_epoch, status)`.
fn grants(store: &SqliteMemoryStorage, epoch: i64, rows: &[(&str, i64, &str)]) {
    store
        .connection
        .execute(
            "INSERT INTO memory_transport_identities
             (principal_id, tenant_id, principal_class, status, created_at, revoked_at)
             VALUES (?1, ?2, 'service', 'active', '2026-12-03T00:00:00Z', NULL)",
            params![PRINCIPAL, TENANT],
        )
        .expect("insert identity");
    store
        .connection
        .execute(
            "INSERT INTO memory_authorization_epochs (principal_id, tenant_id, grant_domain, epoch)
             VALUES (?1, ?2, 'memory', ?3)",
            params![PRINCIPAL, TENANT, epoch],
        )
        .expect("insert epoch");
    for (scope_id, grant_epoch, status) in rows {
        store
            .connection
            .execute(
                "INSERT INTO memory_authorization_grants
                 (principal_id, tenant_id, grant_domain, scope_id, epoch, status)
                 VALUES (?1, ?2, 'memory', ?3, ?4, ?5)",
                params![PRINCIPAL, TENANT, scope_id, grant_epoch, status],
            )
            .expect("insert grant");
    }
}

fn forget(
    store: &mut SqliteMemoryStorage,
    memory_id: &OpaqueId,
    nonce: &str,
) -> Result<i64, StorageError> {
    let required = vec![
        "memory:forget".to_owned(),
        format!("memory:forget:{}", memory_id.as_str()),
    ];
    store.forget_t1_authorized(
        memory_id,
        "reason-digest",
        &[scope()],
        &ForgetAuthorization {
            principal_id: PRINCIPAL,
            tenant_id: TENANT,
            nonce,
            required_scopes: &required,
        },
    )
}

/// Every table a denied forget must leave untouched.
fn snapshot(
    store: &SqliteMemoryStorage,
    memory_id: &OpaqueId,
) -> (i64, i64, i64, i64, i64, String) {
    store
        .connection
        .query_row(
            "SELECT (SELECT COUNT(*) FROM fts5_documents),
                    (SELECT COUNT(*) FROM forget_cleanup_tasks),
                    (SELECT COUNT(*) FROM authoritative_canonical_fences),
                    (SELECT COUNT(*) FROM memory_forget_nonces),
                    (SELECT max_d_fence_generation FROM canonical_authority_watermarks),
                    (SELECT memory_json FROM memories WHERE memory_id = ?1)",
            params![memory_id.as_str()],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .expect("snapshot")
}

fn store_with_memory() -> (SqliteMemoryStorage, OpaqueId) {
    let mut store = SqliteMemoryStorage::in_memory().expect("in-memory store");
    let memory_id = seed(&mut store, "m1");
    (store, memory_id)
}

#[test]
fn t1_no_grant_is_denied_and_changes_nothing() {
    let (mut store, memory_id) = store_with_memory();
    grants(&store, 7, &[]);
    let before = snapshot(&store, &memory_id);

    assert_eq!(
        forget(&mut store, &memory_id, "n1"),
        Err(StorageError::PermissionDenied)
    );
    assert_eq!(snapshot(&store, &memory_id), before);
}

#[test]
fn t2_wrong_scope_is_denied_and_changes_nothing() {
    let (mut store, memory_id) = store_with_memory();
    grants(&store, 7, &[("memory:read", 7, "active")]);
    let before = snapshot(&store, &memory_id);

    assert_eq!(
        forget(&mut store, &memory_id, "n1"),
        Err(StorageError::PermissionDenied)
    );
    assert_eq!(snapshot(&store, &memory_id), before);
}

#[test]
fn t3_stale_grant_epoch_is_denied_and_changes_nothing() {
    let (mut store, memory_id) = store_with_memory();
    grants(&store, 8, &[("memory:forget", 7, "active")]);
    let before = snapshot(&store, &memory_id);

    assert_eq!(
        forget(&mut store, &memory_id, "n1"),
        Err(StorageError::PermissionDenied)
    );
    assert_eq!(snapshot(&store, &memory_id), before);
}

#[test]
fn t4_nonce_replay_does_not_run_twice() {
    let (mut store, memory_id) = store_with_memory();
    grants(&store, 7, &[("memory:forget", 7, "active")]);

    assert_eq!(forget(&mut store, &memory_id, "n1"), Ok(1));
    let after_first = snapshot(&store, &memory_id);

    assert_eq!(
        forget(&mut store, &memory_id, "n1"),
        Err(StorageError::IdempotencyConflict)
    );
    assert_eq!(snapshot(&store, &memory_id), after_first);
}

#[test]
fn t5_revocation_committed_before_the_write_wins() {
    let dir = std::env::temp_dir().join(format!("fg2-{}.sqlite", std::process::id()));
    let _ = std::fs::remove_file(&dir);
    let mut store = SqliteMemoryStorage::open(&dir).expect("open file store");
    let memory_id = seed(&mut store, "m1");
    grants(&store, 7, &[("memory:forget", 7, "active")]);
    let before = snapshot(&store, &memory_id);

    // Hold the write lock first, then revoke and commit. The forget call
    // starts before that commit and must observe the revocation: the grant
    // re-read happens inside the same transaction as the write.
    let mut holder = SqliteMemoryStorage::open(&dir).expect("second handle");
    let (ready, wait) = std::sync::mpsc::channel();
    let revoker = std::thread::spawn(move || {
        let tx = holder
            .begin_write()
            .expect("holder acquires the write lock");
        ready.send(()).expect("signal");
        std::thread::sleep(std::time::Duration::from_millis(200));
        tx.connection()
            .execute(
                "UPDATE memory_authorization_grants SET status = 'revoked'",
                [],
            )
            .expect("revoke");
        tx.commit().expect("commit revocation");
    });
    wait.recv().expect("holder is ready");

    let outcome = forget(&mut store, &memory_id, "n1");
    revoker.join().expect("revoker");

    assert_eq!(outcome, Err(StorageError::PermissionDenied));
    let after = snapshot(&store, &memory_id);
    assert_eq!(after.0, before.0);
    assert_eq!(after.1, before.1);
    assert_eq!(after.2, before.2);
    assert_eq!(after.3, before.3);
    assert_eq!(after.4, before.4);
    assert_eq!(after.5, before.5);

    drop(store);
    let _ = std::fs::remove_file(&dir);
}

#[test]
fn t6_granted_forget_fences_projects_and_enqueues_cleanup() {
    let (mut store, memory_id) = store_with_memory();
    grants(&store, 7, &[("memory:forget", 7, "active")]);

    assert_eq!(forget(&mut store, &memory_id, "n1"), Ok(1));

    let (fts, cleanup, fences, nonces, generation, memory_json) = snapshot(&store, &memory_id);
    assert_eq!((fts, cleanup, fences, nonces, generation), (0, 1, 1, 1, 1));
    assert!(memory_json.contains("Forgotten"), "{memory_json}");
    assert!(!memory_json.contains(PROBE), "{memory_json}");

    let state: String = store
        .connection
        .query_row(
            "SELECT state FROM forget_cleanup_tasks WHERE memory_id = ?1",
            params![memory_id.as_str()],
            |row| row.get(0),
        )
        .expect("cleanup state");
    assert_eq!(state, "pending");
}
#[test]
fn db_clock_is_used_for_forget_nonce_consumed_at() {
    let (mut store, memory_id) = store_with_memory();
    grants(&store, 7, &[("memory:forget", 7, "active")]);
    store
        .connection
        .execute_batch(
            "CREATE TRIGGER db_clock_guard BEFORE INSERT ON memory_forget_nonces
         WHEN NEW.consumed_at IS NOT strftime('%Y-%m-%dT%H:%M:%fZ','now')
         BEGIN SELECT RAISE(ABORT, 'DB clock mismatch'); END;",
        )
        .expect("install DB-clock trigger");
    forget(&mut store, &memory_id, "db-clock-nonce").expect("authorized forget");
    let value: String = store
        .connection
        .query_row(
            "SELECT consumed_at FROM memory_forget_nonces WHERE nonce='db-clock-nonce'",
            [],
            |r| r.get(0),
        )
        .expect("read consumed_at");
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
        "consumed_at is not YYYY-MM-DDTHH:MM:SS.sssZ: {value}"
    );
}
