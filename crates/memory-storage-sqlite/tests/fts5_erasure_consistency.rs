use memory_domain::{Memory, MemoryLifecycle, OpaqueId, ScopeKind, ScopeRef};
use memory_storage::MemoryStorage;
use memory_storage_sqlite::fts5::{Fts5ConsistencyMode, Fts5SearchRequest};
use memory_storage_sqlite::SqliteMemoryStorage;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_DB_ID: AtomicU64 = AtomicU64::new(0);

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).expect("valid opaque id")
}

fn scope() -> ScopeRef {
    ScopeRef {
        scope_id: id("fts5-erasure-project"),
        scope_kind: ScopeKind::Project,
        namespace_key: "fts5-erasure-namespace".to_owned(),
    }
}

fn database_path() -> PathBuf {
    let sequence = NEXT_DB_ID.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("fts5-erasure-{}-{sequence}.db", std::process::id()))
}

fn file_bytes(path: &std::path::Path) -> Vec<u8> {
    let mut bytes = Vec::new();

    for suffix in ["", "-wal", "-shm"] {
        let candidate = if suffix.is_empty() {
            path.to_path_buf()
        } else {
            PathBuf::from(format!("{}{suffix}", path.display()))
        };

        if let Ok(contents) = fs::read(candidate) {
            bytes.extend_from_slice(&contents);
        }
    }

    bytes
}

fn contains_token(path: &std::path::Path, token: &str) -> bool {
    file_bytes(path)
        .windows(token.len())
        .any(|window| window == token.as_bytes())
}

fn request(query: &str) -> Fts5SearchRequest {
    Fts5SearchRequest {
        partition_id: "fts5-erasure-test".to_owned(),
        query: query.to_owned(),
        limit: 100,
        consistency: Fts5ConsistencyMode::NonStrict,
    }
}

fn create_memory(store: &mut SqliteMemoryStorage, memory_id: &str, scope: &ScopeRef) {
    let memory = Memory {
        memory_id: id(memory_id),
        memory_kind: "note".to_owned(),
        scope_refs: vec![scope.clone()],
        current_version_id: None,
        lifecycle_state: MemoryLifecycle::Active,
        retention_class: "standard".to_owned(),
        sensitivity: "normal".to_owned(),
        created_at: "2026-12-01T00:00:00Z".to_owned(),
        updated_at: "2026-12-01T00:00:00Z".to_owned(),
    };

    store
        .create_memory(memory, std::slice::from_ref(scope))
        .expect("create memory");
}

fn cleanup(path: &std::path::Path) {
    for suffix in ["", "-wal", "-shm"] {
        let candidate = if suffix.is_empty() {
            path.to_path_buf()
        } else {
            PathBuf::from(format!("{}{suffix}", path.display()))
        };

        let _ = fs::remove_file(candidate);
    }
}

#[test]
fn fts5_external_content_forget_erasure_is_physical_and_idempotent() {
    let path = database_path();
    let result = scenario(&path);
    cleanup(&path);
    result.expect("FTS5 erasure consistency test");
}

fn scenario(path: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    let scope = scope();

    let forgotten_ids: Vec<OpaqueId> = (0..3)
        .map(|sequence| id(&format!("erasure-memory-{sequence}")))
        .collect();

    let tokens: Vec<String> = (0..3)
        .map(|sequence| format!("ERASUREPROBE{sequence}"))
        .collect();

    let active_id = id("erasure-active-memory");
    let active_token = "ERASUREACTIVEPROBE";

    let mut store = SqliteMemoryStorage::open(path).expect("open database");

    for (sequence, (memory_id, token)) in forgotten_ids.iter().zip(tokens.iter()).enumerate() {
        create_memory(&mut store, &format!("erasure-memory-{sequence}"), &scope);

        store
            .upsert_fts5_entry(
                memory_id.as_str(),
                &format!("erasure-version-{sequence}"),
                token,
                std::slice::from_ref(&scope),
            )
            .expect("insert FTS document");
    }

    create_memory(&mut store, active_id.as_str(), &scope);

    store
        .upsert_fts5_entry(
            active_id.as_str(),
            "erasure-active-version",
            active_token,
            std::slice::from_ref(&scope),
        )
        .expect("insert active FTS document");

    // 1. Prove that the indexed terms really exist before forgetting.
    assert_eq!(
        store
            .fts5_indexed_match_count("ERASUREPROBE*")
            .expect("count initial indexed matches"),
        3
    );

    for token in &tokens {
        assert!(
            contains_token(path, token),
            "precondition failed: database/WAL/SHM does not contain {token}"
        );
    }

    // 2. Forget all three memories. T1 erases the index entries inside the same
    //    transaction, so the probe must stop matching immediately.
    for memory_id in &forgotten_ids {
        let seq = seed_and_forget_authorized(
            &mut store,
            path,
            memory_id,
            "fts5-erasure-test-reason",
            std::slice::from_ref(&scope),
            &format!("nonce-{}", memory_id.as_str()),
        );
        assert!(seq >= 1);
    }

    let logical_result = store
        .search_fts5(&request("ERASUREPROBE*"), std::slice::from_ref(&scope))
        .expect("search logically forgotten memories");

    assert_eq!(logical_result.hits.len(), 0);

    assert_eq!(
        store
            .fts5_indexed_match_count("ERASUREPROBE*")
            .expect("count matches after T1"),
        0,
        "T1 must erase the index entry, not just filter reads"
    );

    // 3. Physical reclaim (VACUUM/checkpoint) is T2 maintenance and has
    //    nothing left to erase here.
    assert_eq!(
        store
            .erase_and_reindex(&forgotten_ids)
            .expect("erase forgotten documents"),
        0
    );

    assert_eq!(
        store
            .fts5_indexed_match_count("ERASUREPROBE*")
            .expect("count after erasure"),
        0
    );

    assert!(store
        .search_fts5(&request("ERASUREPROBE*"), std::slice::from_ref(&scope),)
        .expect("search after erasure")
        .hits
        .is_empty());

    for token in &tokens {
        assert!(
            !contains_token(path, token),
            "forgotten plaintext remains in database/WAL/SHM: {token}"
        );
    }

    // 4. A second invocation must be safe and must not resurrect entries.
    assert_eq!(
        store
            .erase_and_reindex(&forgotten_ids)
            .expect("repeat physical erasure"),
        0
    );

    assert_eq!(
        store
            .fts5_indexed_match_count("ERASUREPROBE*")
            .expect("count after repeated erasure"),
        0
    );

    assert!(store
        .search_fts5(&request("ERASUREPROBE*"), std::slice::from_ref(&scope),)
        .expect("search after repeated erasure")
        .hits
        .is_empty());

    for token in &tokens {
        assert!(
            !contains_token(path, token),
            "repeated erasure left plaintext in database/WAL/SHM: {token}"
        );
    }

    // 5. An active memory must be skipped and remain searchable.
    assert_eq!(
        store
            .erase_and_reindex(std::slice::from_ref(&active_id))
            .expect("attempt to erase active memory"),
        0
    );

    assert_eq!(
        store
            .fts5_indexed_match_count("ERASUREACTIVE*")
            .expect("count active indexed matches"),
        1
    );

    assert!(!store
        .search_fts5(&request("ERASUREACTIVE*"), std::slice::from_ref(&scope),)
        .expect("search active memory")
        .hits
        .is_empty());

    // 6. Close and reopen the file database to verify durable recovery.
    drop(store);

    let reopened = SqliteMemoryStorage::open(path).expect("reopen database");

    assert_eq!(
        reopened
            .fts5_indexed_match_count("ERASUREPROBE*")
            .expect("count after reopening"),
        0
    );

    assert!(reopened
        .search_fts5(&request("ERASUREPROBE*"), std::slice::from_ref(&scope),)
        .expect("search after reopening")
        .hits
        .is_empty());

    for token in &tokens {
        assert!(
            !contains_token(path, token),
            "forgotten plaintext reappeared after reopening: {token}"
        );
    }

    assert_eq!(
        reopened
            .fts5_indexed_match_count("ERASUREACTIVE*")
            .expect("count active matches after reopening"),
        1
    );

    Ok(())
}

fn seed_and_forget_authorized(
    store: &mut memory_storage_sqlite::SqliteMemoryStorage,
    db_path: &std::path::Path,
    memory_id: &memory_domain::OpaqueId,
    reason_digest: &str,
    scope: &[memory_domain::ScopeRef],
    nonce: &str,
) -> i64 {
    let _ = scope;
    let conn = rusqlite::Connection::open(db_path).expect("open auth conn");
    conn.execute(
        "INSERT OR IGNORE INTO memory_transport_identities
         (principal_id, tenant_id, principal_class, status, created_at, revoked_at)
         VALUES ('test-principal', 'test-tenant', 'service', 'active', '2026-12-03T00:00:00Z', NULL)",
        [],
    )
    .expect("insert identity");
    conn.execute(
        "INSERT OR REPLACE INTO memory_authorization_epochs (principal_id, tenant_id, grant_domain, epoch)
         VALUES ('test-principal', 'test-tenant', 'memory', 1)",
        [],
    )
    .expect("insert epoch");
    conn.execute(
        "INSERT OR IGNORE INTO memory_authorization_grants
         (principal_id, tenant_id, grant_domain, scope_id, epoch, status)
         VALUES ('test-principal', 'test-tenant', 'memory', 'memory:forget', 1, 'active')",
        [],
    )
    .expect("insert grant");
    drop(conn);
    let required = vec![
        "memory:forget".to_owned(),
        format!("memory:forget:{}", memory_id.as_str()),
    ];
    let auth = memory_storage_sqlite::forget::ForgetAuthorization {
        principal_id: "test-principal",
        tenant_id: "test-tenant",
        nonce,
        required_scopes: &required,
    };
    store
        .forget_t1_authorized(memory_id, reason_digest, scope, &auth)
        .expect("forget_t1_authorized")
}
