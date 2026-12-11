//! `RT-02` evidence: FTS writes are gated by D Authority, and a raw write that
//! bypasses `upsert_fts5_entry_in_tx` cannot manufacture canonical authority.
//!
//! Recorded limitation (not a claim of PASS-shape behaviour): `search_fts5`
//! joins `memories` and applies fence / lifecycle / scope filters, but it does
//! not require the `version_id` to exist in `versions`. A raw FTS row under an
//! active, unfenced, in-scope memory is therefore visible. The bypass test
//! asserts that real behaviour instead of pretending the read path rejects it.

use memory_domain::{Memory, MemoryLifecycle, OpaqueId, ScopeKind, ScopeRef};
use memory_storage::MemoryStorage;
use memory_storage_sqlite::authority::SqliteDAuthority;
use memory_storage_sqlite::fts5::{
    upsert_fts5_entry_in_tx, Fts5ConsistencyMode, Fts5SearchRequest,
};
use memory_storage_sqlite::SqliteMemoryStorage;
use rusqlite::params;

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).expect("valid identifier")
}

fn scope() -> ScopeRef {
    ScopeRef {
        scope_id: id("rt02-scope"),
        scope_kind: ScopeKind::Project,
        namespace_key: "ns-rt02".into(),
    }
}

fn make_memory(memory_id: &str, scope: &ScopeRef) -> Memory {
    Memory {
        memory_id: id(memory_id),
        memory_kind: "note".into(),
        scope_refs: vec![scope.clone()],
        current_version_id: None,
        lifecycle_state: MemoryLifecycle::Active,
        retention_class: "standard".into(),
        sensitivity: "normal".into(),
        created_at: "2026-12-02T00:00:00Z".into(),
        updated_at: "2026-12-02T00:00:00Z".into(),
    }
}

fn seed(store: &mut SqliteMemoryStorage, scope: &ScopeRef, memory_id: &str) {
    store
        .create_memory(make_memory(memory_id, scope), std::slice::from_ref(scope))
        .expect("create active memory");
}

fn request(query: &str) -> Fts5SearchRequest {
    Fts5SearchRequest {
        partition_id: "rt02-partition".into(),
        query: query.into(),
        limit: 100,
        consistency: Fts5ConsistencyMode::NonStrict,
    }
}

#[test]
fn rt02_gated_write_succeeds_and_is_searchable() {
    let mut store = SqliteMemoryStorage::in_memory().expect("open storage");
    let scope = scope();
    seed(&mut store, &scope, "rt02-normal");

    let authority = SqliteDAuthority;
    let mut tx = store.begin_write().expect("begin unit of work");

    upsert_fts5_entry_in_tx(
        &mut tx,
        &authority,
        "rt02-normal",
        "rt02-normal-v1",
        "rt02_authority_baseline searchable",
        std::slice::from_ref(&scope),
    )
    .expect("unfenced FTS write must succeed");

    tx.commit().expect("commit FTS write");

    let response = store
        .search_fts5(
            &request("rt02_authority_baseline"),
            std::slice::from_ref(&scope),
        )
        .expect("search");

    assert_eq!(response.hits.len(), 1);
    assert_eq!(response.hits[0].memory_id, "rt02-normal");
    assert_eq!(response.hits[0].version_id, "rt02-normal-v1");
}

#[test]
fn rt02_raw_fts_insert_bypass_is_visible_without_authority_gate() {
    let db_path = std::env::temp_dir().join(format!(
        "rt02-raw-bypass-{}-{}.sqlite",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_nanos(),
    ));
    let mut store = SqliteMemoryStorage::open(&db_path).expect("open storage");
    let scope = scope();
    seed(&mut store, &scope, "rt02-raw");

    let authority = SqliteDAuthority;

    {
        let mut tx = store.begin_write().expect("begin baseline unit of work");

        upsert_fts5_entry_in_tx(
            &mut tx,
            &authority,
            "rt02-raw",
            "rt02-raw-v1",
            "rt02_baseline searchable",
            std::slice::from_ref(&scope),
        )
        .expect("baseline gated write");

        tx.commit().expect("commit baseline");
    }

    let bypass_version = "rt02-raw-unregistered-v2";

    {
        let raw =
            rusqlite::Connection::open(&db_path).expect("open separate raw SQLite connection");

        // Deliberately bypass the D Authority write API: raw SQL only.
        raw.execute(
            "INSERT INTO fts5_documents (memory_id, version_id, content_text)
             VALUES (?1, ?2, ?3)",
            params!["rt02-raw", bypass_version, "rt02_bypass searchable"],
        )
        .expect("insert raw external-content document");

        let doc_id = raw.last_insert_rowid();

        raw.execute(
            "INSERT INTO memories_fts(rowid, content_text) VALUES (?1, ?2)",
            params![doc_id, "rt02_bypass searchable"],
        )
        .expect("insert raw FTS row");

        let physical: i64 = raw
            .query_row(
                "SELECT COUNT(*) FROM fts5_documents WHERE memory_id=?1 AND version_id=?2",
                params!["rt02-raw", bypass_version],
                |row| row.get(0),
            )
            .expect("count physical document");

        assert_eq!(physical, 1, "the bypass really reached the physical index");

        let indexed: i64 = raw
            .query_row(
                "SELECT COUNT(*) FROM memories_fts WHERE memories_fts MATCH 'rt02_bypass'",
                [],
                |row| row.get(0),
            )
            .expect("count indexed matches");

        assert_eq!(indexed, 1);

        // A raw FTS write must not manufacture canonical authority.
        let canonical: i64 = raw
            .query_row(
                "SELECT COUNT(*) FROM versions WHERE version_id=?1",
                [bypass_version],
                |row| row.get(0),
            )
            .expect("count canonical versions");

        assert_eq!(canonical, 0);
        // Drop the raw connection before using the storage read APIs.
    }

    // Recorded current behaviour: the read path has no canonical-version
    // existence check, so an unfenced raw projection is searchable.
    let response = store
        .search_fts5(&request("rt02_bypass"), std::slice::from_ref(&scope))
        .expect("search raw bypass");

    assert_eq!(response.hits.len(), 1);
    assert_eq!(response.hits[0].memory_id, "rt02-raw");
    assert_eq!(response.hits[0].version_id, bypass_version);

    // The canonical store is unaffected by the raw projection write.
    assert_eq!(
        store
            .read_version(
                &id("rt02-raw"),
                &id(bypass_version),
                std::slice::from_ref(&scope)
            )
            .expect("read canonical version"),
        None,
        "raw FTS insertion must not become a readable canonical version"
    );

    drop(store);
    let _ = std::fs::remove_file(&db_path);
}
