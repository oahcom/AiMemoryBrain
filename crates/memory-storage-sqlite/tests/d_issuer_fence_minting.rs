// §6.4 Entry 1: Storage never mints, increments, reconstructs, substitutes or
// renumbers D-issued Fence values. Minting belongs to
// `DAuthorityPort::advance_fence_for_target`; with no D authority singleton the
// whole forget transaction fails closed.

use memory_domain::{Memory, MemoryLifecycle, OpaqueId, ScopeKind, ScopeRef};
use memory_storage::{MemoryStorage, StorageError};
use memory_storage_sqlite::SqliteMemoryStorage;

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).unwrap()
}

fn scope(value: &str) -> ScopeRef {
    ScopeRef {
        scope_id: id(value),
        scope_kind: ScopeKind::User,
        namespace_key: format!("user:{value}"),
    }
}

fn memory() -> Memory {
    Memory {
        memory_id: id("m1"),
        memory_kind: "knowledge".into(),
        scope_refs: vec![scope("s1")],
        current_version_id: None,
        lifecycle_state: MemoryLifecycle::Candidate,
        retention_class: "default".into(),
        sensitivity: "normal".into(),
        created_at: "now".into(),
        updated_at: "now".into(),
    }
}

#[test]
fn forget_fails_closed_when_d_authority_singleton_is_missing() {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "d-issuer-fence-minting-{}-{nonce}.sqlite",
        std::process::id()
    ));

    let mut storage = SqliteMemoryStorage::open(&path).unwrap();
    let scopes = [scope("s1")];
    storage.create_memory(memory(), &scopes).unwrap();

    // Remove the D cursor singleton: no authority to record a fence against.
    {
        let conn = rusqlite::Connection::open(&path).expect("open raw connection");
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .expect("set busy timeout");
        conn.execute(
            "DELETE FROM canonical_commit_authority WHERE singleton = 1",
            [],
        )
        .expect("remove D commit authority");
    }

    let result = storage.forget_memory(&id("m1"), "sha256:local", &scopes);

    assert_eq!(
        result,
        Err(StorageError::InvalidSchema),
        "Storage must fail closed instead of minting its own Fence sequence; got {result:?}"
    );

    {
        let conn = rusqlite::Connection::open(&path).expect("open verification connection");
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .expect("set busy timeout");

        let authoritative: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM authoritative_canonical_fences",
                [],
                |row| row.get(0),
            )
            .expect("count authoritative fences");
        let legacy: i64 = conn
            .query_row("SELECT COUNT(*) FROM canonical_forget_fences", [], |row| {
                row.get(0)
            })
            .expect("count legacy fences");

        assert_eq!(authoritative, 0, "no D fence may be written");
        assert_eq!(legacy, 0, "the legacy projection must stay empty");
    }

    for suffix in ["", "-wal", "-shm"] {
        let mut name = path.as_os_str().to_os_string();
        name.push(suffix);
        let _ = std::fs::remove_file(std::path::PathBuf::from(name));
    }
}
