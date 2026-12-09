use memory_domain::OpaqueId;
use memory_storage_sqlite::{
    authority::{AdvanceFenceRequest, DAuthorityPort, SqliteDAuthority},
    uow::ActiveWriteTx,
    AntiRollbackAnchor, AuthoritativeCanonicalFence, CanonicalFenceTargetKind, SqliteMemoryStorage,
};
use rusqlite::Connection;
use std::{
    fs,
    path::{Path, PathBuf},
};

fn id(s: &str) -> OpaqueId {
    OpaqueId::new(s).expect("valid id")
}

fn temp_db_path(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!("db-clock-{label}-{}.sqlite", std::process::id()))
}

fn remove_db_files(path: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.as_os_str().to_owned();
        p.push(suffix);
        let p = PathBuf::from(p);
        if p.exists() {
            fs::remove_file(p).expect("remove test database file");
        }
    }
}

fn read_scalar<T: rusqlite::types::FromSql>(c: &Connection, sql: &str) -> T {
    c.query_row(sql, [], |r| r.get(0)).expect("read scalar")
}

fn install_db_clock_assertion(c: &Connection, table: &str, column: &str) {
    c.execute_batch(&format!(
        "CREATE TRIGGER db_clock_guard BEFORE INSERT ON {table}
         WHEN NEW.{column} IS NOT strftime('%Y-%m-%dT%H:%M:%fZ','now')
         BEGIN SELECT RAISE(ABORT, 'DB clock mismatch'); END;"
    ))
    .expect("install DB-clock trigger");
}

fn assert_utc_timestamp(value: &str, column: &str) {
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
        "{column} is not YYYY-MM-DDTHH:MM:SS.sssZ: {value}"
    );
}

#[test]
fn db_clock_is_used_by_advance_fence() {
    let path = temp_db_path("advance");
    remove_db_files(&path);
    let mut store = SqliteMemoryStorage::open(&path).expect("open store");
    let observer = Connection::open(&path).expect("open observer");
    install_db_clock_assertion(&observer, "authoritative_canonical_fences", "recorded_at");
    let fence = AuthoritativeCanonicalFence {
        target_kind: CanonicalFenceTargetKind::Memory,
        target_id: id("db-clock-memory-1"),
        memory_id: id("db-clock-memory-1"),
        d_fence_generation: 1,
        d_commit_cursor: 1,
        i_permission_epoch: 1,
        reason_digest: "db-clock".into(),
    };
    let mut tx: ActiveWriteTx<'_> = store.begin_write().expect("begin write");
    SqliteDAuthority
        .advance_fence(&mut tx, &fence)
        .expect("advance fence");
    tx.commit().expect("commit fence");
    let value: String = read_scalar(&observer, "SELECT recorded_at FROM authoritative_canonical_fences WHERE target_id='db-clock-memory-1'");
    assert_utc_timestamp(&value, "recorded_at");
    drop(observer);
    drop(store);
    remove_db_files(&path);
}

#[test]
fn db_clock_is_used_by_advance_fence_for_target() {
    let path = temp_db_path("target");
    remove_db_files(&path);
    let store = SqliteMemoryStorage::open(&path).expect("open store");
    let observer = Connection::open(&path).expect("open observer");
    install_db_clock_assertion(&observer, "authoritative_canonical_fences", "recorded_at");
    let request = AdvanceFenceRequest {
        target_kind: CanonicalFenceTargetKind::Memory,
        target_id: id("db-clock-memory-2"),
        memory_id: id("db-clock-memory-2"),
        reason_digest: "db-clock".into(),
    };
    observer
        .execute_batch("BEGIN IMMEDIATE")
        .expect("begin target fence transaction");
    let evidence = SqliteDAuthority
        .advance_fence_for_target(&observer, &request)
        .expect("advance target fence");
    observer.execute_batch("COMMIT").expect("commit");
    let value: String = read_scalar(&observer, "SELECT recorded_at FROM authoritative_canonical_fences WHERE target_id='db-clock-memory-2'");
    let cursor: i64 = read_scalar(&observer, "SELECT d_commit_cursor FROM authoritative_canonical_fences WHERE target_id='db-clock-memory-2'");
    assert_eq!(
        evidence.d_commit_cursor, cursor as u64,
        "target cursor must match persisted cursor"
    );
    assert_utc_timestamp(&value, "recorded_at");
    drop(observer);
    drop(store);
    remove_db_files(&path);
}

#[test]
fn db_clock_is_used_by_bind_restore_anchor() {
    let path = temp_db_path("restore");
    remove_db_files(&path);
    {
        let c = Connection::open(&path).expect("open schema connection");
        SqliteMemoryStorage::init_restore_anchor_schema(&c).expect("initialize restore schema");
        install_db_clock_assertion(&c, "restore_anchor_binding", "bound_at");
    }
    let mut store = SqliteMemoryStorage::open(&path).expect("open store");
    let observer = Connection::open(&path).expect("open observer");
    let first = AntiRollbackAnchor {
        anchor_id: "db-clock-anchor-1".into(),
        d_fence_generation: 1,
        i_permission_epoch: 1,
        d_commit_cursor: 1,
    };
    store
        .bind_restore_anchor(&first)
        .expect("first anchor binding");
    let value: String = read_scalar(
        &observer,
        "SELECT bound_at FROM restore_anchor_binding WHERE singleton=1",
    );
    assert_utc_timestamp(&value, "bound_at");
    let second = AntiRollbackAnchor {
        d_commit_cursor: 2,
        ..first
    };
    // The UPSERT UPDATE branch takes bound_at from excluded.bound_at, evaluated by the same INSERT statement.
    store
        .bind_restore_anchor(&second)
        .expect("update same anchor with newer cursor");
    let value: String = read_scalar(
        &observer,
        "SELECT bound_at FROM restore_anchor_binding WHERE singleton=1",
    );
    assert_utc_timestamp(&value, "bound_at");
    drop(observer);
    drop(store);
    remove_db_files(&path);
}
