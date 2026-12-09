use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use memory_event_store_sqlite::authoritative_fence::{
    AuthoritativeFenceError, AuthoritativeFenceProjection, AuthoritativeForgetFence,
    AuthorityRestoreGate, D_AUTHORITY_ISSUER,
};
use rusqlite::{params, Connection};

fn temp_db_path(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be after the Unix epoch")
        .as_nanos();

    std::env::temp_dir().join(format!("sc-{label}-{}-{nonce}.sqlite", std::process::id()))
}

fn remove_db_files(path: &Path) {
    let _ = fs::remove_file(path);

    if let Some(file_name) = path.file_name() {
        let file_name = file_name.to_string_lossy();
        let parent = path.parent().unwrap_or_else(|| Path::new("."));

        let wal = parent.join(format!("{file_name}-wal"));
        let shm = parent.join(format!("{file_name}-shm"));

        let _ = fs::remove_file(wal);
        let _ = fs::remove_file(shm);
    }
}

fn projection(namespace: &str, generation: u64, epoch: u64) -> AuthoritativeFenceProjection {
    AuthoritativeFenceProjection {
        namespace_key: namespace.to_owned(),
        issuer: D_AUTHORITY_ISSUER.to_owned(),
        d_fence_generation: generation,
        d_commit_cursor: generation,
        i_permission_epoch: epoch,
        reason_digest: "digest".to_owned(),
    }
}

#[test]
fn sc_13_restore_gate_rejects_stale_and_purges_fenced_namespace() {
    assert_eq!(D_AUTHORITY_ISSUER, "D");

    let fence_path = temp_db_path("sc13-fence");
    let backup_path = temp_db_path("sc13-backup");
    let live_path = temp_db_path("sc13-live");

    let live_file_name = live_path
        .file_name()
        .expect("live database path must have a filename")
        .to_string_lossy();
    let live_parent = live_path.parent().unwrap_or_else(|| Path::new("."));
    let stage_path = live_parent.join(format!(
        ".{live_file_name}.restore-{}.tmp",
        std::process::id()
    ));

    let store =
        AuthoritativeForgetFence::open(&fence_path).expect("authoritative fence store should open");

    let initial_projection = projection("ns-secret", 1, 1);
    store
        .apply_projection(&initial_projection)
        .expect("initial projection should apply");
    assert!(store
        .is_namespace_fenced("ns-secret")
        .expect("namespace fence status should be readable"));
    assert_eq!(
        store
            .projection_for("ns-secret")
            .expect("namespace projection should be readable"),
        Some(initial_projection.clone())
    );

    let non_d_projection = AuthoritativeFenceProjection {
        namespace_key: "ns-not-authoritative".to_owned(),
        issuer: "not-D".to_owned(),
        d_fence_generation: 1,
        d_commit_cursor: 1,
        i_permission_epoch: 1,
        reason_digest: "digest".to_owned(),
    };
    assert!(matches!(
        store.apply_projection(&non_d_projection),
        Err(AuthoritativeFenceError::NonAuthoritativeIssuer(_))
    ));
    assert!(!store
        .is_namespace_fenced("ns-not-authoritative")
        .expect("rejected namespace fence status should be readable"));

    let backup = Connection::open(&backup_path).expect("backup database should open");
    backup
        .execute_batch(
            "CREATE TABLE accepted_events (
                event_row INTEGER PRIMARY KEY,
                scope_json TEXT NOT NULL
             );
             CREATE TABLE event_payloads (
                event_row INTEGER PRIMARY KEY,
                payload TEXT
             );
             CREATE TABLE compile_outbox (
                event_row INTEGER PRIMARY KEY,
                payload TEXT
             );",
        )
        .expect("backup tables should be created");

    for (event_row, namespace) in [(1_i64, "ns-secret"), (2_i64, "ns-public")] {
        let scope = serde_json::json!([{
            "scope_id": format!("scope-{event_row}"),
            "scope_kind": "User",
            "namespace_key": namespace
        }]);

        backup
            .execute(
                "INSERT INTO accepted_events (event_row, scope_json)
                 VALUES (?1, ?2)",
                params![event_row, scope.to_string()],
            )
            .expect("accepted event should be inserted");
        backup
            .execute(
                "INSERT INTO event_payloads (event_row, payload)
                 VALUES (?1, ?2)",
                params![event_row, format!("payload-{event_row}")],
            )
            .expect("event payload should be inserted");
        backup
            .execute(
                "INSERT INTO compile_outbox (event_row, payload)
                 VALUES (?1, ?2)",
                params![event_row, format!("outbox-{event_row}")],
            )
            .expect("compile outbox row should be inserted");
    }
    drop(backup);

    let gate_a = AuthorityRestoreGate {
        required_projections: vec![initial_projection.clone()],
        required_targets: vec![],
    };
    assert_eq!(
        store
            .restore_backup_with_gate(&backup_path, &live_path, &gate_a)
            .expect("restore with the current namespace projection should succeed"),
        1
    );

    let restored = Connection::open(&live_path).expect("restored live database should open");
    let accepted_count: i64 = restored
        .query_row("SELECT COUNT(*) FROM accepted_events", [], |row| row.get(0))
        .expect("accepted event count should be readable");
    assert_eq!(accepted_count, 1);

    let remaining_namespace: String = restored
        .query_row(
            "SELECT json_extract(scope_json, '$[0].namespace_key')
             FROM accepted_events",
            [],
            |row| row.get(0),
        )
        .expect("remaining event namespace should be readable");
    assert_eq!(remaining_namespace, "ns-public");
    drop(restored);
    let live_before_stale_restore =
        fs::read(&live_path).expect("live database bytes should be readable");

    let stale_gate = AuthorityRestoreGate {
        required_projections: vec![projection("ns-secret", 2, 2)],
        required_targets: vec![],
    };
    assert!(matches!(
        store.restore_backup_with_gate(&backup_path, &live_path, &stale_gate),
        Err(AuthoritativeFenceError::StaleProjection(_))
    ));
    assert_eq!(
        fs::read(&live_path).expect("live database bytes should remain readable"),
        live_before_stale_restore
    );

    let empty_gate = AuthorityRestoreGate {
        required_projections: vec![],
        required_targets: vec![],
    };
    assert!(matches!(
        store.restore_backup_with_gate(&backup_path, &live_path, &empty_gate),
        Err(AuthoritativeFenceError::StaleProjection(_))
    ));

    let non_d_gate = AuthorityRestoreGate {
        required_projections: vec![non_d_projection],
        required_targets: vec![],
    };
    assert!(matches!(
        store.restore_backup_with_gate(&backup_path, &live_path, &non_d_gate),
        Err(AuthoritativeFenceError::InvalidProjection(_))
    ));

    drop(store);

    remove_db_files(&fence_path);
    remove_db_files(&backup_path);
    remove_db_files(&live_path);
    remove_db_files(&stage_path);
}
