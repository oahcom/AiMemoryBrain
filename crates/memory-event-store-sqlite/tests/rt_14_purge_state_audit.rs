//! RT-14: WAL / SHM / Journal / Backup purge state is independently auditable.
//!
//! One audit row per physical artifact, never a single opaque "purged" flag.
//! The restore gate is the only path that rewrites the live database, and it
//! must leave every companion artifact in a state the operator can inspect
//! separately: main DB, `-wal`, `-shm`, `-journal`, and the backup snapshot.

use memory_domain::{OpaqueId, ScopeKind, ScopeRef};
use memory_event_store::{EventClassification, EventEnvelope};
use memory_event_store_sqlite::authoritative_fence::{
    AuthoritativeFenceError, AuthoritativeFenceProjection, AuthoritativeForgetFence,
    AuthorityRestoreGate,
};
use memory_event_store_sqlite::{PayloadEventStoreExt, SqliteEventStore};
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn temp(name: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after Unix epoch")
        .as_nanos();
    std::env::temp_dir().join(format!(
        "rt14-purge-state-{name}-{}-{nonce}.sqlite",
        std::process::id()
    ))
}

fn companion(path: &Path, suffix: &str) -> PathBuf {
    PathBuf::from(format!("{}-{suffix}", path.display()))
}

fn cleanup(paths: &[&Path]) {
    for path in paths {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let _ = fs::remove_file(if suffix.is_empty() {
                (*path).to_path_buf()
            } else {
                companion(path, suffix)
            });
        }
    }
}

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).expect("valid id")
}

fn scope(namespace: &str) -> ScopeRef {
    ScopeRef {
        scope_id: id(namespace),
        scope_kind: ScopeKind::User,
        namespace_key: namespace.into(),
    }
}

fn envelope(producer: &str, key: &str, namespace: &str, bytes: &[u8]) -> EventEnvelope {
    EventEnvelope {
        event_kind: "observation".into(),
        source_type: "rt14-purge-state".into(),
        source_id: id("rt14-source"),
        producer_actor_ref: id(producer),
        scope_refs: vec![scope(namespace)],
        event_time: None,
        payload_ref: format!("payload://{key}"),
        payload_digest: format!("sha256:{:x}", Sha256::digest(bytes)),
        classification: EventClassification::Observed,
        idempotency_key: key.into(),
        retention_class: "default".into(),
        correlation_id: id("rt14-correlation"),
    }
}

fn rows(path: &Path, table: &str) -> i64 {
    Connection::open(path)
        .expect("audit connection")
        .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .expect("count rows")
}

fn journal_mode(path: &Path) -> String {
    Connection::open(path)
        .expect("audit connection")
        .query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))
        .expect("read journal mode")
}

fn integrity(path: &Path) -> String {
    Connection::open(path)
        .expect("audit connection")
        .query_row("PRAGMA integrity_check", [], |row| row.get::<_, String>(0))
        .expect("integrity check")
}

fn file_digest(path: &Path) -> String {
    let bytes = fs::read(path).expect("read artifact");
    format!("{:x}", Sha256::digest(&bytes))
}

/// One independently reportable artifact.
#[derive(Debug)]
struct ArtifactAudit {
    artifact: &'static str,
    present: bool,
    bytes: u64,
    state: &'static str,
}

fn audit_file(path: &Path, artifact: &'static str) -> ArtifactAudit {
    match fs::metadata(path) {
        Ok(metadata) => ArtifactAudit {
            artifact,
            present: true,
            bytes: metadata.len(),
            state: "present",
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => ArtifactAudit {
            artifact,
            present: false,
            bytes: 0,
            state: "absent",
        },
        Err(error) => panic!("cannot audit {artifact}: {error}"),
    }
}

fn describe(audit: &ArtifactAudit) -> String {
    format!(
        "{}={}({}B,{})",
        audit.artifact, audit.present, audit.bytes, audit.state
    )
}

fn projection(namespace: &str, generation: u64) -> AuthoritativeFenceProjection {
    AuthoritativeFenceProjection {
        namespace_key: namespace.into(),
        issuer: "D".into(),
        d_fence_generation: generation,
        d_commit_cursor: generation,
        i_permission_epoch: generation,
        reason_digest: format!("sha256:forget-{namespace}"),
    }
}

#[test]
fn rt_14_each_purge_artifact_is_audited_separately() {
    let live = temp("live");
    let backup = temp("backup");
    let fence_path = temp("fence");
    cleanup(&[&live, &backup, &fence_path]);

    // 1. A production store builds the real schema and WAL journal.
    {
        let mut store = SqliteEventStore::open(&live).expect("open live store");
        for (producer, key, namespace) in [
            ("actor-alice", "alice-1", "user:alice"),
            ("actor-alice", "alice-2", "user:alice"),
            ("actor-bob", "bob-1", "user:bob"),
            ("actor-bob", "bob-2", "user:bob"),
        ] {
            let bytes = key.as_bytes();
            store
                .accept_with_payload(
                    envelope(producer, key, namespace, bytes),
                    bytes,
                    &[scope(namespace)],
                )
                .expect("accept event");
        }
    } // dropping the store checkpoints WAL into the main file.

    assert_eq!(journal_mode(&live), "wal", "the live store must be WAL");
    assert_eq!(rows(&live, "accepted_events"), 4);

    // 2. Snapshot the database file. The backup is a byte copy, not a second
    //    authority: it keeps the pre-purge rows on purpose.
    fs::copy(&live, &backup).expect("snapshot live database");
    let backup_before = file_digest(&backup);

    // 3. Purge through the only authorised path: a D-issued restore gate.
    let fence = AuthoritativeForgetFence::open(&fence_path).expect("open fence");
    let required = projection("user:alice", 1);
    fence
        .apply_projection(&required)
        .expect("apply D projection");
    let gate = AuthorityRestoreGate {
        required_projections: vec![required],
        required_targets: Vec::new(),
    };

    let purged = fence
        .restore_backup_with_gate(&backup, &live, &gate)
        .expect("restore through gate");
    assert_eq!(purged, 2, "both alice rows must be purged");

    // 4. Audit every companion artifact BEFORE any new connection can
    //    recreate WAL/SHM state. Each row is asserted on its own.
    let wal_after_purge = audit_file(&companion(&live, "wal"), "wal");
    let shm_after_purge = audit_file(&companion(&live, "shm"), "shm");
    let journal_after_purge = audit_file(&companion(&live, "journal"), "journal");
    let backup_after_purge = audit_file(&backup, "backup");

    assert!(
        !wal_after_purge.present,
        "restore must not leave purge residue in -wal: {wal_after_purge:?}"
    );
    assert!(
        !shm_after_purge.present,
        "restore must not leave purge residue in -shm: {shm_after_purge:?}"
    );
    assert!(
        !journal_after_purge.present,
        "a WAL database must not fall back to a rollback journal: {journal_after_purge:?}"
    );

    // 5. The backup artifact is audited on its own: untouched bytes, and the
    //    purged rows are still inside it. A backup is evidence of what was
    //    restored from, never proof that the live database is purged.
    assert!(backup_after_purge.present, "backup disappeared");
    assert_eq!(
        file_digest(&backup),
        backup_before,
        "the restore gate rewrote the backup instead of the live file"
    );
    assert_eq!(
        rows(&backup, "accepted_events"),
        4,
        "the backup must keep the pre-purge snapshot"
    );

    // 6. The live database artifact is audited on its own.
    assert_eq!(rows(&live, "accepted_events"), 2);
    assert_eq!(rows(&live, "event_payloads"), 2);
    assert_eq!(rows(&live, "compile_outbox"), 2);
    assert_eq!(integrity(&live), "ok");
    assert_eq!(
        journal_mode(&live),
        "wal",
        "purge must preserve the WAL journal mode"
    );

    // 7. WAL/SHM that exist from here on are live connection state, not
    //    leftover purge state: a live writer recreates them, and a clean
    //    close checkpoints them away again.
    let mut reopened = SqliteEventStore::open(&live).expect("reopen restored store");
    let bytes = b"bob-3";
    reopened
        .accept_with_payload(
            envelope("actor-bob", "bob-3", "user:bob", bytes),
            bytes,
            &[scope("user:bob")],
        )
        .expect("append after purge");
    let wal_while_open = audit_file(&companion(&live, "wal"), "wal");
    let shm_while_open = audit_file(&companion(&live, "shm"), "shm");
    assert!(
        wal_while_open.present,
        "a live writer must expose its -wal: {wal_while_open:?}"
    );
    assert!(
        shm_while_open.present,
        "a live writer must expose its -shm: {shm_while_open:?}"
    );
    drop(reopened);
    let wal_after_close = audit_file(&companion(&live, "wal"), "wal");
    assert!(
        !wal_after_close.present,
        "a clean close checkpoints the WAL away: {wal_after_close:?}"
    );

    // 8. The snapshot cannot be re-applied without D authority.
    let empty_gate = AuthorityRestoreGate {
        required_projections: Vec::new(),
        required_targets: Vec::new(),
    };
    let refused = fence
        .restore_backup_with_gate(&backup, &live, &empty_gate)
        .expect_err("a gate with no requirements must not restore");
    assert!(
        matches!(refused, AuthoritativeFenceError::StaleProjection(reason) if reason.contains("no requirements")),
        "unexpected refusal: {refused:?}"
    );
    assert_eq!(
        rows(&live, "accepted_events"),
        3,
        "a refused restore must not touch the live database"
    );

    // 9. The purged-and-reopened database kept its write path (the append in
    //    step 7 succeeded) and no artifact silently reverted to pre-purge state.
    assert_eq!(rows(&backup, "accepted_events"), 4);

    println!(
        "RT-14 artifact audit: {} | {} | {} | {} | wal_while_open={} | wal_after_close={}",
        describe(&wal_after_purge),
        describe(&shm_after_purge),
        describe(&journal_after_purge),
        describe(&backup_after_purge),
        describe(&wal_while_open),
        describe(&wal_after_close),
    );

    cleanup(&[&live, &backup, &fence_path]);
}
