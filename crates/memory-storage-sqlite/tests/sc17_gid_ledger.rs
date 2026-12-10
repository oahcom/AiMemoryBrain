use memory_storage::StorageError;
use memory_storage_sqlite::{ParticipantIdentity, SqliteMemoryStorage, TerminalDecision};
use rusqlite::Connection;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

fn path(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "sc17-{label}-{}-{}.sqlite",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ))
}

fn initialized_store(path: &PathBuf) -> SqliteMemoryStorage {
    {
        let connection = Connection::open(path).unwrap();
        SqliteMemoryStorage::init_gid_ledger_schema(&connection).unwrap();
    }
    SqliteMemoryStorage::open(path).unwrap()
}

fn cleanup(path: &PathBuf) {
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(format!("{}-wal", path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", path.display()));
}

fn participant(gid: &str, participant_id: &str, digest: &str) -> ParticipantIdentity {
    ParticipantIdentity {
        gid: gid.into(),
        participant_id: participant_id.into(),
        participant_tuple_digest: digest.into(),
    }
}

#[test]
fn same_gid_and_participant_replay_is_idempotent_and_digest_change_conflicts() {
    let db = path("idempotency");
    let mut store = initialized_store(&db);

    let identity = participant("gid-1", "storage-a", "tuple-a");
    assert_eq!(store.record_participant_prepare(&identity), Ok(()));
    assert_eq!(store.record_participant_prepare(&identity), Ok(()));

    assert_eq!(
        store.record_participant_prepare(&participant("gid-1", "storage-a", "different-tuple")),
        Err(StorageError::IdempotencyConflict)
    );

    let replay = store.replay_gid("gid-1").unwrap();
    assert_eq!(replay.participants.len(), 1);
    assert_eq!(replay.participants[0].participant_tuple_digest, "tuple-a");

    drop(store);
    cleanup(&db);
}

#[test]
fn terminal_decision_is_single_authority() {
    let db = path("terminal");
    let mut store = initialized_store(&db);

    // Terminal decision without any prepared participant must be rejected fail-closed.
    assert_eq!(
        store.record_terminal_decision("gid-1", TerminalDecision::Commit, "authority-1", 1),
        Err(StorageError::InvalidSchema)
    );

    store
        .record_participant_prepare(&participant("gid-1", "storage-a", "tuple-a"))
        .unwrap();

    let first = store
        .record_terminal_decision("gid-1", TerminalDecision::Commit, "authority-1", 1)
        .unwrap();

    assert_eq!(
        store.record_terminal_decision("gid-1", TerminalDecision::Abort, "authority-1", 2),
        Err(StorageError::PublicationStateConflict)
    );

    assert_eq!(
        store.record_terminal_decision("gid-1", TerminalDecision::Commit, "authority-2", 1),
        Err(StorageError::PublicationStateConflict)
    );

    assert_eq!(
        store.replay_gid("gid-1").unwrap().terminal,
        Some(first.clone())
    );

    assert_eq!(first.decision, TerminalDecision::Commit);
    assert_eq!(first.decision_authority, "authority-1");

    drop(store);
    cleanup(&db);
}

#[test]
fn replay_is_deterministic_and_order_stable() {
    let db_a = path("order-a");
    let db_b = path("order-b");

    let mut a = initialized_store(&db_a);
    let mut b = initialized_store(&db_b);

    for identity in [
        participant("gid-order", "storage-c", "digest-c"),
        participant("gid-order", "storage-a", "digest-a"),
        participant("gid-order", "storage-b", "digest-b"),
    ] {
        a.record_participant_prepare(&identity).unwrap();
    }

    for identity in [
        participant("gid-order", "storage-b", "digest-b"),
        participant("gid-order", "storage-c", "digest-c"),
        participant("gid-order", "storage-a", "digest-a"),
    ] {
        b.record_participant_prepare(&identity).unwrap();
    }

    let replay_a = a.replay_gid("gid-order").unwrap();
    let replay_b = b.replay_gid("gid-order").unwrap();

    assert_eq!(replay_a, replay_b);
    assert_eq!(
        replay_a
            .participants
            .iter()
            .map(|participant| participant.participant_id.as_str())
            .collect::<Vec<_>>(),
        vec!["storage-a", "storage-b", "storage-c"]
    );

    drop(a);
    drop(b);
    cleanup(&db_a);
    cleanup(&db_b);
}

#[test]
fn two_resources_are_not_assumed_atomic() {
    let db_a = path("resource-a");
    let db_b = path("resource-b");

    let mut a = initialized_store(&db_a);
    let mut b = initialized_store(&db_b);

    let identity_a = participant("gid-cross", "storage-a", "tuple-a");
    let identity_b = participant("gid-cross", "storage-b", "tuple-b");

    a.record_participant_prepare(&identity_a).unwrap();
    a.record_terminal_decision("gid-cross", TerminalDecision::Commit, "authority-a", 1)
        .unwrap();

    b.record_participant_prepare(&identity_b).unwrap();

    let replay_a = a.replay_gid("gid-cross").unwrap();
    let replay_b = b.replay_gid("gid-cross").unwrap();

    assert_eq!(
        replay_a.terminal.as_ref().unwrap().decision,
        TerminalDecision::Commit
    );
    assert_eq!(replay_b.terminal, None);
    assert_eq!(replay_b.participants, vec![identity_b]);

    drop(a);
    drop(b);
    cleanup(&db_a);
    cleanup(&db_b);
}

#[test]
fn gid_ledger_survives_reopen() {
    let db = path("reopen");

    let expected = {
        let mut store = initialized_store(&db);

        store
            .record_participant_prepare(&participant("gid-reopen", "storage-a", "tuple-a"))
            .unwrap();
        store
            .record_participant_prepare(&participant("gid-reopen", "storage-b", "tuple-b"))
            .unwrap();

        store
            .record_terminal_decision("gid-reopen", TerminalDecision::Commit, "authority-1", 7)
            .unwrap();

        store.replay_gid("gid-reopen").unwrap()
    };

    let reopened = SqliteMemoryStorage::open(&db).unwrap();
    let actual = reopened.replay_gid("gid-reopen").unwrap();

    assert_eq!(actual, expected);
    assert_eq!(actual.participants.len(), 2);
    assert_eq!(actual.terminal.as_ref().unwrap().d_commit_cursor, 7);

    drop(reopened);
    cleanup(&db);
}
