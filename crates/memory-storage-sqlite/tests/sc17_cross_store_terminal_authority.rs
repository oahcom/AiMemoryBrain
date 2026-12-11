use memory_storage::{MemoryStorage, StorageError};
use memory_storage_sqlite::{
    GidReplay, ParticipantIdentity, SqliteMemoryStorage, TerminalDecision, TerminalRecord,
};
use rusqlite::Connection;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

fn path(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "sc17-cross-store-{label}-{}-{}.sqlite",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ))
}

fn initialized_store(path: &PathBuf) -> SqliteMemoryStorage {
    {
        let connection = Connection::open(path).unwrap();
        SqliteMemoryStorage::init_gid_ledger_schema(&connection).unwrap();
        SqliteMemoryStorage::init_replica_visibility_schema(&connection).unwrap();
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

fn terminal(gid: &str) -> TerminalRecord {
    TerminalRecord {
        gid: gid.into(),
        decision: TerminalDecision::Commit,
        decision_authority: "authority-store".into(),
        d_commit_cursor: 1,
    }
}

fn replay(
    gid: &str,
    participants: Vec<ParticipantIdentity>,
    terminal: Option<TerminalRecord>,
) -> GidReplay {
    GidReplay {
        gid: gid.into(),
        participants,
        terminal,
    }
}

#[test]
fn prepare_in_one_store_is_not_a_committed_fact() {
    let authority_path = path("prepare-authority");
    let participant_path = path("prepare-participant");

    let _authority = initialized_store(&authority_path);
    let mut participant_store = initialized_store(&participant_path);

    let identity = participant("gid-prepare-only", "participant-store", "tuple-v1");
    participant_store
        .record_participant_prepare(&identity)
        .unwrap();

    let replay = participant_store.replay_gid("gid-prepare-only").unwrap();
    assert_eq!(replay.participants, vec![identity]);
    assert_eq!(replay.terminal, None);

    assert_eq!(
        participant_store
            .authoritative_serving_position()
            .unwrap()
            .commit_sequence,
        0
    );

    let changes = participant_store
        .list_changes(None, &[test_scope()], 10)
        .unwrap();
    assert!(changes.records.is_empty());

    drop(participant_store);
    cleanup(&authority_path);
    cleanup(&participant_path);
}

fn test_scope() -> memory_domain::ScopeRef {
    memory_domain::ScopeRef {
        scope_id: memory_domain::OpaqueId::new("sc17-scope").unwrap(),
        scope_kind: memory_domain::ScopeKind::User,
        namespace_key: "user:sc17-scope".into(),
    }
}

#[test]
fn crash_after_prepare_leaves_no_terminal_and_no_advance() {
    let authority_path = path("crash-authority");
    let participant_path = path("crash-participant");

    let _authority = initialized_store(&authority_path);
    let identity = participant("gid-crash-prepare", "participant-store", "tuple-v1");

    {
        let mut participant_store = initialized_store(&participant_path);
        participant_store
            .record_participant_prepare(&identity)
            .unwrap();

        assert_eq!(
            participant_store
                .authoritative_serving_position()
                .unwrap()
                .commit_sequence,
            0
        );
    }

    let reopened = SqliteMemoryStorage::open(&participant_path).unwrap();
    let replay = reopened.replay_gid("gid-crash-prepare").unwrap();

    assert_eq!(replay.participants, vec![identity]);
    assert_eq!(replay.terminal, None);
    assert_eq!(
        reopened
            .authoritative_serving_position()
            .unwrap()
            .commit_sequence,
        0
    );

    drop(reopened);
    cleanup(&authority_path);
    cleanup(&participant_path);
}

#[test]
fn terminal_in_authority_store_does_not_promote_the_participant_store() {
    let authority_path = path("terminal-authority");
    let participant_path = path("terminal-participant");

    let identity = participant("gid-cross-store-terminal", "participant-store", "tuple-v1");

    {
        let mut authority_store = initialized_store(&authority_path);
        authority_store
            .record_participant_prepare(&identity)
            .unwrap();
        authority_store
            .record_terminal_decision(
                "gid-cross-store-terminal",
                TerminalDecision::Commit,
                "authority-store",
                1,
            )
            .unwrap();

        let mut participant_store = initialized_store(&participant_path);
        participant_store
            .record_participant_prepare(&identity)
            .unwrap();

        assert_eq!(
            authority_store
                .replay_gid("gid-cross-store-terminal")
                .unwrap()
                .terminal,
            Some(terminal("gid-cross-store-terminal"))
        );
        assert_eq!(
            participant_store
                .replay_gid("gid-cross-store-terminal")
                .unwrap()
                .terminal,
            None
        );
    }

    let reopened_participant = SqliteMemoryStorage::open(&participant_path).unwrap();
    let reopened_authority = SqliteMemoryStorage::open(&authority_path).unwrap();

    assert_eq!(
        reopened_participant
            .replay_gid("gid-cross-store-terminal")
            .unwrap()
            .terminal,
        None
    );
    assert_eq!(
        reopened_authority
            .replay_gid("gid-cross-store-terminal")
            .unwrap()
            .terminal,
        Some(terminal("gid-cross-store-terminal"))
    );

    drop(reopened_participant);
    drop(reopened_authority);
    cleanup(&authority_path);
    cleanup(&participant_path);
}

#[test]
fn resolution_requires_exactly_one_terminal_authority() {
    let identity = participant("gid-resolve", "participant-store", "tuple-v1");
    let authority = replay(
        "gid-resolve",
        vec![identity.clone()],
        Some(terminal("gid-resolve")),
    );
    let participant_replay = replay("gid-resolve", vec![identity.clone()], None);

    let resolved = SqliteMemoryStorage::resolve_gid_terminal_authority(
        &authority,
        std::slice::from_ref(&participant_replay),
    )
    .unwrap();

    assert_eq!(resolved.gid, "gid-resolve");
    assert_eq!(resolved.terminal, terminal("gid-resolve"));
    assert_eq!(resolved.witnesses, 1);

    let no_authority_terminal = replay("gid-resolve", vec![identity.clone()], None);
    assert_eq!(
        SqliteMemoryStorage::resolve_gid_terminal_authority(
            &no_authority_terminal,
            std::slice::from_ref(&participant_replay),
        ),
        Err(StorageError::NotFoundOrNotVisible)
    );

    let second_terminal = replay(
        "gid-resolve",
        vec![identity.clone()],
        Some(TerminalRecord {
            gid: "gid-resolve".into(),
            decision: TerminalDecision::Commit,
            decision_authority: "participant-store".into(),
            d_commit_cursor: 1,
        }),
    );
    assert_eq!(
        SqliteMemoryStorage::resolve_gid_terminal_authority(
            &authority,
            std::slice::from_ref(&second_terminal),
        ),
        Err(StorageError::PublicationStateConflict)
    );

    let foreign_gid = replay("gid-other", vec![identity.clone()], None);
    assert_eq!(
        SqliteMemoryStorage::resolve_gid_terminal_authority(
            &authority,
            std::slice::from_ref(&foreign_gid),
        ),
        Err(StorageError::InvalidReference)
    );

    let changed_tuple = replay(
        "gid-resolve",
        vec![participant("gid-resolve", "participant-store", "tuple-v2")],
        None,
    );
    assert_eq!(
        SqliteMemoryStorage::resolve_gid_terminal_authority(
            &authority,
            std::slice::from_ref(&changed_tuple),
        ),
        Err(StorageError::IdempotencyConflict)
    );
}

#[test]
fn resolution_is_deterministic_across_repeated_calls() {
    let participant_a = participant("gid-deterministic", "participant-a", "tuple-a");
    let participant_b = participant("gid-deterministic", "participant-b", "tuple-b");

    let authority = replay(
        "gid-deterministic",
        vec![participant_a.clone(), participant_b.clone()],
        Some(terminal("gid-deterministic")),
    );

    let witness_a = replay("gid-deterministic", vec![participant_a], None);
    let witness_b = replay("gid-deterministic", vec![participant_b], None);

    let witnesses = vec![witness_a.clone(), witness_b.clone()];
    let first =
        SqliteMemoryStorage::resolve_gid_terminal_authority(&authority, &witnesses).unwrap();
    let second =
        SqliteMemoryStorage::resolve_gid_terminal_authority(&authority, &witnesses).unwrap();
    let reversed =
        SqliteMemoryStorage::resolve_gid_terminal_authority(&authority, &[witness_b, witness_a])
            .unwrap();

    assert_eq!(first, second);
    assert_eq!(first, reversed);
    assert_eq!(first.witnesses, 2);
}
