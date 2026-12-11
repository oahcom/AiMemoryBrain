use memory_storage_sqlite::runtime_gate_hardening::{
    approved_sqlite_companion_paths, read_sqlite_compile_options, required_directory_share_mask,
    validate_connection_temp_store, validate_parent_directory_chain,
    validate_parent_directory_share_mode, validate_rt03_launch_state,
    validate_snapshot_open_boundary, validate_snapshot_share_mode, validate_sqlite_companion_path,
    validate_temp_store_compile_options, DiagnosticHandleKind, IdempotencyLedger, NonceLedger,
    Rt03LaunchState, RuntimeGateError, ScTransactionContext, SqliteCompanionKind, StartupStage,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, REQUIRED_MITIGATION_POLICY_MASK,
};
use rusqlite::Connection;
use std::path::{Path, PathBuf};

fn valid_rt03_state() -> Rt03LaunchState {
    Rt03LaunchState {
        h_stdout_preconfigured: true,
        stdout_handle_kind: Some(DiagnosticHandleKind::Pipe),
        mitigation_attribute_configured: true,
        mitigation_policy_mask: REQUIRED_MITIGATION_POLICY_MASK,
        wdac_policy_effective: true,
        wdac_observed_stage: StartupStage::BeforeDllProcessAttach,
    }
}

#[test]
fn rt03_accepts_preconfigured_diagnostic_channel_and_early_wdac() {
    let state = valid_rt03_state();

    assert_eq!(validate_rt03_launch_state(&state), Ok(()));
}

#[test]
fn rt03_rejects_unconfigured_stdout() {
    let mut state = valid_rt03_state();
    state.h_stdout_preconfigured = false;

    assert_eq!(
        validate_rt03_launch_state(&state),
        Err(RuntimeGateError::DiagnosticHandleMissing)
    );
}

#[test]
fn rt03_rejects_console_null_and_unbound_stdout_handles() {
    for handle_kind in [
        DiagnosticHandleKind::Console,
        DiagnosticHandleKind::Null,
        DiagnosticHandleKind::Unbound,
    ] {
        let mut state = valid_rt03_state();
        state.stdout_handle_kind = Some(handle_kind);

        assert_eq!(
            validate_rt03_launch_state(&state),
            Err(RuntimeGateError::DiagnosticHandleRejected)
        );
    }

    let mut state = valid_rt03_state();
    state.stdout_handle_kind = None;

    assert_eq!(
        validate_rt03_launch_state(&state),
        Err(RuntimeGateError::DiagnosticHandleMissing)
    );
}

#[test]
fn rt03_rejects_missing_mitigation_attribute() {
    let mut state = valid_rt03_state();
    state.mitigation_attribute_configured = false;

    assert_eq!(
        validate_rt03_launch_state(&state),
        Err(RuntimeGateError::MitigationPolicyMissing)
    );
}

#[test]
fn rt03_rejects_incomplete_mitigation_mask() {
    let mut state = valid_rt03_state();
    state.mitigation_policy_mask = REQUIRED_MITIGATION_POLICY_MASK & !0b0000_0001;

    assert!(matches!(
        validate_rt03_launch_state(&state),
        Err(RuntimeGateError::MitigationPolicyInvalid { .. })
    ));
}

#[test]
fn rt03_rejects_undeclared_extra_mitigation_bits() {
    let mut state = valid_rt03_state();
    state.mitigation_policy_mask = REQUIRED_MITIGATION_POLICY_MASK | 0b0001_0000;

    assert!(matches!(
        validate_rt03_launch_state(&state),
        Err(RuntimeGateError::MitigationPolicyInvalid { .. })
    ));
}

#[test]
fn rt03_rejects_wdac_that_becomes_effective_after_dll_process_attach() {
    let mut state = valid_rt03_state();
    state.wdac_observed_stage = StartupStage::AfterDllProcessAttach;

    assert_eq!(
        validate_rt03_launch_state(&state),
        Err(RuntimeGateError::WdacNotEffectiveBeforeDllProcessAttach)
    );
}

#[test]
fn rt03_rejects_wdac_that_is_not_effective() {
    let mut state = valid_rt03_state();
    state.wdac_policy_effective = false;

    assert_eq!(
        validate_rt03_launch_state(&state),
        Err(RuntimeGateError::WdacNotEffectiveBeforeDllProcessAttach)
    );
}

#[test]
fn rt13_reads_compile_options_from_a_real_sqlite_connection() {
    let connection = Connection::open_in_memory()
        .expect("opening an in-memory SQLite connection should succeed");

    let options = read_sqlite_compile_options(&connection)
        .expect("PRAGMA compile_options should be readable");

    assert!(
        !options.is_empty(),
        "SQLite should report at least one compile option"
    );

    let has_temp_store_three = options.iter().any(|option| option == "TEMP_STORE=3");

    if has_temp_store_three {
        assert!(
            validate_temp_store_compile_options(&options).is_ok(),
            "an option set containing exact TEMP_STORE=3 must pass"
        );
        assert!(
            validate_connection_temp_store(&connection).is_ok(),
            "the live connection should pass when it reports TEMP_STORE=3"
        );
    } else {
        assert!(
            validate_temp_store_compile_options(&options).is_err(),
            "an option set without exact TEMP_STORE=3 must fail closed"
        );
        assert!(
            validate_connection_temp_store(&connection).is_err(),
            "the live connection must fail closed when TEMP_STORE is not 3"
        );
    }
}

#[test]
fn rt13_accepts_only_the_exact_temp_store_three_option() {
    let accepted = vec![
        "THREADSAFE=1".to_owned(),
        "TEMP_STORE=3".to_owned(),
        "ENABLE_FTS5".to_owned(),
    ];

    assert_eq!(validate_temp_store_compile_options(&accepted), Ok(()));

    for rejected_option in [
        "TEMP_STORE=0",
        "TEMP_STORE=1",
        "TEMP_STORE=2",
        "TEMP_STORE=30",
        "TEMP_STORE =3",
        "temp_store=3",
    ] {
        let options = vec![rejected_option.to_owned()];
        assert!(
            validate_temp_store_compile_options(&options).is_err(),
            "{rejected_option} must not satisfy the exact TEMP_STORE=3 contract"
        );
    }

    assert!(validate_temp_store_compile_options(&[]).is_err());
}

#[test]
fn rt13_exempts_exact_sqlite_journal_wal_and_shm_companions() {
    let database = Path::new("/var/lib/example/memory.db");

    assert_eq!(
        validate_sqlite_companion_path(database, Path::new("/var/lib/example/memory.db-journal")),
        Ok(SqliteCompanionKind::RollbackJournal)
    );
    assert_eq!(
        validate_sqlite_companion_path(database, Path::new("/var/lib/example/memory.db-wal")),
        Ok(SqliteCompanionKind::Wal)
    );
    assert_eq!(
        validate_sqlite_companion_path(database, Path::new("/var/lib/example/memory.db-shm")),
        Ok(SqliteCompanionKind::SharedMemory)
    );

    let approved = approved_sqlite_companion_paths(database);
    assert_eq!(approved.len(), 3);
    assert!(approved.contains(&PathBuf::from("/var/lib/example/memory.db-journal")));
    assert!(approved.contains(&PathBuf::from("/var/lib/example/memory.db-wal")));
    assert!(approved.contains(&PathBuf::from("/var/lib/example/memory.db-shm")));
}

#[test]
fn rt13_rejects_non_companion_temporary_and_mismatched_sidecar_files() {
    let database = Path::new("/var/lib/example/memory.db");

    for candidate in [
        "/var/lib/example/memory.db.tmp",
        "/var/lib/example/memory.tmp",
        "/var/lib/example/etilqs_12345",
        "/var/lib/example/other.db-wal",
        "/var/lib/example/other.db-shm",
        "/var/lib/example/other.db-journal",
        "/var/lib/example/memory.db-wal.tmp",
    ] {
        assert!(
            validate_sqlite_companion_path(database, Path::new(candidate)).is_err(),
            "{candidate} must not be exempted as a SQLite companion"
        );
    }
}

#[test]
fn rt15_nonce_must_be_issued_before_consumption() {
    let mut nonces = NonceLedger::new();

    assert_eq!(
        nonces.consume("never-issued"),
        Err(RuntimeGateError::NonceUnknown("never-issued".to_owned()))
    );
}

#[test]
fn rt15_nonce_transitions_from_issued_to_consumed_exactly_once() {
    let mut nonces = NonceLedger::new();

    assert_eq!(nonces.issue("nonce-001"), Ok(()));
    assert!(!nonces.is_consumed("nonce-001"));

    assert_eq!(nonces.consume("nonce-001"), Ok(()));
    assert!(nonces.is_consumed("nonce-001"));

    assert_eq!(
        nonces.consume("nonce-001"),
        Err(RuntimeGateError::NonceReplay("nonce-001".to_owned()))
    );
}

#[test]
fn rt15_nonce_cannot_be_reissued_after_consumption() {
    let mut nonces = NonceLedger::new();

    assert_eq!(nonces.issue("nonce-002"), Ok(()));
    assert_eq!(nonces.consume("nonce-002"), Ok(()));
    assert_eq!(
        nonces.issue("nonce-002"),
        Err(RuntimeGateError::NonceReplay("nonce-002".to_owned()))
    );
}

#[test]
fn rt15_same_idempotency_key_and_same_sc_context_returns_same_receipt() {
    let mut ledger = IdempotencyLedger::new();
    let context = ScTransactionContext::new("sc-tx-100", "sha256:abc123", "memory.write");

    let first = ledger
        .record_or_get(
            "idem-100",
            context.clone(),
            r#"{"status":"committed","sequence":7}"#,
        )
        .expect("first idempotency record should succeed");

    let second = ledger
        .record_or_get(
            "idem-100",
            context.clone(),
            r#"{"status":"different-payload-must-not-replace-original"}"#,
        )
        .expect("same key and same S_C context should return existing receipt");

    assert_eq!(first, second);
    assert_eq!(
        second.receipt_payload,
        r#"{"status":"committed","sequence":7}"#
    );

    let queried = ledger
        .get("idem-100", &context)
        .expect("same-context receipt lookup should succeed");

    assert_eq!(queried, first);
}

#[test]
fn rt15_rejects_idempotency_key_reuse_for_a_different_sc_context() {
    let mut ledger = IdempotencyLedger::new();

    let original_context = ScTransactionContext::new("sc-tx-200", "sha256:first", "memory.write");
    let conflicting_context =
        ScTransactionContext::new("sc-tx-201", "sha256:second", "memory.delete");

    ledger
        .record_or_get("idem-shared", original_context, r#"{"status":"committed"}"#)
        .expect("initial receipt should be recorded");

    assert_eq!(
        ledger.record_or_get(
            "idem-shared",
            conflicting_context,
            r#"{"status":"conflicting"}"#,
        ),
        Err(RuntimeGateError::IdempotencyContextConflict(
            "idem-shared".to_owned()
        ))
    );
}

#[test]
fn rt15_new_nonce_can_query_an_existing_business_receipt() {
    let mut nonces = NonceLedger::new();
    let mut business_ledger = IdempotencyLedger::new();

    let context = ScTransactionContext::new("sc-tx-300", "sha256:stable", "memory.commit");

    let original_receipt = business_ledger
        .record_or_get(
            "idem-300",
            context.clone(),
            r#"{"status":"committed","commit_id":"c-300"}"#,
        )
        .expect("initial business operation should be recorded");

    nonces
        .issue("transport-nonce-a")
        .expect("first transport nonce should be issued");
    nonces
        .consume("transport-nonce-a")
        .expect("first transport nonce should be consumed");

    nonces
        .issue("transport-nonce-b")
        .expect("a fresh transport nonce should be issued");
    nonces
        .consume("transport-nonce-b")
        .expect("fresh transport nonce should be consumable");

    let queried_receipt = business_ledger
        .get("idem-300", &context)
        .expect("fresh nonce may query the existing business receipt");

    assert_eq!(queried_receipt, original_receipt);
    assert!(nonces.is_consumed("transport-nonce-a"));
    assert!(nonces.is_consumed("transport-nonce-b"));

    assert_eq!(
        nonces.consume("transport-nonce-a"),
        Err(RuntimeGateError::NonceReplay(
            "transport-nonce-a".to_owned()
        ))
    );
}

#[test]
fn rt15_missing_business_receipt_fails_closed() {
    let ledger = IdempotencyLedger::new();
    let context = ScTransactionContext::new("sc-tx-missing", "sha256:missing", "memory.read");

    assert_eq!(
        ledger.get("unknown-key", &context),
        Err(RuntimeGateError::IdempotencyReceiptMissing(
            "unknown-key".to_owned()
        ))
    );
}

#[test]
fn rt17_parent_directories_require_read_write_and_delete_sharing() {
    let path = Path::new("/var/lib/example");

    assert_eq!(
        validate_parent_directory_share_mode(
            path,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
        ),
        Ok(())
    );

    assert_eq!(
        validate_parent_directory_share_mode(path, required_directory_share_mask()),
        Ok(())
    );
}

#[test]
fn rt17_parent_directories_reject_each_missing_required_share_bit() {
    let path = Path::new("/var/lib/example");
    let required = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

    for missing_bit in [FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_SHARE_DELETE] {
        let actual = required & !missing_bit;

        assert_eq!(
            validate_parent_directory_share_mode(path, actual),
            Err(RuntimeGateError::DirectoryShareModeInsufficient {
                path: path.to_path_buf(),
                actual,
                required,
            })
        );
    }
}

#[test]
fn rt17_parent_directory_chain_checks_every_level() {
    let chain = vec![
        (
            PathBuf::from("/"),
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        ),
        (
            PathBuf::from("/var"),
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        ),
        (
            PathBuf::from("/var/lib"),
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        ),
    ];

    assert_eq!(validate_parent_directory_chain(chain), Ok(()));

    let invalid_chain = vec![
        (
            PathBuf::from("/"),
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        ),
        (PathBuf::from("/var"), FILE_SHARE_READ | FILE_SHARE_WRITE),
    ];

    assert!(matches!(
        validate_parent_directory_chain(invalid_chain),
        Err(RuntimeGateError::DirectoryShareModeInsufficient { .. })
    ));
}

#[test]
fn rt17_snapshot_accepts_exact_read_sharing_only() {
    let snapshot = Path::new("/var/lib/example/snapshot.db");

    assert_eq!(
        validate_snapshot_share_mode(snapshot, FILE_SHARE_READ),
        Ok(())
    );
}

#[test]
fn rt17_snapshot_rejects_write_delete_empty_and_extra_sharing() {
    let snapshot = Path::new("/var/lib/example/snapshot.db");

    for invalid_mode in [
        0,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        FILE_SHARE_READ | FILE_SHARE_DELETE,
        FILE_SHARE_WRITE,
        FILE_SHARE_DELETE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_SHARE_READ | 0x0000_0008,
    ] {
        assert_eq!(
            validate_snapshot_share_mode(snapshot, invalid_mode),
            Err(RuntimeGateError::SnapshotShareModeInvalid {
                path: snapshot.to_path_buf(),
                actual: invalid_mode,
                expected: FILE_SHARE_READ,
            })
        );
    }
}

#[test]
fn rt17_combined_snapshot_boundary_checks_directories_and_snapshot() {
    let directories = vec![
        (
            PathBuf::from("/var"),
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        ),
        (
            PathBuf::from("/var/lib"),
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        ),
    ];
    let snapshot = Path::new("/var/lib/example/snapshot.db");

    assert_eq!(
        validate_snapshot_open_boundary(directories, snapshot, FILE_SHARE_READ),
        Ok(())
    );

    let invalid_directories = vec![(
        PathBuf::from("/var/lib"),
        FILE_SHARE_READ | FILE_SHARE_WRITE,
    )];

    assert!(matches!(
        validate_snapshot_open_boundary(invalid_directories, snapshot, FILE_SHARE_READ),
        Err(RuntimeGateError::DirectoryShareModeInsufficient { .. })
    ));

    let valid_directories = vec![(
        PathBuf::from("/var/lib"),
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
    )];

    assert!(matches!(
        validate_snapshot_open_boundary(
            valid_directories,
            snapshot,
            FILE_SHARE_READ | FILE_SHARE_WRITE
        ),
        Err(RuntimeGateError::SnapshotShareModeInvalid { .. })
    ));
}
