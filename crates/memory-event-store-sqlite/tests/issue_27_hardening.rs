use memory_domain::{CanonicalFenceTargetKind, OpaqueId, ScopeKind, ScopeRef};
use memory_event_store::admission::{AdmissionLedgerPort, AdmissionPortError};
use memory_event_store::publication_fence::{FenceLookupError, PublicationFencePort};
use memory_event_store::{EventClassification, EventEnvelope, EventStore, EventStoreError};
use memory_event_store_sqlite::authoritative_fence::{
    AuthoritativeFenceError, AuthoritativeFenceProjection, AuthoritativeForgetFence,
    AuthoritativeTargetFenceProjection, HmacSha256FenceVerifier, SignedAuthorityRestoreGate,
    SignedFenceProjection, SignedTargetFenceProjection, D_AUTHORITY_ISSUER,
};
use memory_event_store_sqlite::{
    OutboxState, PayloadEventStoreExt, SqliteAdmissionLedger, SqliteEventStore,
};
use memory_storage_sqlite::{AntiRollbackAnchor, SqliteMemoryStorage};
use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "amb-issue27-{label}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn sha256_prefixed(bytes: &[u8]) -> String {
    let hash = Sha256::digest(bytes);
    let mut out = String::with_capacity(71);
    out.push_str("sha256:");
    for b in hash {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn scope(name: &str) -> ScopeRef {
    ScopeRef {
        scope_id: OpaqueId::new(name).unwrap(),
        scope_kind: ScopeKind::User,
        namespace_key: format!("user:{name}"),
    }
}

fn make_envelope(key: &str, payload: &[u8]) -> EventEnvelope {
    EventEnvelope {
        event_kind: "observation".into(),
        source_type: "test".into(),
        source_id: OpaqueId::new("source-1").unwrap(),
        producer_actor_ref: OpaqueId::new("actor-1").unwrap(),
        scope_refs: vec![scope("s1")],
        event_time: None,
        payload_ref: "payload://source-1".into(),
        payload_digest: sha256_prefixed(payload),
        classification: EventClassification::Observed,
        idempotency_key: key.into(),
        retention_class: "default".into(),
        correlation_id: OpaqueId::new("corr-1").unwrap(),
    }
}

#[test]
fn rejects_control_chars_bidi_unicode_tags_and_oversized_identifiers() {
    let mut store = SqliteEventStore::in_memory().unwrap();
    let s = scope("s1");

    for bad in [
        "bad\x00key",
        "bad\u{202E}bidi",
        "bad\u{2066}isolate",
        "bad\u{E0001}tag",
        "   ",
        &"x".repeat(513),
    ] {
        let mut env = make_envelope("ok-key", b"hello");
        env.event_kind = bad.into();
        assert_eq!(
            store.accept(env, std::slice::from_ref(&s)),
            Err(EventStoreError::InvalidEnvelope)
        );

        let bad_id = if bad.trim().is_empty() {
            "bad\x00"
        } else {
            bad
        };
        if let Ok(source_id) = OpaqueId::new(bad_id) {
            let mut env2 = make_envelope("ok-key-2", b"hello");
            env2.source_id = source_id;
            assert_eq!(
                store.accept_with_payload(env2, b"hello", std::slice::from_ref(&s)),
                Err(EventStoreError::InvalidEnvelope)
            );
        }
    }
}

#[test]
fn idempotency_fingerprint_detects_envelope_mutation_with_same_digest() {
    let mut store = SqliteEventStore::in_memory().unwrap();
    let s = scope("s1");
    let payload = b"same-payload";

    let env1 = make_envelope("idem-1", payload);
    store
        .accept_with_payload(env1.clone(), payload, std::slice::from_ref(&s))
        .unwrap();

    // Mutate event_kind while keeping producer_actor_ref, idempotency_key, and payload_digest identical.
    let mut mutated_kind = env1.clone();
    mutated_kind.event_kind = "mutated_kind".into();
    assert_eq!(
        store.accept_with_payload(mutated_kind, payload, std::slice::from_ref(&s)),
        Err(EventStoreError::IdempotencyConflict)
    );

    // Mutate classification while keeping digest identical.
    let mut mutated_class = env1;
    mutated_class.classification = EventClassification::Outcome;
    assert_eq!(
        store.accept_with_payload(mutated_class, payload, std::slice::from_ref(&s)),
        Err(EventStoreError::IdempotencyConflict)
    );
}

#[test]
fn missing_payload_custody_fails_closed_on_replay_without_backfill() {
    let dir = temp_dir("no-backfill");
    let db_path = dir.join("events.sqlite");
    let s = scope("s1");
    let payload = b"custody-bytes";
    let env = make_envelope("idem-custody", payload);

    {
        let mut store = SqliteEventStore::open(&db_path).unwrap();
        store
            .accept_with_payload(env.clone(), payload, std::slice::from_ref(&s))
            .unwrap();
    }

    // Delete payload custody directly from SQLite.
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute("DELETE FROM event_payloads", []).unwrap();
    }

    let mut store = SqliteEventStore::open(&db_path).unwrap();
    assert_eq!(
        store.accept_with_payload(env, payload, &[s]),
        Err(EventStoreError::PayloadIntegrityMismatch)
    );

    let conn = Connection::open(&db_path).unwrap();
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM event_payloads", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0, "missing payload must not be backfilled on replay");
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn versioned_migrations_upgrade_legacy_v0_and_reject_future_version() {
    let dir = temp_dir("migrations");
    let legacy_path = dir.join("legacy.sqlite");
    let s = scope("s1");
    let payload = b"legacy-payload";
    let env = make_envelope("legacy-1", payload);

    // Create a pre-versioned (user_version = 0) schema with 1 event.
    {
        let conn = Connection::open(&legacy_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE accepted_events (
                event_row INTEGER PRIMARY KEY AUTOINCREMENT,
                producer_actor_ref TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                payload_digest TEXT NOT NULL,
                scope_json TEXT NOT NULL,
                envelope_json TEXT NOT NULL,
                accepted_at TEXT NOT NULL,
                processing_state_json TEXT NOT NULL,
                UNIQUE(producer_actor_ref, idempotency_key)
            );
            CREATE TABLE event_payloads (
                event_row INTEGER PRIMARY KEY REFERENCES accepted_events(event_row) ON DELETE RESTRICT,
                payload_bytes BLOB NOT NULL,
                verified_digest TEXT NOT NULL
            );
            CREATE TABLE compile_outbox (
                outbox_row INTEGER PRIMARY KEY AUTOINCREMENT,
                event_row INTEGER NOT NULL UNIQUE REFERENCES accepted_events(event_row) ON DELETE RESTRICT,
                intent_kind TEXT NOT NULL CHECK (intent_kind = 'compile'),
                created_at TEXT NOT NULL
            );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO accepted_events
             (producer_actor_ref, idempotency_key, payload_digest, scope_json, envelope_json, accepted_at, processing_state_json)
             VALUES (?1, ?2, ?3, ?4, ?5, '12345', '\"Pending\"')",
            params![
                env.producer_actor_ref.as_str(),
                env.idempotency_key,
                env.payload_digest,
                serde_json::to_string(&env.scope_refs).unwrap(),
                serde_json::to_string(&env).unwrap(),
            ],
        )
        .unwrap();
        let row_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO event_payloads (event_row, payload_bytes, verified_digest) VALUES (?1, ?2, ?3)",
            params![row_id, payload.as_slice(), env.payload_digest],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO compile_outbox (event_row, intent_kind, created_at) VALUES (?1, 'compile', '12345')",
            params![row_id],
        )
        .unwrap();
    }

    // Opening should migrate v0 -> v2 cleanly and preserve the event.
    {
        let store = SqliteEventStore::open(&legacy_path).unwrap();
        let intents = store.pending_compile_intents().unwrap();
        assert_eq!(intents.len(), 1);
        assert_eq!(intents[0].compile_cursor(), 1);
        assert_eq!(intents[0].outbox_state(), OutboxState::Pending);
        assert_eq!(intents[0].receipt().accepted_at, "12345");
        let events = store.read_after(0, 10, &[s]).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].sequence, 1);
    }

    // Bump PRAGMA user_version to a future version and verify fail-closed open().
    {
        let conn = Connection::open(&legacy_path).unwrap();
        conn.execute_batch("PRAGMA user_version = 99;").unwrap();
    }
    assert!(SqliteEventStore::open(&legacy_path).is_err());

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn outbox_restart_recovery_preserves_cursor_and_does_not_reenqueue_terminal_rows() {
    let dir = temp_dir("outbox-recovery");
    let db_path = dir.join("events.sqlite");
    let s = scope("s1");

    {
        let mut store = SqliteEventStore::open(&db_path).unwrap();
        store
            .accept_with_payload(make_envelope("k1", b"p1"), b"p1", std::slice::from_ref(&s))
            .unwrap();
        store
            .accept_with_payload(make_envelope("k2", b"p2"), b"p2", std::slice::from_ref(&s))
            .unwrap();
        store
            .accept_with_payload(make_envelope("k3", b"p3"), b"p3", std::slice::from_ref(&s))
            .unwrap();

        // Claim k1 and mark Completed; claim k2 and mark DeadLetter; claim k3 and leave InFlight.
        let c1 = store.claim_next_compile_intent().unwrap().unwrap();
        assert_eq!(c1.compile_cursor(), 1);
        store.mark_compile_completed(c1.compile_cursor()).unwrap();

        let c2 = store.claim_next_compile_intent().unwrap().unwrap();
        assert_eq!(c2.compile_cursor(), 2);
        store.mark_compile_dead_letter(c2.compile_cursor()).unwrap();

        let c3 = store.claim_next_compile_intent().unwrap().unwrap();
        assert_eq!(c3.compile_cursor(), 3);
        assert_eq!(c3.outbox_state(), OutboxState::InFlight);
    }

    // Reopen store: InFlight (k3) must recover to Pending; Completed (k1) & DeadLetter (k2) stay excluded.
    let mut reopened = SqliteEventStore::open(&db_path).unwrap();
    let intents = reopened.pending_compile_intents().unwrap();
    assert_eq!(intents.len(), 1);
    assert_eq!(intents[0].compile_cursor(), 3);
    assert_eq!(intents[0].outbox_state(), OutboxState::Pending);
    assert_eq!(
        intents[0].receipt().accepted_at,
        reopened
            .status(&intents[0].receipt().event_id, &[s])
            .unwrap()
            .unwrap()
            .accepted_at
    );

    let claimed = reopened.claim_next_compile_intent().unwrap().unwrap();
    assert_eq!(claimed.compile_cursor(), 3);

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn authoritative_fence_enforces_hmac_signatures_and_rejects_symlinks() {
    let dir = temp_dir("signed-fence");
    let fence_path = dir.join("fence.sqlite");
    let verifier = Arc::new(HmacSha256FenceVerifier::new("k1", b"super-secret-key"));
    let fence =
        AuthoritativeForgetFence::open_with_verifier(&fence_path, verifier.clone()).unwrap();

    let ns_proj = AuthoritativeFenceProjection {
        namespace_key: "user:alice".into(),
        issuer: D_AUTHORITY_ISSUER.into(),
        d_fence_generation: 2,
        d_commit_cursor: 10,
        i_permission_epoch: 3,
        reason_digest: sha256_prefixed(b"forget-alice"),
    };

    // Unsigned apply_projection must fail closed when verifier is configured.
    assert!(matches!(
        fence.apply_projection(&ns_proj),
        Err(AuthoritativeFenceError::NonAuthoritativeIssuer(_))
    ));

    // Tampered signature must fail closed.
    let bad_signed = SignedFenceProjection {
        projection: ns_proj.clone(),
        signer_key_id: "k1".into(),
        signature: "0".repeat(64),
    };
    assert!(matches!(
        fence.apply_signed_projection(&bad_signed),
        Err(AuthoritativeFenceError::NonAuthoritativeIssuer(_))
    ));

    // Valid signed namespace & target projections succeed.
    let signed_ns = SignedFenceProjection {
        projection: ns_proj.clone(),
        signer_key_id: verifier.key_id().into(),
        signature: verifier.sign_namespace_fence(&ns_proj),
    };
    fence.apply_signed_projection(&signed_ns).unwrap();

    let target_proj = AuthoritativeTargetFenceProjection {
        target_kind: CanonicalFenceTargetKind::Memory,
        target_id: "mem-1".into(),
        namespace_key: "user:bob".into(),
        issuer: D_AUTHORITY_ISSUER.into(),
        d_fence_generation: 1,
        d_commit_cursor: 5,
        i_permission_epoch: 1,
        reason_digest: sha256_prefixed(b"forget-mem-1"),
    };
    let signed_target = SignedTargetFenceProjection {
        projection: target_proj.clone(),
        signer_key_id: verifier.key_id().into(),
        signature: verifier.sign_target_fence(&target_proj),
    };
    fence
        .apply_signed_target_projection(&signed_target)
        .unwrap();
    fence.verify_stored_projections().unwrap();

    // Create a valid backup & live event store for signed restore.
    let live_path = dir.join("live.sqlite");
    let backup_path = dir.join("backup.sqlite");
    {
        let mut store = SqliteEventStore::open(&live_path).unwrap();
        let s_alice = scope("alice");
        let s_carol = scope("carol");
        store
            .accept_with_payload(
                EventEnvelope {
                    scope_refs: vec![s_alice.clone()],
                    ..make_envelope("a1", b"alice-data")
                },
                b"alice-data",
                &[s_alice],
            )
            .unwrap();
        store
            .accept_with_payload(
                EventEnvelope {
                    scope_refs: vec![s_carol.clone()],
                    ..make_envelope("c1", b"carol-data")
                },
                b"carol-data",
                &[s_carol],
            )
            .unwrap();
    }
    fs::copy(&live_path, &backup_path).unwrap();

    // Symlink backup must be rejected fail-closed.
    #[cfg(unix)]
    {
        let symlink_backup = dir.join("symlink-backup.sqlite");
        std::os::unix::fs::symlink(&backup_path, &symlink_backup).unwrap();
        let signed_gate = SignedAuthorityRestoreGate {
            required_projections: vec![signed_ns.clone()],
            required_targets: vec![signed_target.clone()],
        };
        assert!(matches!(
            fence.restore_backup_with_signed_gate(&symlink_backup, &live_path, &signed_gate),
            Err(AuthoritativeFenceError::Integrity(_))
        ));
    }

    // Valid signed restore purges user:alice and leaves user:carol intact.
    let signed_gate = SignedAuthorityRestoreGate {
        required_projections: vec![signed_ns],
        required_targets: vec![signed_target],
    };
    let purged = fence
        .restore_backup_with_signed_gate(&backup_path, &live_path, &signed_gate)
        .unwrap();
    assert_eq!(purged, 1);

    // Tampering with stored signature in SQLite causes PublicationFencePort to fail closed as Corrupt.
    {
        let conn = Connection::open(&fence_path).unwrap();
        conn.execute(
            "UPDATE authoritative_forget_projections SET signature = 'tampered' WHERE namespace_key = 'user:alice'",
            [],
        )
        .unwrap();
    }
    assert_eq!(
        fence.fence_projection("user:alice"),
        Err(FenceLookupError::Corrupt)
    );

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn admission_ledger_enforces_4_stage_guards() {
    let mut ledger = SqliteAdmissionLedger::in_memory().unwrap();

    let res = ledger.with_immediate_tx(|tx| {
        tx.insert_producer_work("w1", "d1", "{}", "{\"status\":\"pending\"}")?;
        tx.update_meta(2, 5)?;
        // Decreasing fence_generation or protocol_sequence must fail closed.
        assert_eq!(
            tx.update_meta(1, 5),
            Err(AdmissionPortError::TransactionAborted)
        );
        assert_eq!(
            tx.update_meta(2, 4),
            Err(AdmissionPortError::TransactionAborted)
        );

        // Invalid JSON in state_json must fail closed.
        assert_eq!(
            tx.update_producer_work_state("w1", "not-json"),
            Err(AdmissionPortError::TransactionAborted)
        );

        // First receipt write succeeds; overwriting an existing receipt fails closed.
        tx.update_producer_work_receipt("w1", "{\"ok\":true}")?;
        assert_eq!(
            tx.update_producer_work_receipt("w1", "{\"ok\":false}"),
            Err(AdmissionPortError::UniqueConflict)
        );
        Ok::<(), AdmissionPortError>(())
    });
    res.unwrap();
}

#[test]
fn signed_restore_with_anchor_accepts_forward_and_rejects_rollback() {
    let dir = temp_dir("signed-restore-anchor");
    let fence_path = dir.join("fence.sqlite");
    let live_path = dir.join("live.sqlite");
    let backup_path = dir.join("backup.sqlite");

    let verifier = Arc::new(HmacSha256FenceVerifier::new(
        "k-anchor-1",
        b"signed-anchor-restore-secret-key",
    ));
    let fence =
        AuthoritativeForgetFence::open_with_verifier(&fence_path, verifier.clone()).unwrap();

    let ns_proj = AuthoritativeFenceProjection {
        namespace_key: "user:alice".into(),
        issuer: D_AUTHORITY_ISSUER.into(),
        d_fence_generation: 3,
        d_commit_cursor: 10,
        i_permission_epoch: 5,
        reason_digest: "sha256:anchor-restore-test".into(),
    };
    let signed_ns = SignedFenceProjection {
        projection: ns_proj.clone(),
        signer_key_id: verifier.key_id().into(),
        signature: verifier.sign_namespace_fence(&ns_proj),
    };
    fence.apply_signed_projection(&signed_ns).unwrap();

    {
        let _storage = SqliteMemoryStorage::open(&live_path).unwrap();
        let mut store = SqliteEventStore::open(&live_path).unwrap();
        let s_alice = scope("alice");
        let s_bob = scope("bob");
        store
            .accept_with_payload(
                EventEnvelope {
                    scope_refs: vec![s_alice.clone()],
                    ..make_envelope("a1", b"alice-secret")
                },
                b"alice-secret",
                &[s_alice],
            )
            .unwrap();
        store
            .accept_with_payload(
                EventEnvelope {
                    scope_refs: vec![s_bob.clone()],
                    ..make_envelope("b1", b"bob-data")
                },
                b"bob-data",
                &[s_bob],
            )
            .unwrap();
    }
    fs::copy(&live_path, &backup_path).unwrap();

    let signed_gate = SignedAuthorityRestoreGate {
        required_projections: vec![signed_ns.clone()],
        required_targets: vec![],
    };

    // 1. Forward signed restore with anti-rollback anchor succeeds and persists binding.
    let initial_anchor = AntiRollbackAnchor {
        anchor_id: "anchor-prod-1".into(),
        d_fence_generation: 5,
        i_permission_epoch: 7,
        d_commit_cursor: 20,
    };
    let purged = fence
        .restore_backup_with_signed_gate_and_anchor(
            &backup_path,
            &live_path,
            &signed_gate,
            &initial_anchor,
        )
        .unwrap();
    assert_eq!(purged, 1);

    // Verify restore_anchor_binding was persisted inside the restored live DB.
    {
        let conn = Connection::open(&live_path).unwrap();
        let (anchor_id, fence_gen, perm_epoch, commit_cursor): (String, i64, i64, i64) = conn
            .query_row(
                "SELECT anchor_id, d_fence_generation, i_permission_epoch, d_commit_cursor
                 FROM restore_anchor_binding WHERE singleton = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();
        assert_eq!(anchor_id, "anchor-prod-1");
        assert_eq!(fence_gen as u64, 5);
        assert_eq!(perm_epoch as u64, 7);
        assert_eq!(commit_cursor as u64, 20);
    }

    // Snapshot the post-restore DB (which now carries anchor (5, 7, 20)) as next backup.
    let anchored_backup = dir.join("anchored-backup.sqlite");
    fs::copy(&live_path, &anchored_backup).unwrap();

    // 2. Rollback attempt with a regressed anchor (d_commit_cursor 19 < 20) must be rejected.
    let regressed_anchor = AntiRollbackAnchor {
        anchor_id: "anchor-prod-1".into(),
        d_fence_generation: 5,
        i_permission_epoch: 7,
        d_commit_cursor: 19,
    };
    assert!(matches!(
        fence.restore_backup_with_signed_gate_and_anchor(
            &anchored_backup,
            &live_path,
            &signed_gate,
            &regressed_anchor,
        ),
        Err(AuthoritativeFenceError::Integrity(_))
    ));

    // 3. Invalid signature with valid forward anchor must be rejected before restore.
    let mut bad_signed_ns = signed_ns.clone();
    bad_signed_ns.signature = "00".repeat(32);
    let bad_gate = SignedAuthorityRestoreGate {
        required_projections: vec![bad_signed_ns],
        required_targets: vec![],
    };
    let forward_anchor = AntiRollbackAnchor {
        anchor_id: "anchor-prod-1".into(),
        d_fence_generation: 6,
        i_permission_epoch: 8,
        d_commit_cursor: 25,
    };
    assert!(matches!(
        fence.restore_backup_with_signed_gate_and_anchor(
            &anchored_backup,
            &live_path,
            &bad_gate,
            &forward_anchor,
        ),
        Err(AuthoritativeFenceError::NonAuthoritativeIssuer(_))
    ));

    // 4. Valid signed gate + forward monotonic anchor advances binding cleanly.
    let purged_forward = fence
        .restore_backup_with_signed_gate_and_anchor(
            &anchored_backup,
            &live_path,
            &signed_gate,
            &forward_anchor,
        )
        .unwrap();
    assert_eq!(purged_forward, 0);

    {
        let conn = Connection::open(&live_path).unwrap();
        let (fence_gen, perm_epoch, commit_cursor): (i64, i64, i64) = conn
            .query_row(
                "SELECT d_fence_generation, i_permission_epoch, d_commit_cursor
                 FROM restore_anchor_binding WHERE singleton = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(fence_gen as u64, 6);
        assert_eq!(perm_epoch as u64, 8);
        assert_eq!(commit_cursor as u64, 25);
    }

    let _ = fs::remove_dir_all(dir);
}
