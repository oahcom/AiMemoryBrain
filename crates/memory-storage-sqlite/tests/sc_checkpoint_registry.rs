#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Disposition {
    Executed,
    Unimplemented,
}

struct Entry {
    id: &'static str,
    disposition: Disposition,
    evidence: &'static [&'static str],
    missing: &'static [&'static str],
}

// SC-01..SC-03 are deliberately outside this registry. The physical
// consistency contract's unsupported closure claim concerns SC-04..SC-18.
const SC_CHECKPOINTS: [Entry; 15] = [
    Entry {
        id: "SC-04",
        disposition: Disposition::Executed,
        evidence: &[
            "sc_04_commit_receipt_is_not_returned_before_durable_flush",
            "sc_04_backend_profile_is_wal_and_full_synchronous",
        ],
        missing: &[],
    },
    Entry {
        id: "SC-05",
        disposition: Disposition::Executed,
        evidence: &["sc_05_checkpoint_truncation_preserves_contiguous_committed_prefix"],
        missing: &[],
    },
    Entry {
        id: "SC-06",
        disposition: Disposition::Unimplemented,
        evidence: &[],
        missing: &[
            "torn-write quarantine API",
            "crash-during-restore-activation API",
            "concurrent Fence validation and publication linearization evidence",
        ],
    },
    Entry {
        id: "SC-07",
        disposition: Disposition::Unimplemented,
        evidence: &[],
        missing: &[
            "CommitReceipt state field",
            "representable ABORTED outcome",
            "representable UNKNOWN outcome",
        ],
    },
    Entry {
        id: "SC-08",
        disposition: Disposition::Executed,
        evidence: &["sc_08_identical_digest_replays_same_receipt_and_changed_digest_conflicts"],
        missing: &[],
    },
    Entry {
        id: "SC-09",
        disposition: Disposition::Executed,
        evidence: &[
            "sc_09_conflicting_cas_writers_serialize_deterministically",
            "sc_09_blocked_immediate_transaction_fails_without_partial_write",
        ],
        missing: &[],
    },
    Entry {
        id: "SC-10",
        disposition: Disposition::Unimplemented,
        evidence: &[],
        missing: &[
            "replica apply-position API",
            "replica current-Fence validation before serving",
            "multi-replica ordering and convergence evidence",
        ],
    },
    Entry {
        id: "SC-11",
        disposition: Disposition::Executed,
        evidence: &["sc_11_storage_persists_d_issued_fence_without_advancing_it"],
        missing: &[],
    },
    Entry {
        id: "SC-12",
        disposition: Disposition::Executed,
        evidence: &[
            "sc_12_stale_fence_blocks_read_and_publication",
            "sc_12_underscoped_fence_is_rejected",
        ],
        missing: &[],
    },
    Entry {
        id: "SC-13",
        disposition: Disposition::Executed,
        evidence: &[
            "sc_13_stale_projection_cannot_roll_back_authority",
            "sc_13_restore_gate_rejects_stale_and_purges_fenced_namespace",
        ],
        missing: &[],
    },
    Entry {
        id: "SC-14",
        disposition: Disposition::Executed,
        evidence: &["sc_14_storage_persists_caller_supplied_identity"],
        missing: &[],
    },
    Entry {
        id: "SC-15",
        disposition: Disposition::Executed,
        evidence: &["sc_15_event_acceptance_is_not_a_storage_commit"],
        missing: &[],
    },
    Entry {
        id: "SC-16",
        disposition: Disposition::Unimplemented,
        evidence: &[],
        missing: &[
            "memory-context Applied state",
            "API preventing storage receipts from promoting G delivery state",
        ],
    },
    Entry {
        id: "SC-17",
        disposition: Disposition::Unimplemented,
        evidence: &[],
        missing: &[
            "GID/COC coordinator",
            "cross-store durable prepare and terminal records",
            "single terminal-decision authority",
        ],
    },
    Entry {
        id: "SC-18",
        disposition: Disposition::Unimplemented,
        evidence: &[],
        missing: &[
            "backup API",
            "replica rollback and failover API",
            "declared and repeatable RPO/RTO profile",
        ],
    },
];

// TAB-G1..G5 are documentation-freeze and accountable-owner sign-off items, undecidable in crates; no panic stubs are retained here, as TAB_GATES owns their disposition.
const TAB_GATES: [Entry; 5] = [
    Entry {
        id: "TAB-G1",
        disposition: Disposition::Unimplemented,
        evidence: &[],
        missing: &["documentation freeze and accountable-owner acceptance of domain boundaries, terminology, ownership, and invariants"],
    },
    Entry {
        id: "TAB-G2",
        disposition: Disposition::Unimplemented,
        evidence: &[],
        missing: &["documentation freeze and accountable-owner acceptance of canonical ownership, identity, lifecycle, consistency, retention, and deletion semantics"],
    },
    Entry {
        id: "TAB-G3",
        disposition: Disposition::Unimplemented,
        evidence: &[],
        missing: &["documentation freeze and accountable-owner acceptance of interfaces, schemas, versioning, error semantics, idempotency, and compatibility obligations"],
    },
    Entry {
        id: "TAB-G4",
        disposition: Disposition::Unimplemented,
        evidence: &[],
        missing: &["documentation freeze and accountable-owner acceptance of authorization, capability boundaries, auditability, privacy, and global Forget obligations"],
    },
    Entry {
        id: "TAB-G5",
        disposition: Disposition::Unimplemented,
        evidence: &[],
        missing: &["automated evidence, operational checks, owner sign-offs, and release criteria satisfying the architecture freeze"],
    },
];

const FTS5_GATE: [Entry; 3] = [
    Entry {
        id: "FTS5-SC-04..18",
        disposition: Disposition::Unimplemented,
        evidence: &[],
        missing: &["SC-06", "SC-07", "SC-10", "SC-16", "SC-17", "SC-18"],
    },
    Entry {
        id: "FTS5-TAB-G1..G5",
        disposition: Disposition::Unimplemented,
        evidence: &[],
        missing: &["TAB-G1", "TAB-G2", "TAB-G3", "TAB-G4", "TAB-G5"],
    },
    Entry {
        id: "FTS5-forget-erasure-consistency",
        disposition: Disposition::Unimplemented,
        evidence: &[],
        missing: &[
            "physical purge of forgotten canonical version rows",
            "physical erasure of forgotten content-bearing FTS5 data",
            "post-rebuild and post-VACUUM physical erasure evidence",
        ],
    },
];

fn all_entries() -> Vec<&'static Entry> {
    SC_CHECKPOINTS
        .iter()
        .chain(TAB_GATES.iter())
        .chain(FTS5_GATE.iter())
        .collect()
}

fn test_sources() -> [&'static str; 6] {
    [
        include_str!("sc_physical_evidence.rs"),
        include_str!("../src/authoritative_fence_tests.rs"),
        include_str!("sc_fts5_erasure.rs"),
        include_str!("../../memory-event-store-sqlite/tests/sc_owner_boundary.rs"),
        include_str!("../../memory-event-store-sqlite/tests/sc_authority_restore_evidence.rs"),
        include_str!("sc_checkpoint_registry.rs"),
    ]
}

fn contains_test_function(source: &str, name: &str) -> bool {
    let needle = format!("fn {name}(");
    source.contains(&needle)
}

fn is_executed(entry: &Entry) -> bool {
    entry.disposition == Disposition::Executed
}

#[test]
fn registry_covers_every_sc_checkpoint_exactly_once() {
    let expected_sc = [
        "SC-04", "SC-05", "SC-06", "SC-07", "SC-08", "SC-09", "SC-10", "SC-11", "SC-12", "SC-13",
        "SC-14", "SC-15", "SC-16", "SC-17", "SC-18",
    ];

    assert_eq!(SC_CHECKPOINTS.len(), expected_sc.len());

    for (entry, expected) in SC_CHECKPOINTS.iter().zip(expected_sc.iter()) {
        assert_eq!(entry.id, *expected);
    }

    let expected_tab = ["TAB-G1", "TAB-G2", "TAB-G3", "TAB-G4", "TAB-G5"];

    for (entry, expected) in TAB_GATES.iter().zip(expected_tab.iter()) {
        assert_eq!(entry.id, *expected);
        assert_eq!(entry.disposition, Disposition::Unimplemented);
    }

    let mut ids = Vec::new();

    for entry in all_entries() {
        assert!(
            !ids.contains(&entry.id),
            "duplicate registry id: {}",
            entry.id
        );
        ids.push(entry.id);
    }

    assert_eq!(ids.len(), 23);
}

#[test]
fn every_executed_entry_names_a_test_that_exists() {
    let sources = test_sources();

    for entry in all_entries() {
        if !is_executed(entry) {
            continue;
        }

        assert!(
            !entry.evidence.is_empty(),
            "{} is EXECUTED but has no evidence",
            entry.id
        );

        for name in entry.evidence {
            assert!(
                sources
                    .iter()
                    .any(|source| contains_test_function(source, name)),
                "{} names missing evidence function {}",
                entry.id,
                name
            );
        }
    }
}

#[test]
fn every_unimplemented_entry_names_the_missing_capability() {
    for entry in all_entries() {
        match entry.disposition {
            Disposition::Executed => {
                assert!(
                    entry.missing.is_empty(),
                    "{} is EXECUTED but has missing capabilities",
                    entry.id
                );
                assert!(
                    !entry.evidence.is_empty(),
                    "{} is EXECUTED without counted evidence",
                    entry.id
                );
            }
            Disposition::Unimplemented => {
                assert!(
                    !entry.missing.is_empty(),
                    "{} is UNIMPLEMENTED without a missing capability",
                    entry.id
                );
                assert!(
                    entry.evidence.is_empty(),
                    "{} incorrectly counts evidence as passed",
                    entry.id
                );
            }
        }
    }
}

#[test]
fn fts5_promotion_gate_is_not_ready_and_lists_every_blocker() {
    let sc_ready = SC_CHECKPOINTS.iter().all(is_executed);
    let tab_ready = TAB_GATES.iter().all(is_executed);
    let erasure_ready = FTS5_GATE[2].disposition == Disposition::Executed;

    let ready = sc_ready && tab_ready && erasure_ready;

    assert!(!ready, "FTS5 must not be promoted today");

    let blockers: Vec<&str> = SC_CHECKPOINTS
        .iter()
        .chain(TAB_GATES.iter())
        .chain(FTS5_GATE.iter())
        .filter(|entry| !is_executed(entry))
        .map(|entry| entry.id)
        .collect();

    let expected: Vec<&str> = vec![
        "SC-06",
        "SC-07",
        "SC-10",
        "SC-16",
        "SC-17",
        "SC-18",
        "TAB-G1",
        "TAB-G2",
        "TAB-G3",
        "TAB-G4",
        "TAB-G5",
        "FTS5-SC-04..18",
        "FTS5-TAB-G1..G5",
        "FTS5-forget-erasure-consistency",
    ];

    assert_eq!(blockers, expected);

    println!("FTS5 promotion_ready = {ready}");
    println!("FTS5 blockers:");
    for blocker in blockers {
        println!("  {blocker}");
    }
}

#[test]
fn no_unimplemented_checkpoint_is_counted_as_evidence() {
    for entry in all_entries() {
        if entry.disposition != Disposition::Unimplemented {
            continue;
        }

        for executed in all_entries()
            .into_iter()
            .filter(|candidate| is_executed(candidate))
        {
            assert!(
                !executed.evidence.contains(&entry.id),
                "{} is UNIMPLEMENTED but appears in {} evidence",
                entry.id,
                executed.id
            );
        }
    }

    // A partial diagnostic test is not a counted closure result.
    assert!(!SC_CHECKPOINTS
        .iter()
        .find(|entry| entry.id == "SC-06")
        .expect("SC-06 registered")
        .evidence
        .contains(&"sc_06_corrupt_version_payload_fails_closed"));

    assert!(!SC_CHECKPOINTS
        .iter()
        .find(|entry| entry.id == "SC-10")
        .expect("SC-10 registered")
        .evidence
        .contains(&"sc_10_read_your_writes_and_prepared_visibility"));

    assert!(!FTS5_GATE[2]
        .evidence
        .contains(&"fts5_forget_erasure_is_logical_only_not_physical"));
}
