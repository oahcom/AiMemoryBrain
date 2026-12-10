use memory_storage::StorageError;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryProfile {
    pub max_lost_committed_sequences: u64,
    pub max_reconciliation_steps: u64,
}

impl RecoveryProfile {
    pub const fn strict_local() -> Self {
        Self {
            max_lost_committed_sequences: 0,
            max_reconciliation_steps: 8,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreparedRecoveryOutcome {
    Committed,
    Aborted,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryReport {
    pub committed_sequences: Vec<u64>,
    pub recovered_sequences: Vec<u64>,
    pub lost_committed_sequences: Vec<u64>,
    pub reconciliation_steps: u64,
    pub integrity_ok: bool,
    pub has_commit_log_gap: bool,
    pub unresolved_prepared_count: u64,
    pub prepared_outcomes: Vec<(String, PreparedRecoveryOutcome)>,
    pub profile_satisfied: bool,
}

impl super::SqliteMemoryStorage {
    pub fn reconcile_recovery(
        &mut self,
        expected: &[u64],
        profile: RecoveryProfile,
    ) -> Result<RecoveryReport, StorageError> {
        if expected
            .iter()
            .any(|sequence| *sequence == 0 || *sequence > i64::MAX as u64)
        {
            return Err(StorageError::InvalidSchema);
        }

        let quick_check: String = self
            .connection
            .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))
            .map_err(|_| StorageError::TransactionUnavailable)?;
        let integrity_ok = quick_check.eq_ignore_ascii_case("ok");

        let mut expected_sorted = expected.to_vec();
        expected_sorted.sort_unstable();
        expected_sorted.dedup();

        let mut statement = self
            .connection
            .prepare("SELECT commit_sequence FROM commit_log ORDER BY commit_sequence ASC")
            .map_err(|_| StorageError::TransactionUnavailable)?;

        let rows = statement
            .query_map([], |row| row.get::<_, i64>(0))
            .map_err(|_| StorageError::TransactionUnavailable)?;

        let mut committed_sequences = Vec::new();
        for row in rows {
            let value = row.map_err(|_| StorageError::TransactionUnavailable)?;
            if value <= 0 {
                return Err(StorageError::InvalidSchema);
            }
            committed_sequences.push(value as u64);
        }

        // Detect non-contiguous holes in commit_log (strictly 1..=N).
        let has_commit_log_gap = committed_sequences
            .iter()
            .enumerate()
            .any(|(idx, seq)| *seq != (idx as u64) + 1);

        // Classify publication_preparations into 3-state recovery outcomes:
        // Published -> Committed, Suppressed -> Aborted, PreparedHidden -> Unknown.
        let mut prep_stmt = self
            .connection
            .prepare(
                "SELECT publication_id, state
                 FROM publication_preparations
                 ORDER BY publication_id ASC",
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;
        let prep_rows = prep_stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|_| StorageError::TransactionUnavailable)?;
        let mut prepared_outcomes = Vec::new();
        let mut unresolved_prepared_count = 0u64;
        for row in prep_rows {
            let (pub_id, state) = row.map_err(|_| StorageError::TransactionUnavailable)?;
            let outcome = match state.as_str() {
                "Published" => PreparedRecoveryOutcome::Committed,
                "Suppressed" => PreparedRecoveryOutcome::Aborted,
                "PreparedHidden" => {
                    unresolved_prepared_count += 1;
                    PreparedRecoveryOutcome::Unknown
                }
                _ => return Err(StorageError::InvalidSchema),
            };
            prepared_outcomes.push((pub_id, outcome));
        }

        let recovered_sequences: Vec<u64> = expected_sorted
            .iter()
            .copied()
            .filter(|sequence| committed_sequences.binary_search(sequence).is_ok())
            .collect();

        let lost_committed_sequences: Vec<u64> = expected_sorted
            .iter()
            .copied()
            .filter(|sequence| committed_sequences.binary_search(sequence).is_err())
            .collect();

        // Count only reconciliation anomalies (lost sequences, unresolved
        // prepared publications, or commit_log continuity gap) rather than
        // total committed history size.
        let reconciliation_steps = (lost_committed_sequences.len() as u64)
            .saturating_add(unresolved_prepared_count)
            .saturating_add(u64::from(has_commit_log_gap));

        let profile_satisfied = integrity_ok
            && !has_commit_log_gap
            && unresolved_prepared_count == 0
            && (lost_committed_sequences.len() as u64) <= profile.max_lost_committed_sequences
            && reconciliation_steps <= profile.max_reconciliation_steps;

        Ok(RecoveryReport {
            committed_sequences,
            recovered_sequences,
            lost_committed_sequences,
            reconciliation_steps,
            integrity_ok,
            has_commit_log_gap,
            unresolved_prepared_count,
            prepared_outcomes,
            profile_satisfied,
        })
    }
}
