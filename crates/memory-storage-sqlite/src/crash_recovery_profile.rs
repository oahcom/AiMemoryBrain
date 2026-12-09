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

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryReport {
    pub committed_sequences: Vec<u64>,
    pub recovered_sequences: Vec<u64>,
    pub lost_committed_sequences: Vec<u64>,
    pub reconciliation_steps: u64,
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

        // One deterministic validation action for each expected committed sequence.
        let reconciliation_steps = expected_sorted.len() as u64;

        let profile_satisfied = lost_committed_sequences.len() as u64
            <= profile.max_lost_committed_sequences
            && reconciliation_steps <= profile.max_reconciliation_steps;

        Ok(RecoveryReport {
            committed_sequences,
            recovered_sequences,
            lost_committed_sequences,
            reconciliation_steps,
            profile_satisfied,
        })
    }
}
