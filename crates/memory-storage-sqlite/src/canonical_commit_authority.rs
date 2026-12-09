use memory_storage::StorageError;
use rusqlite::OptionalExtension;

impl super::SqliteMemoryStorage {
    /// Reads the D-owned canonical commit cursor singleton.
    ///
    /// This deliberately does not derive a cursor from commit_log or from
    /// MAX(d_commit_cursor) in authoritative_canonical_fences.
    ///
    /// A persisted zero is returned to the caller as the genesis watermark.
    /// The authority adapter decides whether that means Unknown for its
    /// particular read contract.
    pub fn canonical_commit_cursor(&self) -> Result<u64, StorageError> {
        let cursor = self
            .connection
            .query_row(
                "SELECT max_d_commit_cursor
                 FROM canonical_commit_authority
                 WHERE singleton = 1",
                [],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .map_err(|_| StorageError::TransactionUnavailable)?
            .ok_or(StorageError::InvalidSchema)?;

        if cursor < 0 {
            return Err(StorageError::InvalidSchema);
        }

        u64::try_from(cursor).map_err(|_| StorageError::InvalidSchema)
    }
}
