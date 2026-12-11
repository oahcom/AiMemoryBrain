use super::anchor_crypto::{constant_time_eq, hex_decode, hex_encode, hmac_sha256};
use memory_storage::StorageError;
use rusqlite::{backup::Backup, Connection, OptionalExtension};
use std::fs::{self, File, OpenOptions};
use std::io::{copy, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static STAGING_COUNTER: AtomicU64 = AtomicU64::new(0);
static ANCHOR_COUNTER: AtomicU64 = AtomicU64::new(0);

const ANCHOR_ENVELOPE_VERSION: u32 = 1;

fn release_exclusive_lock(connection: &Connection) -> Result<(), StorageError> {
    connection
        .execute_batch("PRAGMA locking_mode = NORMAL;")
        .map_err(|_| StorageError::TransactionUnavailable)?;

    connection
        .query_row("SELECT 1 FROM sqlite_master LIMIT 1", [], |row| {
            row.get::<_, i64>(0)
        })
        .optional()
        .map_err(|_| StorageError::TransactionUnavailable)?;

    Ok(())
}

fn remove_staging_files(path: &Path) -> Result<(), StorageError> {
    let mut failed = false;

    for suffix in ["", "-wal", "-shm", "-journal"] {
        let mut file_path = path.as_os_str().to_os_string();
        file_path.push(suffix);

        match fs::remove_file(PathBuf::from(file_path)) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => failed = true,
        }
    }

    if failed {
        Err(StorageError::TransactionUnavailable)
    } else {
        Ok(())
    }
}

fn validate_anchor(anchor: &AntiRollbackAnchor) -> Result<(), StorageError> {
    if anchor.anchor_id.trim().is_empty()
        || [
            anchor.d_fence_generation,
            anchor.i_permission_epoch,
            anchor.d_commit_cursor,
        ]
        .iter()
        .any(|value| *value == 0 || *value > i64::MAX as u64)
    {
        return Err(StorageError::InvalidSchema);
    }

    Ok(())
}

/// HMAC key for authenticated external restore anchors.
///
/// The key bytes are intentionally private and the type does not implement
/// Debug, avoiding accidental disclosure through diagnostic formatting.
pub struct AnchorAuthKey {
    bytes: [u8; 32],
}

impl AnchorAuthKey {
    pub fn new(bytes: [u8; 32]) -> Result<Self, StorageError> {
        if bytes.iter().all(|byte| *byte == 0) {
            return Err(StorageError::InvalidSchema);
        }

        Ok(Self { bytes })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct AntiRollbackAnchor {
    pub anchor_id: String,
    pub d_fence_generation: u64,
    pub i_permission_epoch: u64,
    pub d_commit_cursor: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AnchorBinding {
    pub anchor_id: String,
    pub d_fence_generation: u64,
    pub i_permission_epoch: u64,
    pub d_commit_cursor: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RestoreOutcome {
    Activated,
}

/// Independent monotonic state source for anti-rollback restore anchors.
///
/// Implementations must authenticate anchor integrity on `read_anchor` and
/// enforce monotonic non-decreasing `(d_fence_generation, i_permission_epoch,
/// d_commit_cursor)` progression for a stable `anchor_id` on `advance_anchor`.
pub trait MonotonicAnchorSource {
    fn read_anchor(&self) -> Result<AntiRollbackAnchor, StorageError>;
    fn advance_anchor(&self, anchor: &AntiRollbackAnchor) -> Result<(), StorageError>;
}

/// File-backed `MonotonicAnchorSource` authenticated with HMAC-SHA256
/// (`AnchorAuthKey`).
pub struct AuthenticatedFileAnchorSource<'a> {
    path: PathBuf,
    key: &'a AnchorAuthKey,
}

impl<'a> AuthenticatedFileAnchorSource<'a> {
    pub fn new(path: impl AsRef<Path>, key: &'a AnchorAuthKey) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            key,
        }
    }
}

impl MonotonicAnchorSource for AuthenticatedFileAnchorSource<'_> {
    fn read_anchor(&self) -> Result<AntiRollbackAnchor, StorageError> {
        super::SqliteMemoryStorage::read_authenticated_anti_rollback_anchor(&self.path, self.key)
    }

    fn advance_anchor(&self, anchor: &AntiRollbackAnchor) -> Result<(), StorageError> {
        super::SqliteMemoryStorage::write_authenticated_anti_rollback_anchor(
            &self.path, anchor, self.key,
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
struct AuthenticatedAnchorEnvelope {
    version: u32,
    anchor: AntiRollbackAnchor,
    mac: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BackupPurgeReceipt {
    pub original_file_size: u64,
    pub overwritten_bytes: u64,
    pub primary_file_removed: bool,
    pub wal_removed: bool,
    pub shm_removed: bool,
    pub journal_removed: bool,
}

/// Length-prefix every field to prevent ambiguous concatenation.
fn authenticated_payload(
    version: u32,
    anchor: &AntiRollbackAnchor,
) -> Result<Vec<u8>, StorageError> {
    let mut output = Vec::with_capacity(128);

    fn append_field(output: &mut Vec<u8>, field: &[u8]) -> Result<(), StorageError> {
        let length = u64::try_from(field.len()).map_err(|_| StorageError::InvalidSchema)?;
        output.extend_from_slice(&length.to_be_bytes());
        output.extend_from_slice(field);
        Ok(())
    }

    append_field(&mut output, b"memory-storage-sqlite/anti-rollback-anchor")?;
    append_field(&mut output, &version.to_be_bytes())?;
    append_field(&mut output, anchor.anchor_id.as_bytes())?;
    append_field(&mut output, &anchor.d_fence_generation.to_be_bytes())?;
    append_field(&mut output, &anchor.i_permission_epoch.to_be_bytes())?;
    append_field(&mut output, &anchor.d_commit_cursor.to_be_bytes())?;

    Ok(output)
}

fn envelope_for(
    anchor: &AntiRollbackAnchor,
    key: &AnchorAuthKey,
) -> Result<AuthenticatedAnchorEnvelope, StorageError> {
    validate_anchor(anchor)?;

    let payload = authenticated_payload(ANCHOR_ENVELOPE_VERSION, anchor)?;
    let mac = hmac_sha256(&key.bytes, &payload);

    Ok(AuthenticatedAnchorEnvelope {
        version: ANCHOR_ENVELOPE_VERSION,
        anchor: anchor.clone(),
        mac: hex_encode(&mac),
    })
}

fn lock_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

struct AnchorFileLock {
    path: PathBuf,
}

impl AnchorFileLock {
    fn acquire(path: &Path) -> Result<Self, StorageError> {
        let lock = lock_path(path);
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock)
            .map_err(|_| StorageError::TransactionUnavailable)?;

        Ok(Self { path: lock })
    }
}

impl Drop for AnchorFileLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn sync_parent_directory(path: &Path) -> Result<(), StorageError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    #[cfg(unix)]
    {
        let directory = File::open(parent).map_err(|_| StorageError::TransactionUnavailable)?;
        directory
            .sync_all()
            .map_err(|_| StorageError::TransactionUnavailable)?;
    }

    #[cfg(not(unix))]
    {
        // Preserve the previous best-effort behavior on non-Unix platforms.
        if let Ok(directory) = File::open(parent) {
            let _ = directory.sync_all();
        }
    }

    Ok(())
}

fn write_anchor_atomically(path: &Path, bytes: &[u8]) -> Result<(), StorageError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .ok_or(StorageError::InvalidSchema)?
        .to_string_lossy();

    let counter = ANCHOR_COUNTER.fetch_add(1, Ordering::SeqCst);
    let temporary = parent.join(format!(".{file_name}.tmp-{}-{counter}", std::process::id()));

    let result = (|| -> Result<(), StorageError> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
            .map_err(|_| StorageError::TransactionUnavailable)?;

        file.write_all(bytes)
            .map_err(|_| StorageError::TransactionUnavailable)?;
        file.sync_all()
            .map_err(|_| StorageError::TransactionUnavailable)?;
        drop(file);

        fs::rename(&temporary, path).map_err(|_| StorageError::TransactionUnavailable)?;

        sync_parent_directory(path)?;
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }

    result
}

fn anchor_exists(path: &Path) -> Result<bool, StorageError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(StorageError::TransactionUnavailable),
    }
}

impl super::SqliteMemoryStorage {
    /// Legacy unauthenticated API: disabled fail-closed.
    pub fn write_anti_rollback_anchor(
        _path: impl AsRef<Path>,
        _anchor: &AntiRollbackAnchor,
    ) -> Result<(), StorageError> {
        Err(StorageError::PermissionDenied)
    }

    /// Legacy unauthenticated API: disabled fail-closed.
    pub fn read_anti_rollback_anchor(
        _path: impl AsRef<Path>,
    ) -> Result<AntiRollbackAnchor, StorageError> {
        Err(StorageError::PermissionDenied)
    }

    pub fn write_authenticated_anti_rollback_anchor(
        path: impl AsRef<Path>,
        anchor: &AntiRollbackAnchor,
        key: &AnchorAuthKey,
    ) -> Result<(), StorageError> {
        let path = path.as_ref();
        validate_anchor(anchor)?;

        let _lock = AnchorFileLock::acquire(path)?;

        if anchor_exists(path)? {
            let existing = Self::read_authenticated_anti_rollback_anchor(path, key)?;

            if existing.anchor_id != anchor.anchor_id {
                return Err(StorageError::IdempotencyConflict);
            }

            if anchor.d_fence_generation < existing.d_fence_generation
                || anchor.i_permission_epoch < existing.i_permission_epoch
                || anchor.d_commit_cursor < existing.d_commit_cursor
            {
                return Err(StorageError::StaleVersion);
            }
        }

        let envelope = envelope_for(anchor, key)?;
        let encoded = serde_json::to_vec(&envelope).map_err(|_| StorageError::InvalidSchema)?;

        write_anchor_atomically(path, &encoded)
    }

    pub fn read_authenticated_anti_rollback_anchor(
        path: impl AsRef<Path>,
        key: &AnchorAuthKey,
    ) -> Result<AntiRollbackAnchor, StorageError> {
        let path = path.as_ref();
        let metadata = fs::symlink_metadata(path).map_err(|_| StorageError::PermissionDenied)?;

        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(StorageError::PermissionDenied);
        }

        let bytes = fs::read(path).map_err(|_| StorageError::PermissionDenied)?;
        let envelope: AuthenticatedAnchorEnvelope =
            serde_json::from_slice(&bytes).map_err(|_| StorageError::PermissionDenied)?;

        if envelope.version != ANCHOR_ENVELOPE_VERSION {
            return Err(StorageError::PermissionDenied);
        }

        validate_anchor(&envelope.anchor).map_err(|_| StorageError::PermissionDenied)?;

        let payload = authenticated_payload(envelope.version, &envelope.anchor)
            .map_err(|_| StorageError::PermissionDenied)?;
        let expected = hmac_sha256(&key.bytes, &payload);
        let supplied = hex_decode(&envelope.mac)?;

        if !constant_time_eq(&expected, &supplied) {
            return Err(StorageError::PermissionDenied);
        }

        Ok(envelope.anchor)
    }

    pub fn init_restore_anchor_schema(connection: &Connection) -> Result<(), StorageError> {
        connection
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS restore_anchor_binding (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    anchor_id TEXT NOT NULL,
                    d_fence_generation INTEGER NOT NULL,
                    i_permission_epoch INTEGER NOT NULL,
                    d_commit_cursor INTEGER NOT NULL,
                    bound_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS restore_fence_state (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    state TEXT NOT NULL CHECK(state IN ('SERVING', 'RESTORE_FENCED')),
                    reason TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                INSERT OR IGNORE INTO restore_fence_state(singleton, state, reason, updated_at)
                VALUES (1, 'SERVING', 'initialized', strftime('%Y-%m-%dT%H:%M:%fZ','now'));",
            )
            .map_err(|_| StorageError::TransactionUnavailable)
    }

    /// Enforces `tombstone_retention_ttl_secs > max_backup_retention_ttl_secs`
    /// (both strictly positive) so expired backups can never resurrect
    /// forgotten memories after tombstones expire.
    pub fn validate_tombstone_retention_invariant(
        tombstone_retention_ttl_secs: u64,
        max_backup_retention_ttl_secs: u64,
    ) -> Result<(), StorageError> {
        if tombstone_retention_ttl_secs == 0
            || max_backup_retention_ttl_secs == 0
            || tombstone_retention_ttl_secs <= max_backup_retention_ttl_secs
        {
            return Err(StorageError::InvalidSchema);
        }
        Ok(())
    }

    /// Persists the `RESTORE_FENCED` quarantine state on this database so
    /// serving remains blocked across restarts until verified activation.
    pub fn set_restore_fenced(&mut self, reason: &str) -> Result<(), StorageError> {
        if reason.trim().is_empty() {
            return Err(StorageError::InvalidSchema);
        }
        let tx = self.begin_write()?;
        tx.connection()
            .execute(
                "INSERT INTO restore_fence_state(singleton, state, reason, updated_at)
                 VALUES (1, 'RESTORE_FENCED', ?1, strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                 ON CONFLICT(singleton) DO UPDATE SET
                     state = 'RESTORE_FENCED',
                     reason = excluded.reason,
                     updated_at = excluded.updated_at",
                [reason],
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;
        tx.commit()
    }

    /// Returns `true` when the database is currently quarantined in
    /// `RESTORE_FENCED` state.
    pub fn is_restore_fenced(&self) -> Result<bool, StorageError> {
        let state: Option<String> = self
            .connection
            .query_row(
                "SELECT state FROM restore_fence_state WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| StorageError::TransactionUnavailable)?;
        Ok(matches!(state.as_deref(), Some("RESTORE_FENCED")))
    }

    pub(crate) fn require_not_restore_fenced_conn(
        connection: &Connection,
    ) -> Result<(), StorageError> {
        let state: Option<String> = connection
            .query_row(
                "SELECT state FROM restore_fence_state WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| StorageError::TransactionUnavailable)?;
        if matches!(state.as_deref(), Some("RESTORE_FENCED")) {
            return Err(StorageError::PermissionDenied);
        }
        Ok(())
    }

    pub(crate) fn require_not_restore_fenced(&self) -> Result<(), StorageError> {
        Self::require_not_restore_fenced_conn(&self.connection)
    }

    fn clear_restore_fenced_for_verified_activation(&mut self) -> Result<(), StorageError> {
        let tx = self.begin_write()?;
        tx.connection()
            .execute(
                "INSERT INTO restore_fence_state(singleton, state, reason, updated_at)
                 VALUES (1, 'SERVING', 'verified_restore_activated', strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                 ON CONFLICT(singleton) DO UPDATE SET
                     state = 'SERVING',
                     reason = excluded.reason,
                     updated_at = excluded.updated_at",
                [],
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;
        tx.commit()
    }

    pub fn bind_restore_anchor(
        &mut self,
        anchor: &AntiRollbackAnchor,
    ) -> Result<AnchorBinding, StorageError> {
        validate_anchor(anchor)?;

        self.connection
            .execute_batch("BEGIN IMMEDIATE;")
            .map_err(|_| StorageError::TransactionUnavailable)?;

        let result = (|| -> Result<AnchorBinding, StorageError> {
            let watermarks = self.canonical_authority_watermarks()?;
            if anchor.d_fence_generation < watermarks.max_d_fence_generation
                || anchor.i_permission_epoch < watermarks.max_i_permission_epoch
            {
                return Err(StorageError::StaleVersion);
            }

            let current_commit_cursor = self.canonical_commit_cursor()?;
            if anchor.d_commit_cursor < current_commit_cursor {
                return Err(StorageError::StaleVersion);
            }

            if let Some(existing) = self.restore_anchor_binding()? {
                if existing.anchor_id != anchor.anchor_id {
                    return Err(StorageError::IdempotencyConflict);
                }
                if anchor.d_fence_generation < existing.d_fence_generation
                    || anchor.i_permission_epoch < existing.i_permission_epoch
                    || anchor.d_commit_cursor < existing.d_commit_cursor
                {
                    return Err(StorageError::StaleVersion);
                }
            }

            let binding = AnchorBinding {
                anchor_id: anchor.anchor_id.clone(),
                d_fence_generation: anchor.d_fence_generation,
                i_permission_epoch: anchor.i_permission_epoch,
                d_commit_cursor: anchor.d_commit_cursor,
            };

            self.connection
                .execute(
                    "INSERT INTO restore_anchor_binding
                    (singleton, anchor_id, d_fence_generation,
                     i_permission_epoch, d_commit_cursor, bound_at)
                 VALUES (1, ?1, ?2, ?3, ?4,
                         strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                 ON CONFLICT(singleton) DO UPDATE SET
                    d_fence_generation=excluded.d_fence_generation,
                    i_permission_epoch=excluded.i_permission_epoch,
                    d_commit_cursor=excluded.d_commit_cursor,
                    bound_at=excluded.bound_at",
                    rusqlite::params![
                        binding.anchor_id,
                        binding.d_fence_generation as i64,
                        binding.i_permission_epoch as i64,
                        binding.d_commit_cursor as i64,
                    ],
                )
                .map_err(|_| StorageError::TransactionUnavailable)?;

            Ok(binding)
        })();

        match result {
            Ok(binding) => {
                if self.connection.execute_batch("COMMIT;").is_err() {
                    let _ = self.connection.execute_batch("ROLLBACK;");
                    return Err(StorageError::TransactionUnavailable);
                }
                Ok(binding)
            }
            Err(error) => {
                let _ = self.connection.execute_batch("ROLLBACK;");
                Err(error)
            }
        }
    }

    /// Persists the monotonic `restore_anchor_binding` inside a caller-owned
    /// staging `ActiveWriteTx` before atomic restore activation, taking the
    /// component-wise maximum of `external_anchor` and the staged database's
    /// canonical watermarks and commit cursor.
    pub fn bind_effective_restore_anchor_in_tx(
        tx: &mut crate::uow::ActiveWriteTx<'_>,
        external_anchor: &AntiRollbackAnchor,
    ) -> Result<AnchorBinding, StorageError> {
        validate_anchor(external_anchor)?;
        let conn = tx.connection();
        Self::init_restore_anchor_schema(conn)?;
        Self::init_authoritative_fence_schema(conn)?;

        let watermarks = Self::read_watermarks(conn)?;
        let commit_cursor: i64 = conn
            .query_row(
                "SELECT max_d_commit_cursor FROM canonical_commit_authority WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| StorageError::TransactionUnavailable)?
            .ok_or(StorageError::InvalidSchema)?;
        let commit_cursor =
            u64::try_from(commit_cursor).map_err(|_| StorageError::InvalidSchema)?;

        let effective = AnchorBinding {
            anchor_id: external_anchor.anchor_id.clone(),
            d_fence_generation: external_anchor
                .d_fence_generation
                .max(watermarks.max_d_fence_generation)
                .max(1),
            i_permission_epoch: external_anchor
                .i_permission_epoch
                .max(watermarks.max_i_permission_epoch)
                .max(1),
            d_commit_cursor: external_anchor.d_commit_cursor.max(commit_cursor).max(1),
        };

        if let Some(existing) = Self::read_restore_anchor_binding_conn(conn)? {
            if existing.anchor_id != effective.anchor_id {
                return Err(StorageError::IdempotencyConflict);
            }
            if effective.d_fence_generation < existing.d_fence_generation
                || effective.i_permission_epoch < existing.i_permission_epoch
                || effective.d_commit_cursor < existing.d_commit_cursor
            {
                return Err(StorageError::StaleVersion);
            }
        }

        conn.execute(
            "INSERT INTO restore_anchor_binding
                (singleton, anchor_id, d_fence_generation,
                 i_permission_epoch, d_commit_cursor, bound_at)
             VALUES (1, ?1, ?2, ?3, ?4,
                     strftime('%Y-%m-%dT%H:%M:%fZ','now'))
             ON CONFLICT(singleton) DO UPDATE SET
                d_fence_generation=excluded.d_fence_generation,
                i_permission_epoch=excluded.i_permission_epoch,
                d_commit_cursor=excluded.d_commit_cursor,
                bound_at=excluded.bound_at",
            rusqlite::params![
                effective.anchor_id,
                effective.d_fence_generation as i64,
                effective.i_permission_epoch as i64,
                effective.d_commit_cursor as i64,
            ],
        )
        .map_err(|_| StorageError::TransactionUnavailable)?;

        Ok(effective)
    }

    pub fn restore_anchor_binding(&self) -> Result<Option<AnchorBinding>, StorageError> {
        Self::read_restore_anchor_binding_conn(&self.connection)
    }

    fn read_restore_anchor_binding_conn(
        connection: &Connection,
    ) -> Result<Option<AnchorBinding>, StorageError> {
        let row = connection
            .query_row(
                "SELECT anchor_id, d_fence_generation,
                        i_permission_epoch, d_commit_cursor
                 FROM restore_anchor_binding WHERE singleton=1",
                [],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| StorageError::TransactionUnavailable)?;

        match row {
            Some((anchor_id, d_fence_generation, i_permission_epoch, d_commit_cursor)) => {
                if d_fence_generation <= 0 || i_permission_epoch <= 0 || d_commit_cursor <= 0 {
                    return Err(StorageError::InvalidSchema);
                }
                Ok(Some(AnchorBinding {
                    anchor_id,
                    d_fence_generation: d_fence_generation as u64,
                    i_permission_epoch: i_permission_epoch as u64,
                    d_commit_cursor: d_commit_cursor as u64,
                }))
            }
            None => Ok(None),
        }
    }

    /// Legacy unauthenticated API: disabled fail-closed.
    pub fn validate_restore_candidate(
        _path: impl AsRef<Path>,
        _anchor_path: impl AsRef<Path>,
    ) -> Result<AnchorBinding, StorageError> {
        Err(StorageError::PermissionDenied)
    }

    pub fn validate_restore_candidate_with_key(
        path: impl AsRef<Path>,
        anchor_path: impl AsRef<Path>,
        key: &AnchorAuthKey,
    ) -> Result<AnchorBinding, StorageError> {
        let source = AuthenticatedFileAnchorSource::new(anchor_path, key);
        Self::validate_restore_candidate_with_source(path, &source)
    }

    pub fn validate_restore_candidate_with_source(
        path: impl AsRef<Path>,
        source: &dyn MonotonicAnchorSource,
    ) -> Result<AnchorBinding, StorageError> {
        Self::validate_restore_candidate_details_with_source(path, source)
            .map(|(binding, _)| binding)
    }

    fn validate_restore_candidate_details_with_source(
        path: impl AsRef<Path>,
        source: &dyn MonotonicAnchorSource,
    ) -> Result<(AnchorBinding, (u64, u64, u64)), StorageError> {
        let anchor = source.read_anchor()?;
        validate_anchor(&anchor).map_err(|_| StorageError::PermissionDenied)?;
        let connection =
            Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(|_| StorageError::InvalidSchema)?;

        let integrity: String = connection
            .query_row("PRAGMA integrity_check(1)", [], |row| row.get(0))
            .map_err(|_| StorageError::InvalidSchema)?;
        if !integrity.eq_ignore_ascii_case("ok") {
            return Err(StorageError::InvalidSchema);
        }

        let table_exists: bool = connection
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM sqlite_master
                    WHERE type='table' AND name='restore_anchor_binding'
                )",
                [],
                |row| row.get(0),
            )
            .map_err(|_| StorageError::InvalidSchema)?;

        if !table_exists {
            return Err(StorageError::InvalidSchema);
        }

        let (anchor_id, d_fence_generation, i_permission_epoch, d_commit_cursor): (
            String,
            i64,
            i64,
            i64,
        ) = connection
            .query_row(
                "SELECT anchor_id, d_fence_generation,
                        i_permission_epoch, d_commit_cursor
                 FROM restore_anchor_binding WHERE singleton=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(|_| StorageError::InvalidSchema)?
            .ok_or(StorageError::InvalidSchema)?;

        if d_fence_generation <= 0 || i_permission_epoch <= 0 || d_commit_cursor <= 0 {
            return Err(StorageError::InvalidSchema);
        }

        let binding = AnchorBinding {
            anchor_id,
            d_fence_generation: d_fence_generation as u64,
            i_permission_epoch: i_permission_epoch as u64,
            d_commit_cursor: d_commit_cursor as u64,
        };

        if binding.anchor_id != anchor.anchor_id {
            return Err(StorageError::InvalidSchema);
        }

        let watermarks: (i64, i64) = connection
            .query_row(
                "SELECT max_d_fence_generation, max_i_permission_epoch
                 FROM canonical_authority_watermarks WHERE singleton=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|_| StorageError::InvalidSchema)?
            .ok_or(StorageError::InvalidSchema)?;

        if watermarks.0 < 0
            || watermarks.1 < 0
            || (watermarks.0 as u64) < anchor.d_fence_generation
            || (watermarks.1 as u64) < anchor.i_permission_epoch
        {
            return Err(StorageError::StaleVersion);
        }

        if binding.d_fence_generation < anchor.d_fence_generation
            || binding.i_permission_epoch < anchor.i_permission_epoch
            || binding.d_commit_cursor < anchor.d_commit_cursor
        {
            return Err(StorageError::StaleVersion);
        }

        let cursor: i64 = connection
            .query_row(
                "SELECT max_d_commit_cursor FROM canonical_commit_authority WHERE singleton=1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| StorageError::InvalidSchema)?
            .ok_or(StorageError::InvalidSchema)?;

        if cursor < 0 {
            return Err(StorageError::InvalidSchema);
        }
        if (cursor as u64) < anchor.d_commit_cursor {
            return Err(StorageError::StaleVersion);
        }

        let max_sequence = Self::latest_committed_sequence(&connection)
            .map_err(|_| StorageError::InvalidSchema)?;
        let count: i64 = connection
            .query_row("SELECT COUNT(*) FROM commit_log", [], |row| row.get(0))
            .map_err(|_| StorageError::InvalidSchema)?;

        if max_sequence < 0 || count != max_sequence {
            return Err(StorageError::InvalidSchema);
        }

        let gap: bool = connection
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM commit_log
                    WHERE commit_sequence <= 0
                )",
                [],
                |row| row.get(0),
            )
            .map_err(|_| StorageError::InvalidSchema)?;

        if gap {
            return Err(StorageError::InvalidSchema);
        }

        Ok((
            binding,
            (watermarks.0 as u64, watermarks.1 as u64, cursor as u64),
        ))
    }

    fn validate_live_authority_for_restore(
        &self,
        candidate_binding: &AnchorBinding,
        candidate_watermarks: (u64, u64, u64),
    ) -> Result<(), StorageError> {
        let live_watermarks = self.canonical_authority_watermarks()?;
        let live_commit_cursor = self.canonical_commit_cursor()?;

        if candidate_watermarks.0 < live_watermarks.max_d_fence_generation
            || candidate_watermarks.1 < live_watermarks.max_i_permission_epoch
            || candidate_watermarks.2 < live_commit_cursor
            || candidate_binding.d_fence_generation < live_watermarks.max_d_fence_generation
            || candidate_binding.i_permission_epoch < live_watermarks.max_i_permission_epoch
            || candidate_binding.d_commit_cursor < live_commit_cursor
        {
            return Err(StorageError::StaleVersion);
        }

        let live_binding_table_exists: bool = self
            .connection
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM sqlite_master
                    WHERE type='table' AND name='restore_anchor_binding'
                )",
                [],
                |row| row.get(0),
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;

        let live_binding = if live_binding_table_exists {
            self.restore_anchor_binding()?
        } else {
            None
        };

        if let Some(live_binding) = live_binding {
            if candidate_binding.anchor_id != live_binding.anchor_id {
                return Err(StorageError::IdempotencyConflict);
            }

            if candidate_binding.d_fence_generation < live_binding.d_fence_generation
                || candidate_binding.i_permission_epoch < live_binding.i_permission_epoch
                || candidate_binding.d_commit_cursor < live_binding.d_commit_cursor
            {
                return Err(StorageError::StaleVersion);
            }
        }

        Ok(())
    }

    /// Legacy unauthenticated API: disabled fail-closed.
    pub fn restore_backup_with_gate(
        &mut self,
        _backup: impl AsRef<Path>,
        _anchor_path: impl AsRef<Path>,
    ) -> Result<RestoreOutcome, StorageError> {
        Err(StorageError::PermissionDenied)
    }

    pub fn restore_backup_with_authenticated_gate(
        &mut self,
        backup: impl AsRef<Path>,
        anchor_path: impl AsRef<Path>,
        key: &AnchorAuthKey,
    ) -> Result<RestoreOutcome, StorageError> {
        let source = AuthenticatedFileAnchorSource::new(anchor_path, key);
        self.restore_backup_with_monotonic_source(backup, &source)
    }

    pub fn restore_backup_with_monotonic_source(
        &mut self,
        backup: impl AsRef<Path>,
        anchor_source: &dyn MonotonicAnchorSource,
    ) -> Result<RestoreOutcome, StorageError> {
        let backup = backup.as_ref();

        let parent = backup.parent().unwrap_or_else(|| Path::new("."));
        let file_name = backup
            .file_name()
            .ok_or(StorageError::InvalidSchema)?
            .to_string_lossy();

        let staging_path: PathBuf = parent.join(format!(
            "{}-restore-staging-{}",
            file_name,
            STAGING_COUNTER.fetch_add(1, Ordering::SeqCst)
        ));

        let mut source =
            fs::File::open(backup).map_err(|_| StorageError::TransactionUnavailable)?;
        let mut staging_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staging_path)
            .map_err(|_| StorageError::TransactionUnavailable)?;

        let staging_result = (|| -> Result<(), StorageError> {
            copy(&mut source, &mut staging_file)
                .map_err(|_| StorageError::TransactionUnavailable)?;
            staging_file
                .sync_all()
                .map_err(|_| StorageError::TransactionUnavailable)?;
            Ok(())
        })();

        drop(staging_file);

        if let Err(error) = staging_result {
            let _ = remove_staging_files(&staging_path);
            return Err(error);
        }

        let validation =
            Self::validate_restore_candidate_details_with_source(&staging_path, anchor_source);

        let (candidate_binding, candidate_watermarks) = match validation {
            Ok(details) => details,
            Err(error) => {
                let _ = remove_staging_files(&staging_path);
                return Err(error);
            }
        };

        let staging_connection_result = (|| -> Result<Connection, StorageError> {
            let staging_connection = Connection::open(&staging_path)
                .map_err(|_| StorageError::TransactionUnavailable)?;

            staging_connection
                .busy_timeout(std::time::Duration::from_secs(5))
                .map_err(|_| StorageError::TransactionUnavailable)?;

            super::enable_wal(&staging_connection)
                .map_err(|_| StorageError::TransactionUnavailable)?;

            staging_connection
                .execute_batch(
                    "PRAGMA synchronous = FULL;
                     PRAGMA secure_delete = ON;
                     PRAGMA foreign_keys = ON;
                     PRAGMA busy_timeout = 5000;",
                )
                .map_err(|_| StorageError::TransactionUnavailable)?;

            Ok(staging_connection)
        })();

        let staging_connection = match staging_connection_result {
            Ok(connection) => connection,
            Err(error) => {
                let _ = remove_staging_files(&staging_path);
                return Err(error);
            }
        };

        if self.connection.execute_batch("BEGIN IMMEDIATE;").is_err() {
            drop(staging_connection);
            let _ = remove_staging_files(&staging_path);
            return Err(StorageError::TransactionUnavailable);
        }

        if let Err(error) =
            self.validate_live_authority_for_restore(&candidate_binding, candidate_watermarks)
        {
            let _ = self.connection.execute_batch("ROLLBACK;");
            drop(staging_connection);
            let _ = remove_staging_files(&staging_path);
            return Err(error);
        }

        if self.connection.execute_batch("ROLLBACK;").is_err() {
            drop(staging_connection);
            let _ = remove_staging_files(&staging_path);
            return Err(StorageError::TransactionUnavailable);
        }

        if self
            .connection
            .execute_batch("PRAGMA locking_mode = EXCLUSIVE;")
            .is_err()
        {
            drop(staging_connection);
            let _ = remove_staging_files(&staging_path);
            return Err(StorageError::TransactionUnavailable);
        }

        if self.connection.execute_batch("BEGIN IMMEDIATE;").is_err() {
            let _ = release_exclusive_lock(&self.connection);
            drop(staging_connection);
            let _ = remove_staging_files(&staging_path);
            return Err(StorageError::TransactionUnavailable);
        }

        if let Err(error) =
            self.validate_live_authority_for_restore(&candidate_binding, candidate_watermarks)
        {
            let _ = self.connection.execute_batch("ROLLBACK;");
            let _ = release_exclusive_lock(&self.connection);
            drop(staging_connection);
            let _ = remove_staging_files(&staging_path);
            return Err(error);
        }

        if self.connection.execute_batch("COMMIT;").is_err() {
            let _ = self.connection.execute_batch("ROLLBACK;");
            let _ = release_exclusive_lock(&self.connection);
            drop(staging_connection);
            let _ = remove_staging_files(&staging_path);
            return Err(StorageError::TransactionUnavailable);
        }

        let restore_result = (|| -> Result<(), StorageError> {
            let backup = Backup::new(&staging_connection, &mut self.connection)
                .map_err(|_| StorageError::TransactionUnavailable)?;
            let result = backup
                .run_to_completion(5, std::time::Duration::from_millis(50), None)
                .map_err(|_| StorageError::TransactionUnavailable);
            drop(backup);
            result?;

            self.connection
                .execute_batch(
                    "PRAGMA journal_mode = WAL;
                     PRAGMA synchronous = FULL;
                     PRAGMA foreign_keys = ON;
                     PRAGMA busy_timeout = 5000;
                     PRAGMA secure_delete = ON;",
                )
                .map_err(|_| StorageError::TransactionUnavailable)?;
            Ok(())
        })();

        let locking_mode_result = release_exclusive_lock(&self.connection);
        drop(staging_connection);
        let cleanup_result = remove_staging_files(&staging_path);

        if let Err(error) = restore_result {
            let _ = self.set_restore_fenced("restore_activation_failed");
            return Err(error);
        }
        if let Err(error) = locking_mode_result {
            let _ = self.set_restore_fenced("restore_activation_failed");
            return Err(error);
        }
        if let Err(error) = cleanup_result {
            let _ = self.set_restore_fenced("restore_activation_failed");
            return Err(error);
        }
        self.clear_restore_fenced_for_verified_activation()?;
        Ok(RestoreOutcome::Activated)
    }

    /// Overwrites and removes a backup file and its SQLite sidecars.
    ///
    /// This reports successful application-level writes and unlink operations;
    /// it cannot guarantee erasure of storage-device remapped or snapshot data.
    pub fn physically_purge_backup_file(
        path: impl AsRef<Path>,
    ) -> Result<BackupPurgeReceipt, StorageError> {
        let path = path.as_ref();
        let mut receipt = BackupPurgeReceipt {
            original_file_size: 0,
            overwritten_bytes: 0,
            primary_file_removed: false,
            wal_removed: false,
            shm_removed: false,
            journal_removed: false,
        };

        let mut files: Vec<(PathBuf, Option<std::fs::Metadata>, usize)> = Vec::new();

        // Preflight every target before mutating any of them.
        for (suffix, index) in [("", 0usize), ("-wal", 1), ("-shm", 2), ("-journal", 3)] {
            let mut name = path.as_os_str().to_os_string();
            name.push(suffix);
            let file_path = PathBuf::from(name);

            let metadata = match fs::symlink_metadata(&file_path) {
                Ok(metadata) => {
                    if metadata.file_type().is_symlink() || !metadata.is_file() {
                        return Err(StorageError::PermissionDenied);
                    }
                    Some(metadata)
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(_) => return Err(StorageError::TransactionUnavailable),
            };

            if index == 0 {
                receipt.original_file_size = metadata.as_ref().map_or(0, std::fs::Metadata::len);
            }

            files.push((file_path, metadata, index));
        }

        for (file_path, metadata, index) in files {
            let Some(metadata) = metadata else {
                continue;
            };

            let length = metadata.len();
            let mut file = OpenOptions::new()
                .write(true)
                .open(&file_path)
                .map_err(|_| StorageError::TransactionUnavailable)?;

            file.seek(SeekFrom::Start(0))
                .map_err(|_| StorageError::TransactionUnavailable)?;

            let zeros = [0u8; 8192];
            let mut remaining = length;

            while remaining > 0 {
                let amount = remaining.min(zeros.len() as u64) as usize;
                file.write_all(&zeros[..amount])
                    .map_err(|_| StorageError::TransactionUnavailable)?;
                remaining -= amount as u64;

                if index == 0 {
                    receipt.overwritten_bytes += amount as u64;
                }
            }

            file.sync_all()
                .map_err(|_| StorageError::TransactionUnavailable)?;
            drop(file);

            fs::remove_file(&file_path).map_err(|_| StorageError::TransactionUnavailable)?;

            match index {
                0 => receipt.primary_file_removed = true,
                1 => receipt.wal_removed = true,
                2 => receipt.shm_removed = true,
                3 => receipt.journal_removed = true,
                _ => unreachable!(),
            }
        }

        Ok(receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn sync_parent_directory_returns_error_when_parent_is_missing() {
        let missing_parent = std::env::temp_dir().join(format!(
            "restore-gate-missing-parent-{}-{}",
            std::process::id(),
            ANCHOR_COUNTER.fetch_add(1, Ordering::SeqCst)
        ));

        assert!(!missing_parent.exists());

        let path = missing_parent.join("anchor.json");

        assert!(matches!(
            sync_parent_directory(&path),
            Err(StorageError::TransactionUnavailable)
        ));
    }

    #[test]
    fn sync_parent_directory_supports_relative_path_without_parent() {
        let path = Path::new("anchor-relative.json");

        assert!(sync_parent_directory(path).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn anchor_exists_fails_closed_for_non_not_found_errors() {
        let base = std::env::temp_dir().join(format!(
            "restore-gate-anchor-parent-{}-{}",
            std::process::id(),
            ANCHOR_COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        let missing = base.with_extension("missing");

        assert!(matches!(anchor_exists(&missing), Ok(false)));

        fs::write(&base, b"file").unwrap();

        assert!(matches!(
            anchor_exists(&base.join("anchor.json")),
            Err(StorageError::TransactionUnavailable)
        ));

        fs::remove_file(&base).unwrap();
    }
}
