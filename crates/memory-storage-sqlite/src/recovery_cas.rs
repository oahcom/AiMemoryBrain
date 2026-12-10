//! CAS high-watermark anti-rollback ledger (`J_P ≺ A_P ≺ S_C ≺ A_C ≺ J_C`)
//! and six-state physical persistence existence model (`#2730`).
//!
//! Guarantees:
//! - Existence state (`StorageExistenceState`) is strictly separated from
//!   operation state (`CasOpOutcome`).
//! - `.db` and `-wal` are persistent state; `-shm` is rebuildable index state.
//! - Global single active `PENDING` slot in the external CAS carrier never
//!   auto-releases on timeout; crash recovery resolves `PENDING` solely by
//!   checking whether `op_id` landed in SQLite's `cas_operation_ledger` (`S_C`).
//! - Restore advances generation via `G_new = max(G_old, G_hwm) + 1`.

use crate::uow::{ActiveWriteTx, SqliteUnitOfWork};
use memory_storage::StorageError;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Physical persistence role of a SQLite-related file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PersistenceArtifactRole {
    DatabaseMain,
    WriteAheadLog,
    SharedMemoryIndex,
}

impl PersistenceArtifactRole {
    /// Returns true when loss or corruption of this artifact threatens
    /// committed durability (`.db` and `-wal`), false for rebuildable `-shm`.
    pub const fn is_persistent_state(self) -> bool {
        match self {
            Self::DatabaseMain | Self::WriteAheadLog => true,
            Self::SharedMemoryIndex => false,
        }
    }
}

/// Six-state physical existence model, strictly separated from operation state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StorageExistenceState {
    DurablyPresent,
    NeverCreated,
    CreatedNotDurable,
    DurablyDeleted,
    Unreadable { reason: String },
    Corrupt { reason: String },
}

/// Operation kind recorded in the CAS pending slot and `S_C` SQLite ledger.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum CasOpKind {
    Write,
    Restore,
}

impl CasOpKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Write => "WRITE",
            Self::Restore => "RESTORE",
        }
    }
}

/// Active single pending slot in the external CAS carrier.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CasPendingSlot {
    pub op_id: String,
    pub generation: u64,
    pub kind: CasOpKind,
}

/// External CAS anti-rollback record.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CasHwmRecord {
    pub cas_version: u64,
    pub g_hwm: u64,
    pub active_pending: Option<CasPendingSlot>,
    pub last_committed_op_id: Option<String>,
    pub last_committed_generation: u64,
    pub last_restore_generation: u64,
}

/// Errors returned by the CAS carrier or recovery coordinator.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CasRecoveryError {
    PendingSlotOccupied {
        active_op_id: String,
    },
    PendingSlotMismatch {
        expected: String,
        actual: Option<String>,
    },
    CasVersionConflict {
        expected: u64,
        actual: u64,
    },
    AntiRollbackViolation {
        candidate_gen: u64,
        g_hwm: u64,
    },
    StorageFenced {
        state: StorageExistenceState,
    },
    Io(String),
    Storage(StorageError),
}

impl From<StorageError> for CasRecoveryError {
    fn from(value: StorageError) -> Self {
        Self::Storage(value)
    }
}

/// Outcome of crash reconciliation over `CAS` + `S_C` (`cas_operation_ledger`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CrashReconciliationOutcome {
    Clean { g_hwm: u64 },
    RolledForwardCommitted { op_id: String, g_hwm: u64 },
    AbortedUncommitted { op_id: String, g_hwm: u64 },
    Fenced { reason: String },
}

/// External CAS carrier abstraction (implemented by durable file carrier
/// or fault-injection doubles).
pub trait CasHwmCarrier {
    fn load(&self) -> Result<CasHwmRecord, CasRecoveryError>;

    /// Atomically transitions from `expected_version` to `next`.
    fn compare_and_swap(
        &self,
        expected_version: u64,
        next: CasHwmRecord,
    ) -> Result<CasHwmRecord, CasRecoveryError>;
}

/// Durable file-backed CAS carrier using write-temp + fsync + atomic rename
/// + parent directory fsync, serialized by an in-process mutex.
pub struct FileCasHwmCarrier {
    path: PathBuf,
    guard: Mutex<()>,
    require_existing: bool,
}

impl FileCasHwmCarrier {
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            guard: Mutex::new(()),
            require_existing: false,
        }
    }

    /// Opens an already-initialized CAS carrier in fail-closed mode: if the
    /// backing file is missing or deleted, `load` / `compare_and_swap` returns
    /// an error rather than silently resetting `g_hwm` to `0`.
    pub fn open_existing(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            guard: Mutex::new(()),
            require_existing: true,
        }
    }

    fn read_unlocked(&self) -> Result<CasHwmRecord, CasRecoveryError> {
        match fs::read(&self.path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| CasRecoveryError::Io(format!("corrupt CAS file: {e}"))),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound && self.require_existing => {
                Err(CasRecoveryError::Io(
                    "initialized CAS HWM file missing (fail-closed anti-rollback)".to_owned(),
                ))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(CasHwmRecord::default()),
            Err(err) => Err(CasRecoveryError::Io(format!("read CAS failed: {err}"))),
        }
    }

    fn write_durable_unlocked(&self, record: &CasHwmRecord) -> Result<(), CasRecoveryError> {
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)
            .map_err(|e| CasRecoveryError::Io(format!("create CAS parent dir failed: {e}")))?;

        static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut tmp_os = self.path.as_os_str().to_os_string();
        tmp_os.push(format!(".{}.{}.cas.tmp", std::process::id(), seq));
        let tmp_path = PathBuf::from(tmp_os);
        let encoded = serde_json::to_vec_pretty(record)
            .map_err(|e| CasRecoveryError::Io(format!("serialize CAS failed: {e}")))?;

        {
            let mut file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&tmp_path)
                .map_err(|e| CasRecoveryError::Io(format!("open CAS temp failed: {e}")))?;
            file.write_all(&encoded)
                .map_err(|e| CasRecoveryError::Io(format!("write CAS temp failed: {e}")))?;
            file.sync_all()
                .map_err(|e| CasRecoveryError::Io(format!("fsync CAS temp failed: {e}")))?;
        }

        fs::rename(&tmp_path, &self.path)
            .map_err(|e| CasRecoveryError::Io(format!("rename CAS failed: {e}")))?;

        #[cfg(unix)]
        {
            let dir = File::open(parent)
                .map_err(|e| CasRecoveryError::Io(format!("open CAS parent dir failed: {e}")))?;
            dir.sync_all()
                .map_err(|e| CasRecoveryError::Io(format!("fsync CAS parent dir failed: {e}")))?;
        }
        Ok(())
    }
}

impl CasHwmCarrier for FileCasHwmCarrier {
    fn load(&self) -> Result<CasHwmRecord, CasRecoveryError> {
        let _lock = self
            .guard
            .lock()
            .map_err(|_| CasRecoveryError::Io("CAS mutex poisoned".to_owned()))?;
        self.read_unlocked()
    }

    fn compare_and_swap(
        &self,
        expected_version: u64,
        mut next: CasHwmRecord,
    ) -> Result<CasHwmRecord, CasRecoveryError> {
        let _lock = self
            .guard
            .lock()
            .map_err(|_| CasRecoveryError::Io("CAS mutex poisoned".to_owned()))?;
        let current = self.read_unlocked()?;
        if current.cas_version != expected_version {
            return Err(CasRecoveryError::CasVersionConflict {
                expected: expected_version,
                actual: current.cas_version,
            });
        }
        next.cas_version = expected_version.saturating_add(1);
        self.write_durable_unlocked(&next)?;
        Ok(next)
    }
}

/// Journal hook for `J_P` (pre-intent) and `J_C` (completion/abort).
pub trait RecoveryJournal {
    fn record_jp(&mut self, op_id: &str, kind: CasOpKind, generation: u64);
    fn record_jc(&mut self, op_id: &str, kind: CasOpKind, generation: u64, committed: bool);
}

#[derive(Default)]
pub struct InMemoryRecoveryJournal {
    pub entries: Vec<(String, String, CasOpKind, u64)>,
}

impl RecoveryJournal for InMemoryRecoveryJournal {
    fn record_jp(&mut self, op_id: &str, kind: CasOpKind, generation: u64) {
        self.entries
            .push(("J_P".to_owned(), op_id.to_owned(), kind, generation));
    }

    fn record_jc(&mut self, op_id: &str, kind: CasOpKind, generation: u64, committed: bool) {
        let tag = if committed { "J_C_COMMIT" } else { "J_C_ABORT" };
        self.entries
            .push((tag.to_owned(), op_id.to_owned(), kind, generation));
    }
}

/// Probes the physical existence state of a SQLite database file, honoring
/// `.db` + `-wal` persistence vs `-shm` rebuildability.
pub fn probe_sqlite_existence(db_path: &Path, was_created_durably: bool) -> StorageExistenceState {
    match fs::metadata(db_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if was_created_durably {
                StorageExistenceState::DurablyDeleted
            } else {
                StorageExistenceState::NeverCreated
            }
        }
        Err(err) => StorageExistenceState::Unreadable {
            reason: format!("stat {} failed: {err}", db_path.display()),
        },
        Ok(meta) => {
            if meta.len() == 0 {
                return if was_created_durably {
                    StorageExistenceState::Corrupt {
                        reason: "database file truncated to 0 bytes".to_owned(),
                    }
                } else {
                    StorageExistenceState::CreatedNotDurable
                };
            }
            // Note: absence of `-shm` is explicitly allowed (rebuildable).
            // Check header magic / SQLite integrity via read-only connection.
            let conn = match Connection::open_with_flags(
                db_path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            ) {
                Ok(c) => c,
                Err(err) => {
                    return StorageExistenceState::Unreadable {
                        reason: format!("open read-only failed: {err}"),
                    };
                }
            };
            let check: rusqlite::Result<String> =
                conn.query_row("PRAGMA quick_check(1)", [], |r| r.get(0));
            match check {
                Ok(ref s) if s == "ok" => StorageExistenceState::DurablyPresent,
                Ok(other) => StorageExistenceState::Corrupt {
                    reason: format!("quick_check returned: {other}"),
                },
                Err(err) => StorageExistenceState::Corrupt {
                    reason: format!("quick_check failed: {err}"),
                },
            }
        }
    }
}

/// Initializes the `S_C` operation ledger table inside SQLite.
pub fn init_cas_operation_ledger(connection: &Connection) -> Result<(), StorageError> {
    connection
        .execute_batch(
            "CREATE TABLE IF NOT EXISTS cas_operation_ledger (
                op_id TEXT PRIMARY KEY,
                generation INTEGER NOT NULL,
                kind TEXT NOT NULL,
                outcome TEXT NOT NULL
            );",
        )
        .map_err(|_| StorageError::TransactionUnavailable)
}

/// Records `op_id` inside the caller's active `S_C` SQLite transaction.
pub fn record_sc_operation_in_tx(
    tx: &mut ActiveWriteTx<'_>,
    op_id: &str,
    generation: u64,
    kind: CasOpKind,
) -> Result<(), StorageError> {
    let gen_i64 = i64::try_from(generation).map_err(|_| StorageError::InvalidSchema)?;
    tx.execute(
        "INSERT INTO cas_operation_ledger (op_id, generation, kind, outcome)
         VALUES (?1, ?2, ?3, 'COMMITTED')",
        params![op_id, gen_i64, kind.as_str()],
    )
    .map_err(|_| StorageError::TransactionUnavailable)?;
    Ok(())
}

/// Queries whether `op_id` landed durably in SQLite `cas_operation_ledger`.
pub fn is_op_committed_in_sqlite(
    connection: &Connection,
    op_id: &str,
) -> Result<bool, StorageError> {
    let found: Option<i64> = connection
        .query_row(
            "SELECT generation FROM cas_operation_ledger WHERE op_id = ?1",
            params![op_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| StorageError::TransactionUnavailable)?;
    Ok(found.is_some())
}

/// Coordinates `J_P ≺ A_P ≺ S_C ≺ A_C ≺ J_C`, `R_P ≺ Replace & Verify ≺ R_C ≺ J_C`,
/// and crash reconciliation against an external CAS carrier + SQLite ledger.
pub struct CasRecoveryCoordinator<'a, C: CasHwmCarrier, J: RecoveryJournal> {
    carrier: &'a C,
    journal: &'a mut J,
}

impl<'a, C: CasHwmCarrier, J: RecoveryJournal> CasRecoveryCoordinator<'a, C, J> {
    pub fn new(carrier: &'a C, journal: &'a mut J) -> Self {
        Self { carrier, journal }
    }

    /// Executes `J_P ≺ A_P(CAS PENDING) ≺ S_C(tx + op_id ledger) ≺ A_C(CAS COMMITTED + G_hwm) ≺ J_C`.
    pub fn execute_fenced_write<F>(
        &mut self,
        connection: &mut Connection,
        op_id: &str,
        mutate_sc: F,
    ) -> Result<CasHwmRecord, CasRecoveryError>
    where
        F: FnOnce(&mut ActiveWriteTx<'_>) -> Result<(), StorageError>,
    {
        let current = self.carrier.load()?;
        if let Some(slot) = &current.active_pending {
            return Err(CasRecoveryError::PendingSlotOccupied {
                active_op_id: slot.op_id.clone(),
            });
        }
        let next_gen = current.g_hwm.saturating_add(1);

        // 1. J_P
        self.journal.record_jp(op_id, CasOpKind::Write, next_gen);

        // 2. A_P (single active PENDING slot, never auto-released)
        let mut ap_record = current.clone();
        ap_record.active_pending = Some(CasPendingSlot {
            op_id: op_id.to_owned(),
            generation: next_gen,
            kind: CasOpKind::Write,
        });
        let ap_committed = self
            .carrier
            .compare_and_swap(current.cas_version, ap_record)?;

        // 3. S_C (same SQLite transaction for business mutation + op_id ledger)
        init_cas_operation_ledger(connection)?;
        let mut tx = SqliteUnitOfWork::begin(connection)?;
        mutate_sc(&mut tx)?;
        record_sc_operation_in_tx(&mut tx, op_id, next_gen, CasOpKind::Write)?;
        tx.commit()?;

        // 4. A_C (advance G_hwm and clear active_pending)
        let mut ac_record = ap_committed.clone();
        ac_record.active_pending = None;
        ac_record.g_hwm = ap_committed.g_hwm.max(next_gen);
        ac_record.last_committed_op_id = Some(op_id.to_owned());
        ac_record.last_committed_generation = next_gen;
        let final_record = self
            .carrier
            .compare_and_swap(ap_committed.cas_version, ac_record)?;

        // 5. J_C
        self.journal
            .record_jc(op_id, CasOpKind::Write, next_gen, true);
        Ok(final_record)
    }

    /// Executes `R_P ≺ Replace & Verify ≺ R_C(G_new = max(G_old, G_hwm) + 1) ≺ J_C`.
    pub fn execute_fenced_restore(
        &mut self,
        live_db_path: &Path,
        candidate_db_path: &Path,
        restore_op_id: &str,
        candidate_old_gen: u64,
    ) -> Result<CasHwmRecord, CasRecoveryError> {
        let current = self.carrier.load()?;
        if let Some(slot) = &current.active_pending {
            return Err(CasRecoveryError::PendingSlotOccupied {
                active_op_id: slot.op_id.clone(),
            });
        }

        // Verify candidate existence state before replacing.
        let candidate_state = probe_sqlite_existence(candidate_db_path, true);
        if candidate_state != StorageExistenceState::DurablyPresent {
            return Err(CasRecoveryError::StorageFenced {
                state: candidate_state,
            });
        }

        let g_new = candidate_old_gen.max(current.g_hwm).saturating_add(1);

        // 1. R_P (via J_P + CAS PENDING)
        self.journal
            .record_jp(restore_op_id, CasOpKind::Restore, g_new);
        let mut rp_record = current.clone();
        rp_record.active_pending = Some(CasPendingSlot {
            op_id: restore_op_id.to_owned(),
            generation: g_new,
            kind: CasOpKind::Restore,
        });
        let rp_committed = self
            .carrier
            .compare_and_swap(current.cas_version, rp_record)?;

        // 2. Replace & Verify (copy candidate -> live, remove stale -wal/-shm, verify)
        let staging = live_db_path.with_extension("restore.tmp");
        fs::copy(candidate_db_path, &staging)
            .map_err(|e| CasRecoveryError::Io(format!("stage restore copy failed: {e}")))?;
        {
            let f = File::open(&staging)
                .map_err(|e| CasRecoveryError::Io(format!("open restore stage failed: {e}")))?;
            f.sync_all()
                .map_err(|e| CasRecoveryError::Io(format!("fsync restore stage failed: {e}")))?;
        }
        // Remove stale sidecars before atomic rename.
        for suffix in ["-wal", "-shm"] {
            let mut side = live_db_path.as_os_str().to_os_string();
            side.push(suffix);
            let _ = fs::remove_file(PathBuf::from(side));
        }
        fs::rename(&staging, live_db_path)
            .map_err(|e| CasRecoveryError::Io(format!("rename restore live failed: {e}")))?;

        let verified_state = probe_sqlite_existence(live_db_path, true);
        if verified_state != StorageExistenceState::DurablyPresent {
            return Err(CasRecoveryError::StorageFenced {
                state: verified_state,
            });
        }

        // Record restore operation in live SQLite ledger for crash-reconcile symmetry.
        let mut live_conn =
            Connection::open(live_db_path).map_err(|_| StorageError::TransactionUnavailable)?;
        live_conn
            .execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;")
            .map_err(|_| StorageError::TransactionUnavailable)?;
        init_cas_operation_ledger(&live_conn)?;
        let mut tx = SqliteUnitOfWork::begin(&mut live_conn)?;
        record_sc_operation_in_tx(&mut tx, restore_op_id, g_new, CasOpKind::Restore)?;
        tx.commit()?;

        // 3. R_C (G_new = max(G_old, G_hwm) + 1)
        let mut rc_record = rp_committed.clone();
        rc_record.active_pending = None;
        rc_record.g_hwm = g_new;
        rc_record.last_committed_op_id = Some(restore_op_id.to_owned());
        rc_record.last_committed_generation = g_new;
        rc_record.last_restore_generation = g_new;
        let final_record = self
            .carrier
            .compare_and_swap(rp_committed.cas_version, rc_record)?;

        // 4. J_C
        self.journal
            .record_jc(restore_op_id, CasOpKind::Restore, g_new, true);
        Ok(final_record)
    }

    /// Reconciles an unresolved `active_pending` slot after crash by checking
    /// physical DB existence + `S_C` (`cas_operation_ledger`) presence.
    pub fn reconcile_after_crash(
        &mut self,
        db_path: &Path,
        was_created_durably: bool,
    ) -> Result<CrashReconciliationOutcome, CasRecoveryError> {
        let current = self.carrier.load()?;
        let Some(slot) = current.active_pending.clone() else {
            return Ok(CrashReconciliationOutcome::Clean {
                g_hwm: current.g_hwm,
            });
        };

        let existence = probe_sqlite_existence(db_path, was_created_durably);
        match existence {
            StorageExistenceState::Corrupt { reason }
            | StorageExistenceState::Unreadable { reason } => {
                return Ok(CrashReconciliationOutcome::Fenced { reason });
            }
            StorageExistenceState::NeverCreated | StorageExistenceState::CreatedNotDurable => {
                // DB never became durable -> S_C could not have committed; abort pending.
                let mut next = current.clone();
                next.active_pending = None;
                let updated = self.carrier.compare_and_swap(current.cas_version, next)?;
                self.journal
                    .record_jc(&slot.op_id, slot.kind, slot.generation, false);
                return Ok(CrashReconciliationOutcome::AbortedUncommitted {
                    op_id: slot.op_id,
                    g_hwm: updated.g_hwm,
                });
            }
            StorageExistenceState::DurablyDeleted => {
                return Ok(CrashReconciliationOutcome::Fenced {
                    reason: "database durably deleted while CAS PENDING active".to_owned(),
                });
            }
            StorageExistenceState::DurablyPresent => {}
        }

        let conn = Connection::open(db_path).map_err(|_| StorageError::TransactionUnavailable)?;
        init_cas_operation_ledger(&conn)?;
        let committed = is_op_committed_in_sqlite(&conn, &slot.op_id)?;

        if committed {
            let mut next = current.clone();
            next.active_pending = None;
            next.g_hwm = current.g_hwm.max(slot.generation);
            next.last_committed_op_id = Some(slot.op_id.clone());
            next.last_committed_generation = slot.generation;
            if slot.kind == CasOpKind::Restore {
                next.last_restore_generation = slot.generation;
            }
            let updated = self.carrier.compare_and_swap(current.cas_version, next)?;
            self.journal
                .record_jc(&slot.op_id, slot.kind, slot.generation, true);
            Ok(CrashReconciliationOutcome::RolledForwardCommitted {
                op_id: slot.op_id,
                g_hwm: updated.g_hwm,
            })
        } else {
            let mut next = current.clone();
            next.active_pending = None;
            let updated = self.carrier.compare_and_swap(current.cas_version, next)?;
            self.journal
                .record_jc(&slot.op_id, slot.kind, slot.generation, false);
            Ok(CrashReconciliationOutcome::AbortedUncommitted {
                op_id: slot.op_id,
                g_hwm: updated.g_hwm,
            })
        }
    }
}
