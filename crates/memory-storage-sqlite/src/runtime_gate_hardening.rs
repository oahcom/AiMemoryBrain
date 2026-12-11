use rusqlite::Connection;
use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::fmt;
use std::path::{Path, PathBuf};

/// Required abstract mitigation-policy bits for the hardened launch contract.
///
/// A Windows platform adapter must map these contract bits to the actual
/// PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY values.
pub const REQUIRED_MITIGATION_POLICY_MASK: u64 = 0b0000_1111;

/// Reserved mask for mitigation bits explicitly forbidden by the contract.
///
/// The current contract has no separately enumerated forbidden bits. Unknown
/// bits are nevertheless rejected by the strict-mask check.
pub const FORBIDDEN_MITIGATION_POLICY_MASK: u64 = 0;

/// Windows FILE_SHARE_* values represented as portable constants.
pub const FILE_SHARE_READ: u32 = 0x0000_0001;
pub const FILE_SHARE_WRITE: u32 = 0x0000_0002;
pub const FILE_SHARE_DELETE: u32 = 0x0000_0004;

const REQUIRED_DIRECTORY_SHARE_MASK: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

/// Errors returned by runtime gate validation and state machines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeGateError {
    /// Standard output was not bound to an acceptable diagnostic channel.
    DiagnosticHandleMissing,
    /// Standard output points to a handle type that is not accepted.
    DiagnosticHandleRejected,
    /// The mitigation attribute was not configured.
    MitigationPolicyMissing,
    /// The configured mitigation mask does not satisfy the strict contract.
    MitigationPolicyInvalid {
        actual: u64,
        required: u64,
        forbidden: u64,
    },
    /// WDAC was not effective at the required initialization point.
    WdacNotEffectiveBeforeDllProcessAttach,
    /// SQLite was built without the exact required TEMP_STORE option.
    TempStoreMismatch {
        expected: String,
        actual: Vec<String>,
    },
    /// SQLite compile options could not be read.
    CompileOptionsReadFailed(String),
    /// A file is not one of the explicitly permitted SQLite companions.
    UnapprovedSqliteSidecar(PathBuf),
    /// A nonce was not issued by this state machine.
    NonceUnknown(String),
    /// A nonce was already consumed or was issued more than once.
    NonceReplay(String),
    /// The idempotency key is already bound to another business context.
    IdempotencyContextConflict(String),
    /// The requested idempotency receipt does not exist.
    IdempotencyReceiptMissing(String),
    /// A directory handle does not permit all required sharing modes.
    DirectoryShareModeInsufficient {
        path: PathBuf,
        actual: u32,
        required: u32,
    },
    /// A snapshot's share mode is not exactly read-only sharing.
    SnapshotShareModeInvalid {
        path: PathBuf,
        actual: u32,
        expected: u32,
    },
}

impl fmt::Display for RuntimeGateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DiagnosticHandleMissing => {
                write!(
                    formatter,
                    "hStdOutput is not pre-bound to a diagnostic channel"
                )
            }
            Self::DiagnosticHandleRejected => {
                write!(
                    formatter,
                    "hStdOutput is not an approved diagnostic handle"
                )
            }
            Self::MitigationPolicyMissing => {
                write!(
                    formatter,
                    "PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY is missing"
                )
            }
            Self::MitigationPolicyInvalid {
                actual,
                required,
                forbidden,
            } => write!(
                formatter,
                "mitigation policy mask {actual:#x} is invalid; required bits {required:#x}, forbidden bits {forbidden:#x}"
            ),
            Self::WdacNotEffectiveBeforeDllProcessAttach => write!(
                formatter,
                "WDAC policy was not effective before DLL_PROCESS_ATTACH"
            ),
            Self::TempStoreMismatch { expected, actual } => write!(
                formatter,
                "SQLite compile options do not contain the exact required option {expected}; actual options: {actual:?}"
            ),
            Self::CompileOptionsReadFailed(message) => {
                write!(
                    formatter,
                    "failed to read SQLite compile options: {message}"
                )
            }
            Self::UnapprovedSqliteSidecar(path) => write!(
                formatter,
                "unapproved SQLite temporary or residual file: {}",
                path.display()
            ),
            Self::NonceUnknown(nonce) => {
                write!(formatter, "nonce was not issued: {nonce}")
            }
            Self::NonceReplay(nonce) => {
                write!(formatter, "nonce has already been consumed or issued: {nonce}")
            }
            Self::IdempotencyContextConflict(key) => write!(
                formatter,
                "idempotency key is already bound to a different S_C transaction context: {key}"
            ),
            Self::IdempotencyReceiptMissing(key) => {
                write!(formatter, "no idempotency receipt exists for key: {key}")
            }
            Self::DirectoryShareModeInsufficient {
                path,
                actual,
                required,
            } => write!(
                formatter,
                "directory {} has share mode {actual:#x}; required bits are {required:#x}",
                path.display()
            ),
            Self::SnapshotShareModeInvalid {
                path,
                actual,
                expected,
            } => write!(
                formatter,
                "snapshot {} has share mode {actual:#x}; expected exactly {expected:#x}",
                path.display()
            ),
        }
    }
}

impl Error for RuntimeGateError {}

/// Abstract handle types accepted by the RT-03 diagnostic-channel contract.
///
/// `Pipe` and `DedicatedDiagnosticChannel` represent handles whose identity
/// and destination have already been verified by the platform adapter.
/// Console, null, and unbound handles are intentionally rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticHandleKind {
    Pipe,
    DedicatedDiagnosticChannel,
    Console,
    Null,
    Unbound,
}

/// Startup phase at which the WDAC state was observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StartupStage {
    BeforeDllProcessAttach,
    DllProcessAttach,
    AfterDllProcessAttach,
}

/// Inputs collected by a platform-specific process-launch adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rt03LaunchState {
    pub h_stdout_preconfigured: bool,
    pub stdout_handle_kind: Option<DiagnosticHandleKind>,
    pub mitigation_attribute_configured: bool,
    pub mitigation_policy_mask: u64,
    pub wdac_policy_effective: bool,
    pub wdac_observed_stage: StartupStage,
}

/// Check forbidden bits without creating a constant `value & 0` expression
/// at the call site. This remains correct if the forbidden mask is changed.
fn contains_forbidden_bits(actual: u64, forbidden: u64) -> bool {
    forbidden != 0 && (actual & forbidden) != 0
}

/// Validate the RT-03 diagnostic, mitigation and WDAC launch contract.
///
/// This validates supplied observations. Collecting the actual Windows
/// handle, process attribute and WDAC state remains the responsibility of
/// the Windows platform adapter.
pub fn validate_rt03_launch_state(state: &Rt03LaunchState) -> Result<(), RuntimeGateError> {
    if !state.h_stdout_preconfigured {
        return Err(RuntimeGateError::DiagnosticHandleMissing);
    }

    match state.stdout_handle_kind {
        Some(DiagnosticHandleKind::Pipe)
        | Some(DiagnosticHandleKind::DedicatedDiagnosticChannel) => {}
        Some(DiagnosticHandleKind::Console)
        | Some(DiagnosticHandleKind::Null)
        | Some(DiagnosticHandleKind::Unbound) => {
            return Err(RuntimeGateError::DiagnosticHandleRejected);
        }
        None => return Err(RuntimeGateError::DiagnosticHandleMissing),
    }

    if !state.mitigation_attribute_configured {
        return Err(RuntimeGateError::MitigationPolicyMissing);
    }

    let required = REQUIRED_MITIGATION_POLICY_MASK;
    let forbidden = FORBIDDEN_MITIGATION_POLICY_MASK;

    let missing_required = state.mitigation_policy_mask & required != required;
    let has_forbidden = contains_forbidden_bits(state.mitigation_policy_mask, forbidden);
    let has_undeclared_bits = state.mitigation_policy_mask & !(required | forbidden) != 0;

    if missing_required || has_forbidden || has_undeclared_bits {
        return Err(RuntimeGateError::MitigationPolicyInvalid {
            actual: state.mitigation_policy_mask,
            required,
            forbidden,
        });
    }

    if !state.wdac_policy_effective
        || state.wdac_observed_stage != StartupStage::BeforeDllProcessAttach
    {
        return Err(RuntimeGateError::WdacNotEffectiveBeforeDllProcessAttach);
    }

    Ok(())
}

/// Read SQLite's actual compile-time options from a live connection.
///
/// The function returns the exact strings reported by `PRAGMA compile_options`.
pub fn read_sqlite_compile_options(
    connection: &Connection,
) -> Result<Vec<String>, RuntimeGateError> {
    let mut statement = connection
        .prepare("PRAGMA compile_options")
        .map_err(|error| RuntimeGateError::CompileOptionsReadFailed(error.to_string()))?;

    let rows = statement
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|error| RuntimeGateError::CompileOptionsReadFailed(error.to_string()))?;

    let mut options = Vec::new();

    for row in rows {
        let option =
            row.map_err(|error| RuntimeGateError::CompileOptionsReadFailed(error.to_string()))?;
        options.push(option);
    }

    Ok(options)
}

/// Validate that compile options contain exactly `TEMP_STORE=3`.
///
/// Similar-looking values such as `TEMP_STORE=2`, `TEMP_STORE=30`, or a
/// whitespace-padded spelling do not satisfy this contract.
pub fn validate_temp_store_compile_options(
    compile_options: &[String],
) -> Result<(), RuntimeGateError> {
    const EXPECTED: &str = "TEMP_STORE=3";

    if compile_options.iter().any(|option| option == EXPECTED) {
        Ok(())
    } else {
        Err(RuntimeGateError::TempStoreMismatch {
            expected: EXPECTED.to_owned(),
            actual: compile_options.to_vec(),
        })
    }
}

/// Read the live SQLite connection's compile options and enforce TEMP_STORE=3.
pub fn validate_connection_temp_store(
    connection: &Connection,
) -> Result<Vec<String>, RuntimeGateError> {
    let options = read_sqlite_compile_options(connection)?;
    validate_temp_store_compile_options(&options)?;
    Ok(options)
}

/// The only SQLite sidecar suffixes explicitly exempted by RT-13.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqliteCompanionKind {
    RollbackJournal,
    Wal,
    SharedMemory,
}

/// Append a literal suffix to a path without converting it through UTF-8.
fn path_with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(suffix);
    PathBuf::from(value)
}

/// Classify a candidate as an explicitly permitted companion of `database_path`.
///
/// Only the exact paths `<db_path>-journal`, `<db_path>-wal`, and
/// `<db_path>-shm` are exempt. All other candidate paths are rejected,
/// including `.tmp`, `etilqs_*`, and sidecars belonging to another database.
pub fn validate_sqlite_companion_path(
    database_path: &Path,
    candidate_path: &Path,
) -> Result<SqliteCompanionKind, RuntimeGateError> {
    let journal = path_with_suffix(database_path, "-journal");
    let wal = path_with_suffix(database_path, "-wal");
    let shared_memory = path_with_suffix(database_path, "-shm");

    if candidate_path == journal {
        return Ok(SqliteCompanionKind::RollbackJournal);
    }
    if candidate_path == wal {
        return Ok(SqliteCompanionKind::Wal);
    }
    if candidate_path == shared_memory {
        return Ok(SqliteCompanionKind::SharedMemory);
    }

    Err(RuntimeGateError::UnapprovedSqliteSidecar(
        candidate_path.to_path_buf(),
    ))
}

/// A nonce can be consumed once, and only if it was issued by this instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NonceState {
    Issued,
    Consumed,
}

/// In-memory transport-layer at-most-once nonce state machine.
///
/// This state machine is intentionally independent of the business
/// idempotency ledger below.
#[derive(Debug, Clone, Default)]
pub struct NonceLedger {
    states: HashMap<String, NonceState>,
}

impl NonceLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a nonce as issued.
    ///
    /// Reissuing the same nonce is rejected rather than resetting its state.
    pub fn issue(&mut self, nonce: impl Into<String>) -> Result<(), RuntimeGateError> {
        let nonce = nonce.into();

        if self.states.contains_key(&nonce) {
            return Err(RuntimeGateError::NonceReplay(nonce));
        }

        self.states.insert(nonce, NonceState::Issued);
        Ok(())
    }

    /// Consume an issued nonce. A consumed or unknown nonce is rejected.
    pub fn consume(&mut self, nonce: &str) -> Result<(), RuntimeGateError> {
        match self.states.get_mut(nonce) {
            Some(state) if *state == NonceState::Issued => {
                *state = NonceState::Consumed;
                Ok(())
            }
            Some(_) => Err(RuntimeGateError::NonceReplay(nonce.to_owned())),
            None => Err(RuntimeGateError::NonceUnknown(nonce.to_owned())),
        }
    }

    pub fn is_consumed(&self, nonce: &str) -> bool {
        self.states.get(nonce) == Some(&NonceState::Consumed)
    }
}

/// Business identity for an S_C transaction.
///
/// All fields participate in equality, so a key cannot be rebound to a
/// different transaction, digest, or operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScTransactionContext {
    pub sc_tx_id: String,
    pub transaction_digest: String,
    pub operation_type: String,
}

impl ScTransactionContext {
    pub fn new(
        sc_tx_id: impl Into<String>,
        transaction_digest: impl Into<String>,
        operation_type: impl Into<String>,
    ) -> Self {
        Self {
            sc_tx_id: sc_tx_id.into(),
            transaction_digest: transaction_digest.into(),
            operation_type: operation_type.into(),
        }
    }
}

/// A business-level idempotency acknowledgement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotencyReceipt {
    pub idempotency_key: String,
    pub context: ScTransactionContext,
    pub receipt_payload: String,
}

impl IdempotencyReceipt {
    pub fn new(
        idempotency_key: impl Into<String>,
        context: ScTransactionContext,
        receipt_payload: impl Into<String>,
    ) -> Self {
        Self {
            idempotency_key: idempotency_key.into(),
            context,
            receipt_payload: receipt_payload.into(),
        }
    }
}

/// Business-layer idempotency ledger, separate from the nonce state machine.
#[derive(Debug, Clone, Default)]
pub struct IdempotencyLedger {
    receipts: HashMap<String, IdempotencyReceipt>,
}

impl IdempotencyLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a receipt for a new key, or return the existing receipt when the
    /// key is already bound to the same S_C transaction context.
    ///
    /// Reusing the key with any different context fails closed. An existing
    /// receipt is never overwritten by a later payload.
    pub fn record_or_get(
        &mut self,
        idempotency_key: impl Into<String>,
        context: ScTransactionContext,
        receipt_payload: impl Into<String>,
    ) -> Result<IdempotencyReceipt, RuntimeGateError> {
        let idempotency_key = idempotency_key.into();

        if let Some(existing) = self.receipts.get(&idempotency_key) {
            if existing.context == context {
                return Ok(existing.clone());
            }

            return Err(RuntimeGateError::IdempotencyContextConflict(
                idempotency_key,
            ));
        }

        let receipt = IdempotencyReceipt::new(idempotency_key.clone(), context, receipt_payload);
        self.receipts.insert(idempotency_key, receipt.clone());

        Ok(receipt)
    }

    /// Query an existing receipt without creating or modifying ledger state.
    pub fn get(
        &self,
        idempotency_key: &str,
        context: &ScTransactionContext,
    ) -> Result<IdempotencyReceipt, RuntimeGateError> {
        match self.receipts.get(idempotency_key) {
            Some(receipt) if &receipt.context == context => Ok(receipt.clone()),
            Some(_) => Err(RuntimeGateError::IdempotencyContextConflict(
                idempotency_key.to_owned(),
            )),
            None => Err(RuntimeGateError::IdempotencyReceiptMissing(
                idempotency_key.to_owned(),
            )),
        }
    }

    pub fn contains_key(&self, idempotency_key: &str) -> bool {
        self.receipts.contains_key(idempotency_key)
    }
}

/// Validate the sharing mode required for a parent-directory handle.
///
/// The directory must allow read, write, and delete sharing. Additional
/// platform-specific bits are not rejected by this parent-directory check.
pub fn validate_parent_directory_share_mode(
    path: &Path,
    share_mode: u32,
) -> Result<(), RuntimeGateError> {
    if share_mode & REQUIRED_DIRECTORY_SHARE_MASK != REQUIRED_DIRECTORY_SHARE_MASK {
        return Err(RuntimeGateError::DirectoryShareModeInsufficient {
            path: path.to_path_buf(),
            actual: share_mode,
            required: REQUIRED_DIRECTORY_SHARE_MASK,
        });
    }

    Ok(())
}

/// Validate the sharing mode required for an immutable snapshot file.
///
/// The accepted mask is exactly FILE_SHARE_READ: no write/delete sharing,
/// no empty sharing mode, and no additional bits.
pub fn validate_snapshot_share_mode(path: &Path, share_mode: u32) -> Result<(), RuntimeGateError> {
    if share_mode != FILE_SHARE_READ {
        return Err(RuntimeGateError::SnapshotShareModeInvalid {
            path: path.to_path_buf(),
            actual: share_mode,
            expected: FILE_SHARE_READ,
        });
    }

    Ok(())
}

/// Validate all supplied parent-directory handles in a path chain.
///
/// The caller supplies each path/observed share-mode pair in traversal order.
pub fn validate_parent_directory_chain<I, P>(directories: I) -> Result<(), RuntimeGateError>
where
    I: IntoIterator<Item = (P, u32)>,
    P: AsRef<Path>,
{
    for (path, share_mode) in directories {
        validate_parent_directory_share_mode(path.as_ref(), share_mode)?;
    }

    Ok(())
}

/// Validate both the parent-directory chain and final immutable snapshot.
pub fn validate_snapshot_open_boundary<I, P>(
    directories: I,
    snapshot_path: &Path,
    snapshot_share_mode: u32,
) -> Result<(), RuntimeGateError>
where
    I: IntoIterator<Item = (P, u32)>,
    P: AsRef<Path>,
{
    validate_parent_directory_chain(directories)?;
    validate_snapshot_share_mode(snapshot_path, snapshot_share_mode)
}

/// Return the required parent-directory sharing mask.
pub fn required_directory_share_mask() -> u32 {
    REQUIRED_DIRECTORY_SHARE_MASK
}

/// Return the exact set of approved SQLite companion paths for a database.
pub fn approved_sqlite_companion_paths(database_path: &Path) -> HashSet<PathBuf> {
    [
        path_with_suffix(database_path, "-journal"),
        path_with_suffix(database_path, "-wal"),
        path_with_suffix(database_path, "-shm"),
    ]
    .into_iter()
    .collect()
}
