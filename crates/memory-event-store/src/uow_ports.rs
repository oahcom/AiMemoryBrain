//! The five RT-01 ports the seven-port set was missing (`#2180`..`#2182`).
//!
//! One coordinator opens the single write transaction and hands the same handle
//! to every adapter. These traits name that hand-off with no SQL, no connection
//! type and no rusqlite error. `Tx` is bounded by [`UnitOfWorkWriteTx`]; the
//! only implementor is `memory-storage-sqlite`'s `ActiveWriteTx<'_>`, so
//! "the write method takes the unit-of-work handle and nothing else" is a
//! compile-time property:
//!
//! ```compile_fail,E0277
//! use memory_event_store::uow_ports::UnitOfWorkWriteTx;
//! struct NotAWriteTx;
//! fn needs_the_uow_handle<Tx: UnitOfWorkWriteTx + ?Sized>(_: &mut Tx) {}
//! fn main() {
//!     let mut other = NotAWriteTx;
//!     needs_the_uow_handle(&mut other);
//! }
//! ```
//!
//! Reads also take `&mut Tx`: a read that must see the open transaction's
//! uncommitted writes has to run on that transaction's connection, and a second
//! connection would see pre-commit state. A port with no production
//! implementation returns [`UowPortError::Unsupported`] naming its issue; it
//! never returns a synthetic success.

use memory_domain::{OpaqueId, ScopeRef};

/// The single write handle a unit of work may hand to an adapter.
pub trait UnitOfWorkWriteTx {}

/// Backend classification for a port call. No variant is a success.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UowPortError {
    /// No production implementation yet; the payload names the owning issue.
    Unsupported(&'static str),
    /// The port's own validation refused the write. Nothing was written.
    Rejected(&'static str),
    /// The backend could not complete the statement.
    StorageUnavailable,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EventAcceptanceDraft {
    pub producer_actor_ref: String,
    pub idempotency_key: String,
    pub payload_digest: String,
    pub envelope_json: String,
    pub scope_json: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StorageProjectionWrite {
    pub projection_key: String,
    pub generation: u64,
    pub d_commit_cursor: u64,
    pub d_fence_generation: u64,
    pub payload_digest: String,
    pub scope: Vec<ScopeRef>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GidParticipantPrepare {
    pub gid: String,
    pub participant_id: String,
    pub participant_tuple_digest: String,
}

/// A terminal GID verdict.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GidTerminalVerdict {
    Commit,
    Abort,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GidTerminalDecision {
    pub gid: String,
    pub decision: GidTerminalVerdict,
    pub decision_authority: String,
    pub d_commit_cursor: u64,
}

/// Step 2: accept an event inside the caller's transaction.
pub trait EventAcceptancePort<Tx: UnitOfWorkWriteTx + ?Sized> {
    /// Appends the draft and returns its `event_row`; the same
    /// `(producer_actor_ref, idempotency_key)` with the same digest returns the
    /// original row.
    fn accept_event(&self, tx: &mut Tx, draft: &EventAcceptanceDraft) -> Result<i64, UowPortError>;
}

/// Step 2b: enqueue the compile intent for an accepted event.
pub trait CompileOutboxPort<Tx: UnitOfWorkWriteTx + ?Sized> {
    /// Inserts one `compile_outbox` row and returns its `outbox_row`.
    fn enqueue_compile(&self, tx: &mut Tx, accepted_event_row: i64) -> Result<i64, UowPortError>;
}

/// Steps 2 and 4: the D commit cursor and the fenced canonical mutation.
pub trait CanonicalCommitPort<Tx: UnitOfWorkWriteTx + ?Sized> {
    /// Mints the next D canonical commit cursor inside the caller's
    /// transaction; durable only if that transaction commits.
    fn advance_commit_cursor(&self, tx: &mut Tx) -> Result<u64, UowPortError>;

    /// Applies the canonical lifecycle mutation for a target that already
    /// carries a D fence. Fails closed when no fence exists.
    fn apply_fenced_memory_mutation(
        &self,
        tx: &mut Tx,
        memory_id: &OpaqueId,
    ) -> Result<(), UowPortError>;
}

/// Step 3: sync the Storage Fence Projection to the value D returned.
pub trait PublicationDecisionPort<Tx: UnitOfWorkWriteTx + ?Sized> {
    /// Upserts one `storage_projections` row; a backwards move is refused.
    fn record_projection(
        &self,
        tx: &mut Tx,
        write: &StorageProjectionWrite,
    ) -> Result<(), UowPortError>;
}

/// GID decision port: participant prepare rows and the terminal decision.
pub trait GidDecisionPort<Tx: UnitOfWorkWriteTx + ?Sized> {
    /// Identical replay is a no-op; a different digest is a conflict.
    fn record_participant_prepare(
        &self,
        tx: &mut Tx,
        prepare: &GidParticipantPrepare,
    ) -> Result<(), UowPortError>;

    /// Records the terminal decision for a GID exactly once.
    fn record_terminal_decision(
        &self,
        tx: &mut Tx,
        decision: &GidTerminalDecision,
    ) -> Result<(), UowPortError>;
}
