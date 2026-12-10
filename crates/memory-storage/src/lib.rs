//! Backend-neutral storage contract for the Phase 1 canonical memory model.
//! 仅定义 Storage Port；不包含 SQLite、网络或具体持久化实现。

use memory_domain::{Memory, MemoryVersion, OpaqueId, ScopeRef};

pub mod watermark;
pub use watermark::*;

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub enum StorageError {
    NotFoundOrNotVisible,
    StaleVersion,
    IdempotencyConflict,
    VersionImmutable,
    InvalidReference,
    ScopeMismatch,
    PermissionDenied,
    InvalidSchema,
    InvalidQuery,
    ProvenanceIncomplete,
    ContentDigestMismatch,
    HistoryUnavailable,
    TransactionUnavailable,
    PublicationStateConflict,
    Forgotten,

    /// A SQLite write transaction could not acquire its lock within the
    /// configured bounded retry budget.
    WriteLockBusy {
        attempts: u32,
        timeout_ms: u64,
    },

    /// A SQLite write transaction failed for a reason other than lock
    /// contention. `attempts` is one because non-busy errors are not retried.
    WriteTransactionFailed {
        attempts: u32,
    },

    /// A WAL TRUNCATE checkpoint could not complete because active readers
    /// or other SQLite connections prevented checkpoint progress.
    ///
    /// `busy` is the non-zero busy status returned by
    /// `PRAGMA wal_checkpoint(TRUNCATE)`.
    WalCheckpointBusy {
        busy: i64,
    },
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub struct CommitRequest {
    pub memory_id: OpaqueId,
    pub expected_current_version: Option<OpaqueId>,
    pub new_version: MemoryVersion,
    pub idempotency_key: String,
    pub request_digest: String,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub struct CommitReceipt {
    pub memory_id: OpaqueId,
    pub resulting_version_id: OpaqueId,
    pub commit_sequence: CommitSequence,
    pub idempotency_key: String,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub struct PrepareRequest {
    pub memory_id: OpaqueId,
    pub expected_current_version: Option<OpaqueId>,
    pub new_version: MemoryVersion,
    pub idempotency_key: String,
    pub request_digest: String,
    pub publication_id: String,
    pub generation: u64,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub struct PreparedCommitReceipt {
    pub memory_id: OpaqueId,
    pub prepared_version_id: OpaqueId,
    pub publication_id: String,
    pub generation: u64,
    pub idempotency_key: String,
}

#[derive(
    serde::Serialize, serde::Deserialize, Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd,
)]
pub struct CommitSequence(pub u64);

/// The persisted publication state of one version, mirroring the
/// `publication_preparations.state` constraint of the SQLite adapter.
#[derive(serde::Serialize, serde::Deserialize, Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublicationState {
    PreparedHidden,
    Published,
    Suppressed,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub struct ChangeRecord {
    pub commit_sequence: CommitSequence,
    pub memory_id: OpaqueId,
    pub version_id: OpaqueId,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub struct ChangePage {
    pub records: Vec<ChangeRecord>,
    pub next_cursor: Option<CommitSequence>,
}

pub trait MemoryStorage {
    fn create_memory(&mut self, memory: Memory, scope: &[ScopeRef]) -> Result<(), StorageError>;
    /// Returns the current version when visible. An absent, forgotten, or non-intersecting
    /// memory yields `Ok(None)`; non-visibility is indistinguishable from absence.
    fn read_current(
        &self,
        memory_id: &OpaqueId,
        scope: &[ScopeRef],
    ) -> Result<Option<MemoryVersion>, StorageError>;
    /// Returns the `Memory` aggregate (lifecycle, retention, sensitivity) rather than a
    /// `MemoryVersion`. Visibility semantics are identical to `read_current`: absent,
    /// forgotten, or non-intersecting scope yields `Ok(None)`.
    fn read_memory(
        &self,
        memory_id: &OpaqueId,
        scope: &[ScopeRef],
    ) -> Result<Option<Memory>, StorageError>;
    /// Returns a version when visible. An absent, forgotten, or non-intersecting
    /// memory or version yields `Ok(None)`; non-visibility is indistinguishable from absence.
    fn read_version(
        &self,
        memory_id: &OpaqueId,
        version_id: &OpaqueId,
        scope: &[ScopeRef],
    ) -> Result<Option<MemoryVersion>, StorageError>;
    /// Commit a version using the following mandatory guarantees:
    /// - A committed version identifier is immutable; changed content returns `VersionImmutable`.
    /// - The expected current version is checked atomically; a mismatch returns `StaleVersion`.
    /// - Failed commits have no partial effects on versions, pointers, sequences, or idempotency records.
    /// - Replaying the same idempotency key and request digest returns the original receipt without writing.
    /// - Reusing an idempotency key with a different request digest returns `IdempotencyConflict`.
    /// - Successful commits receive contiguous, strictly increasing sequences starting at one, including after recovery.
    fn commit_version(
        &mut self,
        request: CommitRequest,
        scope: &[ScopeRef],
    ) -> Result<CommitReceipt, StorageError>;
    /// Stage a version as hidden: it must not become current and must not be
    /// readable through `read_version` until `publish_prepared` authorizes it.
    fn prepare_version(
        &mut self,
        request: PrepareRequest,
        scope: &[ScopeRef],
    ) -> Result<PreparedCommitReceipt, StorageError>;
    /// Commit a version and persist the trust declaration issued by the caller's
    /// trusted boundary, atomically with the version row.
    fn commit_version_with_trust(
        &mut self,
        request: CommitRequest,
        trust: memory_domain::ContentTrustState,
        scope: &[ScopeRef],
    ) -> Result<CommitReceipt, StorageError>;
    /// Stage a version with its trust declaration. The declaration is durable
    /// before publication and is not advanced by `publish_prepared`.
    fn prepare_version_with_trust(
        &mut self,
        request: PrepareRequest,
        trust: memory_domain::ContentTrustState,
        scope: &[ScopeRef],
    ) -> Result<PreparedCommitReceipt, StorageError>;
    /// Returns the persisted trust declaration for a visible version.
    ///
    /// Visibility is exactly `read_version`: absent, unpublished, forgotten, or
    /// non-intersecting scope yields `Ok(None)`. `Ok(None)` also means the
    /// boundary declared nothing for that version; callers must project
    /// `ContentTrustState::undeclared()`, never a clean state.
    fn read_content_trust(
        &self,
        memory_id: &OpaqueId,
        version_id: &OpaqueId,
        scope: &[ScopeRef],
    ) -> Result<Option<memory_domain::ContentTrustState>, StorageError>;
    /// Authorize a prepared version: allocate the canonical sequence, advance the
    /// current pointer and append the change record, all in one transaction.
    fn publish_prepared(
        &mut self,
        publication_id: &str,
        expected_current_version: Option<OpaqueId>,
        scope: &[ScopeRef],
    ) -> Result<CommitReceipt, StorageError>;
    /// The persisted publication state of one version, as recorded by
    /// `prepare_version` / `publish_prepared`. Returns `None` when no preparation
    /// row exists for that publication or its target is absent, forgotten, or
    /// non-intersecting with the caller's scope.
    fn publication_state(
        &self,
        publication_id: &str,
        scope: &[ScopeRef],
    ) -> Result<Option<PublicationState>, StorageError>;
    /// Permanently hide a memory and all of its versions.
    /// Returns the D-issued `d_fence_generation`. Fails closed with
    /// `StorageError::InvalidSchema` when the D authority singleton is
    /// absent; the whole transaction rolls back.
    fn forget_memory(
        &mut self,
        memory_id: &OpaqueId,
        reason_digest: &str,
        scope: &[ScopeRef],
    ) -> Result<i64, StorageError>;

    /// Permanently hide one version. Other versions of the memory remain visible.
    fn forget_version(
        &mut self,
        memory_id: &OpaqueId,
        version_id: &OpaqueId,
        reason_digest: &str,
        scope: &[ScopeRef],
    ) -> Result<i64, StorageError>;

    fn list_changes(
        &self,
        after: Option<CommitSequence>,
        scope: &[ScopeRef],
        limit: usize,
    ) -> Result<ChangePage, StorageError>;
    fn resolve_idempotency(
        &self,
        idempotency_key: &str,
        request_digest: &str,
        scope: &[ScopeRef],
    ) -> Result<Option<CommitReceipt>, StorageError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use memory_domain::{MemoryLifecycle, OpaqueId};
    fn id(value: &str) -> OpaqueId {
        OpaqueId::new(value).unwrap()
    }

    #[test]
    fn commit_request_keeps_expected_version_and_idempotency_together() {
        let request = CommitRequest {
            memory_id: id("memory"),
            expected_current_version: Some(id("v1")),
            new_version: MemoryVersion {
                memory_version_id: id("v2"),
                memory_id: id("memory"),
                version_number: 2,
                parent_version_id: Some(id("v1")),
                created_at: "now".into(),
                author_kind: "test".into(),
                change_reason: "update".into(),
                claims: vec![],
                entity_refs: vec![],
                relation_refs: vec![],
                source_refs: vec![],
                provenance_refs: vec![],
                content_digest: "digest-v2".into(),
                schema_version: "1".into(),
            },
            idempotency_key: "op-1".into(),
            request_digest: "digest-1".into(),
        };
        assert_eq!(request.memory_id.as_str(), "memory");
        assert_eq!(request.expected_current_version.unwrap().as_str(), "v1");
    }

    #[test]
    fn commit_sequence_is_orderable_but_not_a_domain_identifier() {
        assert!(CommitSequence(1) < CommitSequence(2));
        let _ = MemoryLifecycle::Candidate;
    }

    #[test]
    fn change_page_can_stop_at_a_contiguous_cursor() {
        let page = ChangePage {
            records: vec![ChangeRecord {
                commit_sequence: CommitSequence(7),
                memory_id: id("memory"),
                version_id: id("v7"),
            }],
            next_cursor: Some(CommitSequence(7)),
        };
        assert_eq!(page.next_cursor, Some(CommitSequence(7)));
    }
}
